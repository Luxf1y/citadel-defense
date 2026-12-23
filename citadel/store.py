from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional

from .util import iso_time, utc_now


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    layer TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    ip TEXT,
    action TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_type_ts ON events(type, ts);
CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON events(ip, ts);

CREATE TABLE IF NOT EXISTS bans (
    ip TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    source TEXT NOT NULL,
    issued_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    revoked_at REAL,
    revoked_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_bans_expiry ON bans(expires_at);

CREATE TABLE IF NOT EXISTS feed_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version INTEGER NOT NULL,
    applied_at REAL NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    ips_active INTEGER NOT NULL DEFAULT 0,
    rules_count INTEGER NOT NULL DEFAULT 0,
    details TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class Store:
    """Thread-safe SQLite state for events, bans, feed metadata and rules."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=10)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def add_event(
        self,
        layer: str,
        type: str,
        severity: str,
        message: str,
        ip: Optional[str] = None,
        action: str = "",
        details: Optional[Dict[str, Any]] = None,
        ts: Optional[float] = None,
    ) -> int:
        stamp = utc_now() if ts is None else ts
        payload = json.dumps(details or {}, ensure_ascii=False, separators=(",", ":"))
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO events(ts, layer, type, severity, ip, action, message, details) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                (stamp, layer, type, severity, ip, action, message, payload),
            )
            return int(cur.lastrowid)

    @staticmethod
    def _event(row: sqlite3.Row) -> Dict[str, Any]:
        try:
            details = json.loads(row["details"] or "{}")
        except (TypeError, json.JSONDecodeError):
            details = {}
        return {
            "id": row["id"],
            "ts": row["ts"],
            "time": iso_time(row["ts"]),
            "layer": row["layer"],
            "type": row["type"],
            "severity": row["severity"],
            "ip": row["ip"],
            "action": row["action"],
            "message": row["message"],
            "details": details,
        }

    def list_events(
        self,
        limit: int = 100,
        since: Optional[float] = None,
        ip: Optional[str] = None,
        types: Optional[Iterable[str]] = None,
    ) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        clauses = []
        args: List[Any] = []
        if since is not None:
            clauses.append("ts >= ?")
            args.append(since)
        if ip:
            clauses.append("ip = ?")
            args.append(ip)
        if types:
            values = list(types)
            if values:
                clauses.append("type IN (%s)" % ",".join("?" for _ in values))
                args.extend(values)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        args.append(limit)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events%s ORDER BY id DESC LIMIT ?" % where, args
            ).fetchall()
        return [self._event(row) for row in rows]

    def events_after(self, last_id: int, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE id > ? ORDER BY id ASC LIMIT ?",
                (int(last_id), max(1, min(int(limit), 500))),
            ).fetchall()
        return [self._event(row) for row in rows]

    def count_events(
        self,
        since: float,
        type_prefix: Optional[str] = None,
        types: Optional[Iterable[str]] = None,
        severity: Optional[str] = None,
        severity_at_least: Optional[str] = None,
    ) -> int:
        clauses = ["ts >= ?"]
        args: List[Any] = [since]
        if type_prefix:
            clauses.append("type LIKE ?")
            args.append(type_prefix + "%")
        if types:
            values = list(types)
            clauses.append("type IN (%s)" % ",".join("?" for _ in values))
            args.extend(values)
        if severity:
            clauses.append("severity = ?")
            args.append(severity)
        order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        if severity_at_least:
            allowed = [name for name, rank in order.items() if rank >= order[severity_at_least]]
            clauses.append("severity IN (%s)" % ",".join("?" for _ in allowed))
            args.extend(allowed)
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM events WHERE " + " AND ".join(clauses), args
            ).fetchone()
        return int(row["n"])

    def minute_series(
        self, now: float, minutes: int = 20, type_prefix: str = "request."
    ) -> List[int]:
        """Request counts in one-minute buckets, oldest first."""
        minutes = max(1, min(int(minutes), 120))
        start = int(now // 60) * 60 - (minutes - 1) * 60
        with self._lock:
            rows = self._conn.execute(
                "SELECT CAST(ts / 60 AS INTEGER) AS minute, COUNT(*) AS n "
                "FROM events WHERE ts >= ? AND type LIKE ? GROUP BY minute",
                (start, type_prefix + "%"),
            ).fetchall()
        counts = {int(row["minute"]): int(row["n"]) for row in rows}
        first = start // 60
        return [counts.get(first + i, 0) for i in range(minutes)]

    def recent_attackers(self, since: float, limit: int = 5) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ip, COUNT(*) AS hits, MAX(ts) AS last_seen, "
                "MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 "
                "WHEN 'low' THEN 1 ELSE 0 END) AS severity_rank "
                "FROM events WHERE ts >= ? AND ip IS NOT NULL AND type NOT IN ('request.allowed') "
                "GROUP BY ip ORDER BY hits DESC, last_seen DESC LIMIT ?",
                (since, max(1, min(int(limit), 20))),
            ).fetchall()
        severity_names = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
        return [
            {
                "ip": row["ip"],
                "hits": int(row["hits"]),
                "last_seen": iso_time(row["last_seen"]),
                "severity": severity_names.get(int(row["severity_rank"]), "info"),
            }
            for row in rows
        ]

    def get_meta(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except (TypeError, json.JSONDecodeError):
            return row["value"]

    def set_meta(self, key: str, value: Any, conn: Optional[sqlite3.Connection] = None) -> None:
        payload = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        if conn is not None:
            conn.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, payload),
            )
            return
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, payload),
            )

    @staticmethod
    def _ban(row: sqlite3.Row, now: float) -> Dict[str, Any]:
        expires_at = float(row["expires_at"])
        revoked_at = row["revoked_at"]
        active = revoked_at is None and expires_at > now
        if revoked_at is not None:
            status = "revoked"
        elif expires_at <= now:
            status = "expired"
        else:
            status = "active"
        return {
            "ip": row["ip"],
            "reason": row["reason"],
            "source": row["source"],
            "issued_at": row["issued_at"],
            "expires_at": expires_at,
            "issued_time": iso_time(row["issued_at"]),
            "expires_time": iso_time(expires_at),
            "revoked_at": revoked_at,
            "revoked_reason": row["revoked_reason"],
            "active": active,
            "status": status,
        }

    def get_ban(self, ip: str, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        stamp = utc_now() if now is None else now
        with self._lock:
            row = self._conn.execute("SELECT * FROM bans WHERE ip = ?", (ip,)).fetchone()
        return self._ban(row, stamp) if row else None

    def list_bans(self, active_only: bool = False, now: Optional[float] = None, limit: int = 250) -> List[Dict[str, Any]]:
        stamp = utc_now() if now is None else now
        limit = max(1, min(int(limit), 500))
        where = "WHERE revoked_at IS NULL AND expires_at > ?" if active_only else ""
        args: List[Any] = [stamp] if active_only else []
        args.append(limit)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM bans %s ORDER BY expires_at DESC LIMIT ?" % where, args
            ).fetchall()
        return [self._ban(row, stamp) for row in rows]

    def active_bans(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        return self.list_bans(active_only=True, now=now, limit=500)

    def active_ban_ips(self, now: Optional[float] = None) -> List[str]:
        return sorted({item["ip"] for item in self.active_bans(now=now)})

    def put_ban(
        self,
        ip: str,
        reason: str,
        source: str,
        issued_at: float,
        expires_at: float,
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO bans(ip, reason, source, issued_at, expires_at, revoked_at, revoked_reason) "
                "VALUES(?, ?, ?, ?, ?, NULL, NULL) "
                "ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, source=excluded.source, "
                "issued_at=excluded.issued_at, expires_at=excluded.expires_at, "
                "revoked_at=NULL, revoked_reason=NULL",
                (ip, reason, source, issued_at, expires_at),
            )

    def revoke_ban(self, ip: str, reason: str, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        stamp = utc_now() if now is None else now
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE bans SET revoked_at = ?, revoked_reason = ? "
                "WHERE ip = ? AND revoked_at IS NULL AND expires_at > ?",
                (stamp, reason, ip, stamp),
            )
            if cur.rowcount == 0:
                return None
        return self.get_ban(ip, now=stamp)

    def apply_feed_bans(self, entries: List[Dict[str, Any]], now: float, conn: Optional[sqlite3.Connection] = None) -> Dict[str, int]:
        """Replace the current threat-feed contribution to the ban table.

        Human-unbanned rows are sticky: a subsequent feed refresh will not
        silently re-ban the same address. Manual/auto bans remain untouched.
        """
        target_conn = conn or self._conn
        target_ips = {entry["ip"] for entry in entries}
        stats = {"added": 0, "refreshed": 0, "kept": 0, "suppressed": 0, "removed": 0}
        with self._lock:
            if conn is None:
                target_conn.execute("BEGIN")
            rows = target_conn.execute("SELECT * FROM bans").fetchall()
            by_ip = {row["ip"]: row for row in rows}
            for ip, row in by_ip.items():
                if (
                    row["source"] == "threat_feed"
                    and row["revoked_at"] is None
                    and row["expires_at"] > now
                    and ip not in target_ips
                ):
                    target_conn.execute(
                        "UPDATE bans SET expires_at = ?, revoked_reason = 'feed_removed' WHERE ip = ?",
                        (now, ip),
                    )
                    stats["removed"] += 1
            for entry in entries:
                ip = entry["ip"]
                expires_at = entry["expires_at"]
                row = by_ip.get(ip)
                if row is not None:
                    if row["revoked_at"] is not None:
                        stats["suppressed"] += 1
                        continue
                    if row["expires_at"] > now and row["source"] in {"manual", "auto"}:
                        stats["kept"] += 1
                        continue
                    if row["expires_at"] > now and row["source"] == "threat_feed":
                        if expires_at > row["expires_at"]:
                            target_conn.execute(
                                "UPDATE bans SET expires_at = ?, reason = ? WHERE ip = ?",
                                (expires_at, entry["reason"], ip),
                            )
                            stats["refreshed"] += 1
                        else:
                            stats["kept"] += 1
                        continue
                target_conn.execute(
                    "INSERT INTO bans(ip, reason, source, issued_at, expires_at, revoked_at, revoked_reason) "
                    "VALUES(?, ?, 'threat_feed', ?, ?, NULL, NULL) "
                    "ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, source='threat_feed', "
                    "issued_at=excluded.issued_at, expires_at=excluded.expires_at, "
                    "revoked_at=NULL, revoked_reason=NULL",
                    (ip, entry["reason"], now, expires_at),
                )
                stats["added"] += 1
            if conn is None:
                target_conn.commit()
        return stats

    def add_feed_history(
        self,
        version: int,
        applied_at: float,
        manifest_sha256: str,
        ips_active: int,
        rules_count: int,
        details: Optional[Dict[str, Any]] = None,
        conn: Optional[sqlite3.Connection] = None,
    ) -> None:
        sql = (
            "INSERT INTO feed_history(version, applied_at, manifest_sha256, ips_active, rules_count, details) "
            "VALUES(?, ?, ?, ?, ?, ?)"
        )
        args = (
            version,
            applied_at,
            manifest_sha256,
            ips_active,
            rules_count,
            json.dumps(details or {}, ensure_ascii=False, separators=(",", ":")),
        )
        if conn is not None:
            conn.execute(sql, args)
        else:
            with self._lock, self._conn:
                self._conn.execute(sql, args)

    def feed_history(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM feed_history ORDER BY id DESC LIMIT ?", (max(1, min(int(limit), 100)),)
            ).fetchall()
        return [
            {
                "id": row["id"],
                "version": row["version"],
                "applied_at": row["applied_at"],
                "applied_time": iso_time(row["applied_at"]),
                "manifest_sha256": row["manifest_sha256"],
                "ips_active": row["ips_active"],
                "rules_count": row["rules_count"],
                "details": json.loads(row["details"] or "{}"),
            }
            for row in rows
        ]

    def last_feed(self) -> Optional[Dict[str, Any]]:
        history = self.feed_history(limit=1)
        return history[0] if history else None

    def purge_old(self, cutoff: float) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        return cur.rowcount
