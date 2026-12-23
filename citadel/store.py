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
    details TEXT NOT NULL DEFAULT '{}',
    node_id TEXT,
    node_event_id INTEGER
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

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    severity TEXT NOT NULL,
    type TEXT NOT NULL,
    layer TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    ip TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    assignee TEXT,
    note TEXT NOT NULL DEFAULT '',
    occurrences INTEGER NOT NULL DEFAULT 1,
    event_id INTEGER,
    fingerprint TEXT NOT NULL,
    node_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, last_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts(fingerprint, last_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_used_at REAL,
    revoked_at REAL
);

CREATE TABLE IF NOT EXISTS allowlist_entries (
    network TEXT PRIMARY KEY,
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL,
    last_seen_at REAL,
    heartbeat_seconds INTEGER NOT NULL DEFAULT 15,
    last_event_id INTEGER NOT NULL DEFAULT 0,
    last_summary TEXT NOT NULL DEFAULT '{}',
    source_ip TEXT,
    revoked_at REAL
);
CREATE INDEX IF NOT EXISTS idx_nodes_last_seen ON nodes(last_seen_at);
"""

ALERTABLE_TYPES = {
    "ban.auto",
    "request.blocked",
    "request.deceived",
    "integrity.changed",
    "feed.rejected",
    "system.enforcement_error",
    "beacon.failed",
    "upstream.error",
}


def _should_alert(kind: str, severity: str) -> bool:
    if severity not in {"high", "critical"}:
        return False
    return kind in ALERTABLE_TYPES or kind.startswith("ingest.")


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
            self._migrate()
            self._conn.commit()

    def _migrate(self) -> None:
        """Additive migrations for existing local databases (never drop user data)."""
        event_cols = {row[1] for row in self._conn.execute("PRAGMA table_info(events)").fetchall()}
        if "node_id" not in event_cols:
            self._conn.execute("ALTER TABLE events ADD COLUMN node_id TEXT")
        if "node_event_id" not in event_cols:
            self._conn.execute("ALTER TABLE events ADD COLUMN node_event_id INTEGER")
        alert_cols = {row[1] for row in self._conn.execute("PRAGMA table_info(alerts)").fetchall()}
        if "node_id" not in alert_cols:
            self._conn.execute("ALTER TABLE alerts ADD COLUMN node_id TEXT")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_node_ts ON events(node_id, ts)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_node_status ON alerts(node_id, status)")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def ping(self) -> bool:
        with self._lock:
            self._conn.execute("SELECT 1").fetchone()
        return True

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
        node_id: Optional[str] = None,
        node_event_id: Optional[int] = None,
    ) -> int:
        stamp = utc_now() if ts is None else ts
        payload = json.dumps(details or {}, ensure_ascii=False, separators=(",", ":"))
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO events(ts, layer, type, severity, ip, action, message, details, node_id, node_event_id) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (stamp, layer, type, severity, ip, action, message, payload, node_id, node_event_id),
            )
            event_id = int(cur.lastrowid)
            if _should_alert(type, severity):
                self._upsert_alert_from_event(
                    self._conn, event_id, stamp, layer, type, severity, message, ip, details or {}, node_id=node_id
                )
            return event_id

    def _upsert_alert_from_event(
        self,
        conn: sqlite3.Connection,
        event_id: int,
        stamp: float,
        layer: str,
        kind: str,
        severity: str,
        message: str,
        ip: Optional[str],
        details: Dict[str, Any],
        node_id: Optional[str] = None,
    ) -> None:
        """Group open alerts by type+IP in a 30-minute window to avoid alert floods."""
        fingerprint = "%s|%s" % (kind, ip or "global")
        if node_id:
            fingerprint = "node:%s|%s" % (node_id, fingerprint)
        rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        row = conn.execute(
            "SELECT * FROM alerts WHERE fingerprint = ? AND status IN ('open','acknowledged') "
            "AND last_seen >= ? ORDER BY id DESC LIMIT 1",
            (fingerprint, stamp - 1800),
        ).fetchone()
        if row is not None:
            new_severity = severity if rank.get(severity, 0) > rank.get(row["severity"], 0) else row["severity"]
            conn.execute(
                "UPDATE alerts SET updated_at=?, last_seen=?, severity=?, title=?, description=?, "
                "layer=?, occurrences=occurrences+1, event_id=? WHERE id=?",
                (
                    stamp,
                    stamp,
                    new_severity,
                    message,
                    json.dumps(details, ensure_ascii=False)[:1200],
                    layer,
                    event_id,
                    row["id"],
                ),
            )
            return
        conn.execute(
            "INSERT INTO alerts(created_at, updated_at, last_seen, severity, type, layer, title, description, "
            "ip, status, assignee, note, occurrences, event_id, fingerprint, node_id) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', NULL, '', 1, ?, ?, ?)",
            (
                stamp,
                stamp,
                stamp,
                severity,
                kind,
                layer,
                message,
                json.dumps(details, ensure_ascii=False)[:1200],
                ip,
                event_id,
                fingerprint,
                node_id,
            ),
        )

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
            "node_id": row["node_id"] if "node_id" in row.keys() else None,
            "node_event_id": row["node_event_id"] if "node_event_id" in row.keys() else None,
        }

    def list_events(
        self,
        limit: int = 100,
        since: Optional[float] = None,
        ip: Optional[str] = None,
        types: Optional[Iterable[str]] = None,
        node_id: Optional[str] = None,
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
        if node_id:
            clauses.append("node_id = ?")
            args.append(node_id)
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
        node_id: Optional[str] = None,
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
        if node_id:
            clauses.append("node_id = ?")
            args.append(node_id)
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

    def minute_breakdown(self, now: float, minutes: int = 60) -> List[Dict[str, Any]]:
        """Request / blocked buckets, oldest first, for the operations chart."""
        minutes = max(1, min(int(minutes), 180))
        start_bucket = int(now // 60) - (minutes - 1)
        start = start_bucket * 60
        with self._lock:
            rows = self._conn.execute(
                "SELECT CAST(ts / 60 AS INTEGER) AS minute, COUNT(*) AS requests, "
                "SUM(CASE WHEN type IN ('request.blocked','request.throttled','request.deceived') "
                "THEN 1 ELSE 0 END) AS blocked "
                "FROM events WHERE ts >= ? AND type LIKE 'request.%' GROUP BY minute",
                (start,),
            ).fetchall()
        values = {
            int(row["minute"]): {"requests": int(row["requests"]), "blocked": int(row["blocked"] or 0)}
            for row in rows
        }
        return [
            {
                "ts": (start_bucket + offset) * 60,
                "time": iso_time((start_bucket + offset) * 60),
                "requests": values.get(start_bucket + offset, {}).get("requests", 0),
                "blocked": values.get(start_bucket + offset, {}).get("blocked", 0),
            }
            for offset in range(minutes)
        ]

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

    # ------------------------------------------------------------------ alerts
    @staticmethod
    def _alert(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "last_seen": row["last_seen"],
            "created_time": iso_time(row["created_at"]),
            "last_seen_time": iso_time(row["last_seen"]),
            "severity": row["severity"],
            "type": row["type"],
            "layer": row["layer"],
            "title": row["title"],
            "description": row["description"],
            "ip": row["ip"],
            "status": row["status"],
            "assignee": row["assignee"],
            "note": row["note"],
            "occurrences": int(row["occurrences"]),
            "event_id": row["event_id"],
            "node_id": row["node_id"] if "node_id" in row.keys() else None,
        }

    def list_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 200,
        node_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        args: List[Any] = []
        if status:
            clauses.append("status = ?")
            args.append(status)
        if severity:
            clauses.append("severity = ?")
            args.append(severity)
        if node_id:
            clauses.append("node_id = ?")
            args.append(node_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        args.append(max(1, min(int(limit), 500)))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alerts%s ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 "
                "ELSE 2 END, last_seen DESC LIMIT ?" % where,
                args,
            ).fetchall()
        return [self._alert(row) for row in rows]

    def get_alert(self, alert_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_id),)).fetchone()
        return self._alert(row) if row else None

    def update_alert(
        self,
        alert_id: int,
        *,
        status: Optional[str] = None,
        assignee: Optional[str] = None,
        note: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        stamp = utc_now() if now is None else now
        sets = ["updated_at = ?"]
        args: List[Any] = [stamp]
        if status is not None:
            sets.append("status = ?")
            args.append(status)
        if assignee is not None:
            sets.append("assignee = ?")
            args.append(assignee or None)
        if note is not None:
            sets.append("note = ?")
            args.append(note)
        args.append(int(alert_id))
        with self._lock, self._conn:
            cur = self._conn.execute("UPDATE alerts SET %s WHERE id = ?" % ", ".join(sets), args)
            if cur.rowcount == 0:
                return None
        return self.get_alert(alert_id)

    def alert_summary(self) -> Dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT status, COUNT(*) AS n FROM alerts GROUP BY status"
            ).fetchall()
            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS n FROM alerts WHERE status IN ('open','acknowledged') "
                "GROUP BY severity"
            ).fetchall()
        by_status = {"open": 0, "acknowledged": 0, "resolved": 0}
        for row in rows:
            by_status[row["status"]] = int(row["n"])
        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for row in sev_rows:
            by_severity[row["severity"]] = int(row["n"])
        return {"by_status": by_status, "by_severity": by_severity, "active": by_status["open"] + by_status["acknowledged"]}

    # -------------------------------------------------------------- API tokens
    @staticmethod
    def _token(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "prefix": row["prefix"],
            "role": row["role"],
            "created_at": row["created_at"],
            "created_time": iso_time(row["created_at"]),
            "last_used_at": row["last_used_at"],
            "last_used_time": iso_time(row["last_used_at"]) if row["last_used_at"] else None,
            "revoked_at": row["revoked_at"],
            "active": row["revoked_at"] is None,
        }

    def create_api_token(self, name: str, prefix: str, token_hash: str, role: str, now: float) -> Dict[str, Any]:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO api_tokens(name, prefix, token_hash, role, created_at) VALUES(?, ?, ?, ?, ?)",
                (name, prefix, token_hash, role, now),
            )
        token = self.get_api_token_by_id(int(cur.lastrowid))
        assert token is not None
        return token

    def list_api_tokens(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM api_tokens ORDER BY id DESC LIMIT 200").fetchall()
        return [self._token(row) for row in rows]

    def get_api_token_by_id(self, token_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM api_tokens WHERE id = ?", (int(token_id),)).fetchone()
        return self._token(row) if row else None

    def get_api_token_by_hash(self, token_hash: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM api_tokens WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        if row is None:
            return None
        value = self._token(row)
        value["token_hash"] = row["token_hash"]
        return value

    def touch_api_token(self, token_id: int, now: float) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE api_tokens SET last_used_at = ? WHERE id = ?", (now, int(token_id))
            )

    def revoke_api_token(self, token_id: int, now: float) -> Optional[Dict[str, Any]]:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (now, int(token_id)),
            )
            if cur.rowcount == 0:
                return None
        return self.get_api_token_by_id(token_id)

    # --------------------------------------------------------------- allowlist
    def list_allowlist_entries(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM allowlist_entries ORDER BY created_at DESC"
            ).fetchall()
        return [
            {
                "network": row["network"],
                "note": row["note"],
                "created_at": row["created_at"],
                "created_time": iso_time(row["created_at"]),
            }
            for row in rows
        ]

    def add_allowlist_entry(self, network: str, note: str, now: float) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO allowlist_entries(network, note, created_at) VALUES(?, ?, ?)",
                (network, note, now),
            )
        return cur.rowcount > 0

    def remove_allowlist_entry(self, network: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM allowlist_entries WHERE network = ?", (network,))
        return cur.rowcount > 0

    # --------------------------------------------------------------------- fleet
    @staticmethod
    def _node(row: sqlite3.Row) -> Dict[str, Any]:
        def loaded(value: str, fallback: Any) -> Any:
            try:
                return json.loads(value or "")
            except (TypeError, json.JSONDecodeError):
                return fallback

        return {
            "node_id": row["node_id"],
            "name": row["name"],
            "hostname": row["hostname"],
            "version": row["version"],
            "mode": row["mode"],
            "prefix": row["token_prefix"],
            "tags": loaded(row["tags"], []),
            "created_at": row["created_at"],
            "created_time": iso_time(row["created_at"]),
            "last_seen_at": row["last_seen_at"],
            "last_seen_time": iso_time(row["last_seen_at"]) if row["last_seen_at"] else None,
            "heartbeat_seconds": int(row["heartbeat_seconds"] or 15),
            "last_event_id": int(row["last_event_id"] or 0),
            "last_summary": loaded(row["last_summary"], {}),
            "source_ip": row["source_ip"],
            "revoked_at": row["revoked_at"],
            "revoked_time": iso_time(row["revoked_at"]) if row["revoked_at"] else None,
        }

    def create_node(
        self,
        node_id: str,
        name: str,
        hostname: str,
        version: str,
        mode: str,
        token_hash: str,
        token_prefix: str,
        tags: List[str],
        heartbeat_seconds: int,
        source_ip: Optional[str],
        now: float,
    ) -> Dict[str, Any]:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO nodes(node_id, name, hostname, version, mode, token_hash, token_prefix, tags, "
                "created_at, last_seen_at, heartbeat_seconds, source_ip) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    node_id, name, hostname, version, mode, token_hash, token_prefix,
                    json.dumps(tags, ensure_ascii=False), now, now, heartbeat_seconds, source_ip,
                ),
            )
        record = self.get_node(node_id)
        assert record is not None
        return record

    def list_nodes(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM nodes ORDER BY CASE WHEN revoked_at IS NOT NULL THEN 2 ELSE 0 END, "
                "last_seen_at DESC, name COLLATE NOCASE"
            ).fetchall()
        return [self._node(row) for row in rows]

    def get_node(self, node_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
        return self._node(row) if row else None

    def get_node_by_token_hash(self, token_hash: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM nodes WHERE token_hash = ?", (token_hash,)).fetchone()
        return self._node(row) if row else None

    def touch_node(
        self,
        node_id: str,
        *,
        hostname: str,
        version: str,
        mode: str,
        heartbeat_seconds: int,
        source_ip: Optional[str],
        summary: Dict[str, Any],
        now: float,
    ) -> Optional[Dict[str, Any]]:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE nodes SET hostname=?, version=?, mode=?, heartbeat_seconds=?, source_ip=?, "
                "last_summary=?, last_seen_at=? WHERE node_id=? AND revoked_at IS NULL",
                (
                    hostname, version, mode, heartbeat_seconds, source_ip,
                    json.dumps(summary, ensure_ascii=False, separators=(",", ":")), now, node_id,
                ),
            )
            if cur.rowcount == 0:
                return None
        return self.get_node(node_id)

    def revoke_node(self, node_id: str, now: float) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE nodes SET revoked_at = ? WHERE node_id = ? AND revoked_at IS NULL",
                (now, node_id),
            )
        return cur.rowcount > 0

    def node_event_counts(self) -> Dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT node_id, COUNT(*) AS n FROM events WHERE node_id IS NOT NULL GROUP BY node_id"
            ).fetchall()
        return {str(row["node_id"]): int(row["n"]) for row in rows}

    def node_alert_summary(self) -> Dict[str, Dict[str, int]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT node_id, status, COUNT(*) AS n FROM alerts WHERE node_id IS NOT NULL "
                "GROUP BY node_id, status"
            ).fetchall()
        result: Dict[str, Dict[str, int]] = {}
        for row in rows:
            bucket = result.setdefault(str(row["node_id"]), {"open": 0, "acknowledged": 0, "resolved": 0})
            bucket[str(row["status"])] = int(row["n"])
        return result

    def latest_event_id(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(id), 0) AS n FROM events").fetchone()
        return int(row["n"])

    def receive_node_events(self, node_id: str, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Idempotently store edge events using each node's event watermark."""
        with self._lock:
            try:
                self._conn.execute("BEGIN")
                node = self._conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
                if node is None or node["revoked_at"] is not None:
                    raise ValueError("节点不存在或已吊销")
                last = int(node["last_event_id"] or 0)
                accepted_ids: List[int] = []
                duplicates = 0
                for event in sorted(events, key=lambda item: int(item["node_event_id"])):
                    edge_id = int(event["node_event_id"])
                    if edge_id <= last:
                        duplicates += 1
                        continue
                    cur = self._conn.execute(
                        "INSERT INTO events(ts, layer, type, severity, ip, action, message, details, node_id, node_event_id) "
                        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            event["ts"], event["layer"], event["type"], event["severity"], event.get("ip"),
                            event.get("action", ""), event["message"],
                            json.dumps(event.get("details") or {}, ensure_ascii=False, separators=(",", ":")),
                            node_id, edge_id,
                        ),
                    )
                    center_event_id = int(cur.lastrowid)
                    if _should_alert(event["type"], event["severity"]):
                        self._upsert_alert_from_event(
                            self._conn, center_event_id, event["ts"], event["layer"], event["type"],
                            event["severity"], event["message"], event.get("ip"),
                            event.get("details") or {}, node_id=node_id,
                        )
                    accepted_ids.append(center_event_id)
                    last = edge_id
                self._conn.execute("UPDATE nodes SET last_event_id = ? WHERE node_id = ?", (last, node_id))
                self._conn.commit()
                return {"accepted": len(accepted_ids), "duplicates": duplicates, "event_ids": accepted_ids}
            except Exception:
                self._conn.rollback()
                raise

    def apply_center_bans(self, entries: List[Dict[str, Any]], now: float) -> Dict[str, int]:
        """Reconcile center-distributed bans without touching local manual/auto bans."""
        target_ips = {entry["ip"] for entry in entries}
        stats = {"added": 0, "refreshed": 0, "kept": 0, "removed": 0}
        with self._lock, self._conn:
            rows = self._conn.execute("SELECT * FROM bans").fetchall()
            by_ip = {row["ip"]: row for row in rows}
            for ip, row in by_ip.items():
                if (
                    row["source"] == "center"
                    and row["revoked_at"] is None
                    and row["expires_at"] > now
                    and ip not in target_ips
                ):
                    self._conn.execute(
                        "UPDATE bans SET expires_at = ?, revoked_reason = 'center_removed' WHERE ip = ?",
                        (now, ip),
                    )
                    stats["removed"] += 1
            for entry in entries:
                ip = entry["ip"]
                expires_at = float(entry["expires_at"])
                row = by_ip.get(ip)
                if row is not None and row["expires_at"] > now and row["revoked_at"] is None:
                    if row["source"] in {"manual", "auto"}:
                        stats["kept"] += 1
                        continue
                    if row["source"] == "center":
                        self._conn.execute(
                            "UPDATE bans SET reason=?, expires_at=? WHERE ip=?",
                            (entry.get("reason", "中心策略封禁"), expires_at, ip),
                        )
                        stats["refreshed"] += 1
                        continue
                self._conn.execute(
                    "INSERT INTO bans(ip, reason, source, issued_at, expires_at, revoked_at, revoked_reason) "
                    "VALUES(?, ?, 'center', ?, ?, NULL, NULL) "
                    "ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, source='center', "
                    "issued_at=excluded.issued_at, expires_at=excluded.expires_at, revoked_at=NULL, revoked_reason=NULL",
                    (ip, entry.get("reason", "中心策略封禁"), now, expires_at),
                )
                stats["added"] += 1
        return stats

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
