from __future__ import annotations

import ipaddress
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from . import __version__
from .beacon import BeaconNotifier
from .config import Config
from .engine import DefenseEngine
from .enforcement import EnforcementError, EnforcementResult, make_enforcer
from .feeds import FeedBundle, FeedError, FeedFetcher
from .integrity import IntegrityMonitor
from .models import RequestView
from .policy import BanPolicy, RiskTracker, TokenBucketLimiter
from .rules import RuleSet, builtin_rules, validate_sample_expectations
from .store import Store
from .util import SEVERITY_ORDER, iso_time


API_ROLES = {"admin", "analyst", "viewer", "ingest"}


class Citadel:
    """Application service shared by gateway, control server, scheduler and CLI."""

    def __init__(self, config: Config, clock: Callable[[], float] = time.time):
        self.config = config
        self.clock = clock
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.config.data_dir.chmod(0o700)
        except OSError:
            pass
        self.started_at = clock()
        self._center_allowlist: List[str] = []
        self._center_policy_revision: Optional[int] = None
        self._fleet_status: Dict[str, Any] = {
            "role": config.fleet.role,
            "state": "standalone" if config.fleet.role == "standalone" else (
                "center" if config.fleet.role == "center" else "starting"
            ),
            "center_url": config.fleet.center_url,
            "node_id": None,
            "last_sync_at": None,
            "last_error": None,
            "policy_revision": None,
        }
        self.store = Store(config.db_path)
        self.policy = BanPolicy(config.protection, demo=config.demo)
        self._config_allowlist = []
        for value in config.protection.allowlist:
            try:
                self._config_allowlist.append(str(ipaddress.ip_network(value, strict=False)))
            except ValueError:
                continue
        self._refresh_policy_allowlist()
        self.risk = RiskTracker(config.protection.score_window_seconds, clock=clock)
        self.limiter = TokenBucketLimiter(
            config.protection.rate_capacity, config.protection.rate_refill_per_second, clock=clock
        )
        self.rules = self._load_active_rules()
        self.engine = DefenseEngine(
            config,
            self.store,
            self.rules,
            self.limiter,
            self.risk,
            self.policy,
            clock=clock,
        )
        self.integrity = IntegrityMonitor(
            config.integrity, config.baseline_path, self.store, config.root, clock=clock
        )
        self.enforcer = make_enforcer(config.enforcement)
        self.beacon = BeaconNotifier(config.beacon, self.store, clock=clock)
        self.token = self._ensure_token()
        self.feed_fetcher: Optional[FeedFetcher] = None
        if config.feeds.enabled and config.feeds.public_key is not None:
            self.feed_fetcher = FeedFetcher(
                config.feeds,
                config.manifest_location,
                config.root,
                demo=config.demo,
                max_bytes=config.feeds.max_download_bytes,
            )
        self._last_enforcement_fingerprint: Optional[tuple] = None
        self._last_enforcement_error_at: float = 0.0
        self._enforcement_state: Dict[str, Any] = {
            "at": None,
            "mode": self.enforcer.mode,
            "applied": 0,
            "detail": "",
        }
        self.enrollment_token: Optional[str] = None
        if config.fleet.role == "center":
            self.enrollment_token = self.ensure_enrollment_token()
        elif config.fleet.role == "node":
            self._restore_center_policy()

    def _refresh_policy_allowlist(self) -> None:
        networks = list(self._config_allowlist)
        networks.extend(entry["network"] for entry in self.store.list_allowlist_entries())
        networks.extend(self._center_allowlist)
        parsed = []
        for value in networks:
            try:
                parsed.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                continue
        self.policy.allowlist = parsed

    # ----------------------------------------------------------- fleet / center
    def update_fleet_status(self, **fields: Any) -> None:
        self._fleet_status.update(fields)

    def ensure_enrollment_token(self, rotate: bool = False) -> str:
        path = self.config.enrollment_token_path
        token = ""
        if not rotate:
            try:
                token = path.read_text(encoding="utf-8").strip()
            except OSError:
                token = ""
        if rotate or len(token) < 24:
            token = secrets.token_urlsafe(32)
            path.write_text(token + "\n", encoding="utf-8")
        try:
            path.chmod(0o600)
        except OSError:
            pass
        self.enrollment_token = token
        return token

    def check_enrollment_token(self, raw: str) -> bool:
        return bool(self.enrollment_token and raw and hmac.compare_digest(raw, self.enrollment_token))

    def authenticate_node_token(self, raw: str) -> Optional[Dict[str, Any]]:
        if not raw or len(raw) > 256:
            return None
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        record = self.store.get_node_by_token_hash(digest)
        if record is None or record.get("revoked_at") is not None:
            return None
        return {
            "kind": "node",
            "id": record["node_id"],
            "node_id": record["node_id"],
            "name": record["name"],
            "role": "node",
            "prefix": record["prefix"],
        }

    def register_node(self, payload: Dict[str, Any], source_ip: Optional[str] = None) -> Dict[str, Any]:
        name = " ".join(str(payload.get("name") or "").split())[:64]
        if len(name) < 2:
            raise ValueError("节点名称至少需要 2 个字符")
        if any(node["name"].lower() == name.lower() for node in self.store.list_nodes()):
            raise ValueError("节点名称已存在；请换一个名称，或先从中心移除旧节点记录")
        hostname = str(payload.get("hostname") or "")[:255]
        version = str(payload.get("version") or "")[:64]
        mode = str(payload.get("mode") or "unknown")[:16]
        raw_tags = payload.get("tags") or []
        tags = []
        if isinstance(raw_tags, list):
            tags = [str(tag).strip()[:32] for tag in raw_tags[:10] if str(tag).strip()]
        try:
            heartbeat_seconds = int(payload.get("sync_seconds") or self.config.fleet.sync_seconds)
        except (TypeError, ValueError):
            heartbeat_seconds = self.config.fleet.sync_seconds
        heartbeat_seconds = max(3, min(heartbeat_seconds, 600))
        now = self.clock()
        node_id = "nd_" + secrets.token_hex(6)
        raw_token = "ct_node_" + secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        record = self.store.create_node(
            node_id=node_id,
            name=name,
            hostname=hostname,
            version=version,
            mode=mode,
            token_hash=token_hash,
            token_prefix=raw_token[:12],
            tags=tags,
            heartbeat_seconds=heartbeat_seconds,
            source_ip=source_ip,
            now=now,
        )
        self._log(
            "keep",
            "node.enrolled",
            "medium",
            "节点已注册：%s" % name,
            action="node.enroll",
            details={
                "node_id": node_id,
                "hostname": hostname,
                "version": version,
                "source_ip": source_ip,
            },
            ts=now,
        )
        return {
            "ok": True,
            "node_id": node_id,
            "node_token": raw_token,
            "heartbeat_seconds": heartbeat_seconds,
            "policy_revision": self.fleet_policy_revision(),
            "center_time": iso_time(now),
            "node": record,
        }

    def record_node_heartbeat(
        self,
        node_id: str,
        payload: Dict[str, Any],
        source_ip: Optional[str] = None,
    ) -> Dict[str, Any]:
        node = self.store.get_node(node_id)
        if node is None or node.get("revoked_at") is not None:
            raise ValueError("节点不存在或已吊销")
        summary = payload.get("summary") or {}
        if not isinstance(summary, dict) or len(json.dumps(summary, ensure_ascii=False)) > 32768:
            raise ValueError("heartbeat summary 必须是不超过 32 KB 的对象")
        try:
            heartbeat_seconds = int(payload.get("heartbeat_seconds") or self.config.fleet.sync_seconds)
        except (TypeError, ValueError):
            heartbeat_seconds = self.config.fleet.sync_seconds
        heartbeat_seconds = max(3, min(heartbeat_seconds, 600))
        now = self.clock()
        updated = self.store.touch_node(
            node_id,
            hostname=str(payload.get("hostname") or "")[:255],
            version=str(payload.get("version") or "")[:64],
            mode=str(payload.get("mode") or "unknown")[:16],
            heartbeat_seconds=heartbeat_seconds,
            source_ip=source_ip,
            summary=summary,
            now=now,
        )
        if updated is None:
            raise ValueError("节点不存在或已吊销")
        return {
            "ok": True,
            "node_id": node_id,
            "policy_revision": self.fleet_policy_revision(),
            "server_time": iso_time(now),
            "heartbeat_seconds": heartbeat_seconds,
        }

    def revoke_node(self, node_id: str) -> Dict[str, Any]:
        node = self.store.get_node(node_id)
        if node is None:
            raise ValueError("节点不存在")
        if node.get("revoked_at") is None and not self.store.revoke_node(node_id, self.clock()):
            raise ValueError("无法吊销节点")
        self._log(
            "keep",
            "node.revoked",
            "medium",
            "吊销节点：%s" % node["name"],
            action="node.revoke",
            details={"node_id": node_id, "name": node["name"]},
        )
        updated = self.store.get_node(node_id)
        return updated or node

    def list_nodes(self) -> List[Dict[str, Any]]:
        now = self.clock()
        event_counts = self.store.node_event_counts()
        alert_counts = self.store.node_alert_summary()
        result = []
        for node in self.store.list_nodes():
            heartbeat = max(3, int(node.get("heartbeat_seconds") or 15))
            threshold = max(30, min(300, heartbeat * 3))
            last_seen = node.get("last_seen_at")
            if node.get("revoked_at") is not None:
                state = "revoked"
            elif last_seen is None:
                state = "pending"
            elif now - float(last_seen) <= threshold:
                state = "online"
            else:
                state = "offline"
            node["status"] = state
            node["online"] = state == "online"
            node["last_seen_age_seconds"] = max(0, int(now - float(last_seen))) if last_seen else None
            node["event_count"] = event_counts.get(node["node_id"], 0)
            node["alert_counts"] = alert_counts.get(
                node["node_id"], {"open": 0, "acknowledged": 0, "resolved": 0}
            )
            result.append(node)
        order = {"online": 0, "offline": 1, "pending": 2, "revoked": 3}
        result.sort(key=lambda item: (order.get(item["status"], 9), item["name"].lower()))
        return result

    def fleet_summary(self) -> Dict[str, Any]:
        nodes = self.list_nodes()
        return {
            "total": len(nodes),
            "online": sum(1 for node in nodes if node["status"] == "online"),
            "offline": sum(1 for node in nodes if node["status"] == "offline"),
            "pending": sum(1 for node in nodes if node["status"] == "pending"),
            "revoked": sum(1 for node in nodes if node["status"] == "revoked"),
            "policy_revision": self.fleet_policy_revision(),
        }

    def fleet_policy_revision(self) -> int:
        return int(self.store.get_meta("fleet_policy_revision", 0) or 0)

    def _bump_fleet_policy(self) -> int:
        revision = self.fleet_policy_revision() + 1
        self.store.set_meta("fleet_policy_revision", revision)
        return revision

    def applied_center_policy_revision(self) -> Optional[int]:
        return self._center_policy_revision

    def fleet_policy_snapshot(self, known_revision: Optional[int] = None) -> Dict[str, Any]:
        revision = self.fleet_policy_revision()
        now = self.clock()
        if known_revision is not None:
            try:
                if int(known_revision) == revision:
                    return {
                        "schema": 1,
                        "revision": revision,
                        "changed": False,
                        "generated_at": iso_time(now),
                    }
            except (TypeError, ValueError):
                pass
        bans = [
            {
                "ip": ban["ip"],
                "reason": ban["reason"],
                "expires_at": ban["expires_at"],
                "source": ban["source"],
            }
            for ban in self.store.active_bans(now=now)
        ]
        return {
            "schema": 1,
            "revision": revision,
            "changed": True,
            "generated_at": iso_time(now),
            "source": "center",
            "bans": bans,
            "allowlist": [item["network"] for item in self.list_allowlist()],
            "rule_pack": self.store.get_meta("custom_rule_pack"),
            "rules_total": len(self.rules.rules),
        }

    def apply_center_policy(self, snapshot: Dict[str, Any], announce: bool = True) -> Dict[str, Any]:
        if not isinstance(snapshot, dict) or snapshot.get("schema") != 1:
            raise ValueError("中心策略格式无效")
        try:
            revision = int(snapshot["revision"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("中心策略缺少整数 revision") from exc
        if self._center_policy_revision is not None:
            if revision == self._center_policy_revision:
                return {"ok": True, "status": "unchanged", "revision": revision}
            if revision < self._center_policy_revision:
                raise ValueError("拒绝中心策略降级")
        now = self.clock()
        bans_raw = snapshot.get("bans") or []
        if not isinstance(bans_raw, list) or len(bans_raw) > 1000:
            raise ValueError("中心策略 bans 无效或超过 1000 条")
        entries = []
        for item in bans_raw:
            if not isinstance(item, dict):
                raise ValueError("中心策略 bans 条目必须是对象")
            try:
                ip = str(ipaddress.ip_address(str(item["ip"])))
                expires_at = float(item["expires_at"])
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("中心策略 bans 条目无效") from exc
            if expires_at <= now:
                continue
            entries.append(
                {
                    "ip": ip,
                    "expires_at": expires_at,
                    "reason": str(item.get("reason") or "中心策略封禁")[:300],
                }
            )
        networks: List[str] = []
        for raw in snapshot.get("allowlist") or []:
            try:
                network = ipaddress.ip_network(str(raw), strict=False)
            except ValueError as exc:
                raise ValueError("中心策略 allowlist 包含非法网段") from exc
            if network.prefixlen == 0:
                raise ValueError("中心策略不允许全网白名单")
            networks.append(str(network))
        pack = snapshot.get("rule_pack")
        try:
            if pack is not None:
                validate_sample_expectations(pack)
                rules = RuleSet.from_custom_pack(pack)
            else:
                rules = RuleSet(builtin_rules())
        except Exception as exc:
            self._log(
                "keep",
                "fleet.policy_rejected",
                "high",
                "中心策略规则包被拒绝：%s" % str(exc)[:160],
                action="reject",
                details={"revision": revision, "error": str(exc)[:300]},
                ts=now,
            )
            raise ValueError("中心策略规则包校验失败") from exc
        stats = self.store.apply_center_bans(entries, now)
        self._center_allowlist = networks
        self._refresh_policy_allowlist()
        self.rules = rules
        self.engine.rules = rules
        self._center_policy_revision = revision
        self.store.set_meta("fleet_center_policy", snapshot)
        self._fleet_status.update(policy_revision=revision, last_sync_at=iso_time(now))
        self.sync_enforcement()
        if announce:
            self._log(
                "keep",
                "fleet.policy_applied",
                "medium",
                "中心策略 v%d 已应用：%d 条封禁，%d 个白名单，%d 条规则"
                % (revision, len(entries), len(networks), len(rules.rules)),
                action="policy.apply",
                details={
                    "revision": revision,
                    "bans": stats,
                    "allowlist": len(networks),
                    "rules": len(rules.rules),
                },
                ts=now,
            )
        return {
            "ok": True,
            "status": "applied",
            "revision": revision,
            "bans": stats,
            "allowlist": len(networks),
            "rules": len(rules.rules),
        }

    def _restore_center_policy(self) -> None:
        snapshot = self.store.get_meta("fleet_center_policy")
        if not isinstance(snapshot, dict):
            return
        try:
            self.apply_center_policy(snapshot, announce=False)
        except Exception as exc:
            self._fleet_status.update(state="policy_error", last_error=str(exc)[:240])

    def node_heartbeat_summary(self) -> Dict[str, Any]:
        overview = self.overview()
        integrity = overview.get("integrity") or {}
        enforcement = overview.get("enforcement") or {}
        return {
            "stats": overview.get("stats") or {},
            "threat": overview.get("threat") or {},
            "integrity": {
                "status": integrity.get("status"),
                "files": int(integrity.get("files", 0) or 0),
            },
            "enforcement": {
                "mode": enforcement.get("mode"),
                "label": enforcement.get("label"),
                "kernel_blocking": enforcement.get("kernel_blocking"),
            },
            "uptime_seconds": max(0, int(self.clock() - self.started_at)),
            "policy_revision": self._center_policy_revision,
        }

    def ingest_node_events(self, node_id: str, raw_events: Any) -> Dict[str, Any]:
        if not isinstance(raw_events, list) or not 1 <= len(raw_events) <= 200:
            raise ValueError("events 必须是 1–200 条对象的数组")
        now = self.clock()
        events: List[Dict[str, Any]] = []
        for raw in raw_events:
            if not isinstance(raw, dict):
                raise ValueError("节点事件必须是对象")
            try:
                edge_id = int(raw["node_event_id"])
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("节点事件缺少 node_event_id") from exc
            if edge_id <= 0:
                raise ValueError("node_event_id 必须为正整数")
            try:
                ts = float(raw["ts"])
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("节点事件缺少 ts") from exc
            if not math.isfinite(ts) or ts < 0 or ts > now + 86400:
                raise ValueError("节点事件时间戳无效")
            kind = str(raw.get("type") or "")
            if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,119}", kind):
                raise ValueError("节点事件 type 无效")
            severity = str(raw.get("severity") or "").lower()
            if severity not in SEVERITY_ORDER:
                raise ValueError("节点事件 severity 无效")
            layer = str(raw.get("layer") or "system")
            if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,39}", layer):
                layer = "system"
            ip: Optional[str] = None
            if raw.get("ip"):
                try:
                    ip = str(ipaddress.ip_address(str(raw["ip"])))
                except ValueError as exc:
                    raise ValueError("节点事件 IP 无效") from exc
            details = raw.get("details") or {}
            if not isinstance(details, dict) or len(json.dumps(details, ensure_ascii=False)) > 16384:
                raise ValueError("节点事件 details 无效或超过 16 KB")
            events.append(
                {
                    "node_event_id": edge_id,
                    "ts": ts,
                    "layer": layer,
                    "type": kind,
                    "severity": severity,
                    "ip": ip,
                    "action": str(raw.get("action") or "")[:40],
                    "message": str(raw.get("message") or "节点事件")[:500],
                    "details": details,
                }
            )
        result = self.store.receive_node_events(node_id, events)
        return {"ok": True, "node_id": node_id, **result}

    # ------------------------------------------------------------ auth / tokens
    def authenticate_token(self, raw: str) -> Optional[Dict[str, Any]]:
        if not raw or len(raw) > 256:
            return None
        if hmac.compare_digest(raw, self.token):
            return {
                "kind": "bootstrap_admin",
                "id": None,
                "name": "bootstrap-admin",
                "role": "admin",
                "prefix": "bootstrap",
            }
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        record = self.store.get_api_token_by_hash(digest)
        if record is None or record.get("revoked_at") is not None:
            return None
        self.store.touch_api_token(record["id"], self.clock())
        return {
            "kind": "api_token",
            "id": record["id"],
            "name": record["name"],
            "role": record["role"],
            "prefix": record["prefix"],
        }

    def list_api_tokens(self) -> List[Dict[str, Any]]:
        return self.store.list_api_tokens()

    def create_api_token(self, name: str, role: str) -> Dict[str, Any]:
        clean_name = str(name or "").strip()
        if not 2 <= len(clean_name) <= 64:
            raise ValueError("令牌名称长度需在 2–64 个字符之间")
        if role not in API_ROLES:
            raise ValueError("role 必须是 admin、analyst、viewer 或 ingest")
        now = self.clock()
        raw = "ct_%s_%s" % (role[:3], secrets.token_urlsafe(32))
        prefix = raw[:12]
        token_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        record = self.store.create_api_token(clean_name, prefix, token_hash, role, now)
        self._log(
            "keep",
            "token.created",
            "medium",
            "创建 API 令牌：%s（%s）" % (clean_name, role),
            action="token.create",
            details={"token_id": record["id"], "role": role, "prefix": prefix},
            ts=now,
        )
        return {"token": raw, "record": record}

    def revoke_api_token(self, token_id: int) -> Dict[str, Any]:
        now = self.clock()
        record = self.store.revoke_api_token(int(token_id), now)
        if record is None:
            raise ValueError("令牌不存在或已吊销")
        self._log(
            "keep",
            "token.revoked",
            "medium",
            "吊销 API 令牌：%s" % record["name"],
            action="token.revoke",
            details={"token_id": record["id"], "role": record["role"], "prefix": record["prefix"]},
            ts=now,
        )
        return record

    # --------------------------------------------------------------- allowlist
    def list_allowlist(self) -> List[Dict[str, Any]]:
        dynamic = self.store.list_allowlist_entries()
        dynamic_by_network = {item["network"]: item for item in dynamic}
        result: List[Dict[str, Any]] = []
        seen = set()
        for network in self._config_allowlist:
            if network in seen:
                continue
            seen.add(network)
            extra = dynamic_by_network.get(network, {})
            result.append(
                {
                    "network": network,
                    "note": extra.get("note") or "配置文件中的静态白名单",
                    "source": "config",
                    "created_at": extra.get("created_at"),
                    "created_time": extra.get("created_time"),
                    "removable": False,
                }
            )
        for item in dynamic:
            if item["network"] in seen:
                continue
            seen.add(item["network"])
            result.append(
                {
                    "network": item["network"],
                    "note": item["note"],
                    "source": "dashboard",
                    "created_at": item["created_at"],
                    "created_time": item["created_time"],
                    "removable": True,
                }
            )
        return result

    def add_allowlist(self, network: str, note: str = "") -> Dict[str, Any]:
        try:
            parsed = ipaddress.ip_network(str(network).strip(), strict=False)
        except ValueError as exc:
            raise ValueError("不是合法的 IP 或 CIDR 网段") from exc
        if parsed.prefixlen == 0:
            raise ValueError("不允许把 0.0.0.0/0 或 ::/0 加入白名单")
        canonical = str(parsed)
        if any(item["network"] == canonical for item in self.list_allowlist()):
            raise ValueError("该网段已在白名单中")
        now = self.clock()
        clean_note = (note or "").strip()[:200]
        self.store.add_allowlist_entry(canonical, clean_note, now)
        self._refresh_policy_allowlist()
        revoked = []
        for ban in self.store.active_bans(now=now):
            try:
                address = ipaddress.ip_address(ban["ip"])
            except ValueError:
                continue
            if address in parsed and self.store.revoke_ban(ban["ip"], "allowlist_added", now=now):
                revoked.append(ban["ip"])
        self._log(
            "keep",
            "allowlist.added",
            "medium",
            "新增白名单：%s" % canonical,
            action="allowlist.add",
            details={"network": canonical, "note": clean_note, "revoked_bans": revoked},
            ts=now,
        )
        self._bump_fleet_policy()
        if revoked:
            self.sync_enforcement()
        return {"network": canonical, "note": clean_note, "revoked_bans": revoked}

    def remove_allowlist(self, network: str) -> bool:
        try:
            canonical = str(ipaddress.ip_network(str(network).strip(), strict=False))
        except ValueError as exc:
            raise ValueError("不是合法的 IP 或 CIDR 网段") from exc
        if canonical in self._config_allowlist:
            raise ValueError("静态配置中的白名单不能从控制台移除")
        removed = self.store.remove_allowlist_entry(canonical)
        if not removed:
            raise ValueError("白名单条目不存在")
        self._refresh_policy_allowlist()
        self._log(
            "keep",
            "allowlist.removed",
            "medium",
            "移除白名单：%s" % canonical,
            action="allowlist.remove",
            details={"network": canonical},
            ts=self.clock(),
        )
        self._bump_fleet_policy()
        return True

    # ------------------------------------------------------------------ alerts
    def list_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 200,
        node_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return self.store.list_alerts(status=status, severity=severity, limit=limit, node_id=node_id)

    def update_alert(
        self,
        alert_id: int,
        *,
        status: Optional[str] = None,
        assignee: Optional[str] = None,
        note: Optional[str] = None,
        actor: str = "console",
    ) -> Optional[Dict[str, Any]]:
        if status is not None and status not in {"open", "acknowledged", "resolved"}:
            raise ValueError("alert status 必须是 open、acknowledged 或 resolved")
        current = self.store.get_alert(int(alert_id))
        if current is None:
            return None
        if assignee is not None:
            assignee = assignee.strip()[:80] or None
        if note is not None:
            note = note.strip()[:1000]
        now = self.clock()
        updated = self.store.update_alert(
            int(alert_id), status=status, assignee=assignee, note=note, now=now
        )
        if updated is not None:
            self._log(
                "keep",
                "alert.updated",
                "info",
                "告警 #%d 更新为 %s" % (updated["id"], updated["status"]),
                ip=updated.get("ip"),
                action="alert.update",
                details={"alert_id": updated["id"], "status": updated["status"], "actor": actor},
                ts=now,
            )
        return updated

    # ------------------------------------------------------------------ ingest
    def ingest_events(
        self, source: str, events: List[Dict[str, Any]], actor: str = "api"
    ) -> Dict[str, Any]:
        clean_source = str(source or "").strip()
        if not clean_source:
            raise ValueError("source 不能为空")
        clean_source = clean_source[:80]
        if not isinstance(events, list) or not 1 <= len(events) <= 100:
            raise ValueError("events 必须是 1–100 条对象的数组")
        normalized = []
        for raw in events:
            if not isinstance(raw, dict):
                raise ValueError("每条事件必须是对象")
            severity = str(raw.get("severity", "info")).lower()
            if severity not in SEVERITY_ORDER:
                raise ValueError("非法 severity：%s" % severity)
            kind = str(raw.get("type") or "external.event").strip().lower()
            if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,79}", kind):
                raise ValueError("非法事件 type：%s" % kind[:20])
            full_type = kind if kind.startswith("ingest.") else "ingest." + kind
            message = str(raw.get("message") or "外部安全事件")[:500]
            ip: Optional[str] = None
            if raw.get("ip"):
                try:
                    ip = str(ipaddress.ip_address(str(raw["ip"]).strip()))
                except ValueError as exc:
                    raise ValueError("非法 IP：%s" % str(raw.get("ip"))[:40]) from exc
            details = raw.get("details") or {}
            if not isinstance(details, dict) or len(json.dumps(details, ensure_ascii=False)) > 8192:
                raise ValueError("details 必须是小于 8KB 的 JSON 对象")
            normalized.append((full_type, severity, message, ip, details))
        now = self.clock()
        ids = []
        for full_type, severity, message, ip, details in normalized:
            enriched = dict(details)
            enriched["source"] = clean_source
            enriched["ingest_actor"] = actor
            ids.append(
                self.store.add_event(
                    layer="ingest",
                    type=full_type,
                    severity=severity,
                    message=message,
                    ip=ip,
                    action="ingest",
                    details=enriched,
                    ts=now,
                )
            )
        return {
            "ok": True,
            "source": clean_source,
            "accepted": len(ids),
            "event_ids": ids,
        }

    def _load_active_rules(self) -> RuleSet:
        pack = self.store.get_meta("custom_rule_pack")
        if pack:
            try:
                return RuleSet.from_custom_pack(pack)
            except Exception:
                # A corrupt local snapshot must never disable the built-in wall.
                return RuleSet(builtin_rules())
        return RuleSet(builtin_rules())

    def _refresh_rules_from_store(self) -> None:
        """Pick up rule snapshots applied by another process (for example CLI sync)."""
        rules = self._load_active_rules()
        self.rules = rules
        self.engine.rules = rules

    def _ensure_token(self) -> str:
        try:
            token = self.config.token_path.read_text(encoding="utf-8").strip()
        except OSError:
            token = ""
        if len(token) < 24:
            token = secrets.token_urlsafe(32)
            self.config.token_path.write_text(token + "\n", encoding="utf-8")
        try:
            self.config.token_path.chmod(0o600)
        except OSError:
            pass
        return token

    def rotate_token(self) -> str:
        token = secrets.token_urlsafe(32)
        self.config.token_path.write_text(token + "\n", encoding="utf-8")
        try:
            self.config.token_path.chmod(0o600)
        except OSError:
            pass
        self.token = token
        return token

    # ------------------------------------------------------------------ startup
    def initialize(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {"integrity": "unchanged", "feed": "skipped"}
        if self.config.integrity.enabled:
            if self.integrity.ensure_baseline():
                result["integrity"] = "baseline_created"
        self.store.add_event(
            layer="keep",
            type="system.started",
            severity="info",
            message="Citadel 启动 · %s · v%s" % (self.config.mode, __version__),
            action="start",
            details={
                "mode": self.config.mode,
                "enforcement": self.config.enforcement.mode,
                "gateway": self.gateway_url,
            },
            ts=self.clock(),
        )
        if (
            self.config.feeds.enabled
            and self.config.feeds.initial_sync
            and self.feed_fetcher is not None
            and self.store.last_feed() is None
        ):
            sync_result = self.sync_feed(trigger="startup")
            result["feed"] = sync_result.get("status", "error")
        self.sync_enforcement()
        return result

    # ------------------------------------------------------------- presentation
    @property
    def gateway_url(self) -> str:
        host = self.config.gateway.host
        if host in {"0.0.0.0", "::"}:
            host = "127.0.0.1" if host == "0.0.0.0" else "::1"
        if ":" in host and not host.startswith("["):
            host = "[%s]" % host
        return "http://%s:%d" % (host, self.config.gateway.port)

    @property
    def control_url(self) -> str:
        host = self.config.control.host
        if ":" in host and not host.startswith("["):
            host = "[%s]" % host
        return "http://%s:%d" % (host, self.config.control.port)

    @property
    def login_url(self) -> str:
        return "%s/#token=%s" % (self.control_url, self.token)

    # ------------------------------------------------------------------ helpers
    def _log(
        self,
        layer: str,
        kind: str,
        severity: str,
        message: str,
        ip: Optional[str] = None,
        action: str = "",
        details: Optional[Dict[str, Any]] = None,
        ts: Optional[float] = None,
    ) -> int:
        return self.store.add_event(
            layer, kind, severity, message, ip, action, details, self.clock() if ts is None else ts
        )

    # ------------------------------------------------------------------- feeds
    def sync_feed(self, trigger: str = "manual") -> Dict[str, Any]:
        now = self.clock()
        # The running gateway may share its SQLite state with a one-shot CLI
        # sync. Reload the persisted rule snapshot even when this process
        # already saw the same version, otherwise it would wrongly report
        # up_to_date while still evaluating the previous in-memory rules.
        self._refresh_rules_from_store()
        if not self.config.feeds.enabled or self.feed_fetcher is None:
            return {"ok": False, "status": "disabled", "error": "情报订阅未启用或缺少公钥"}
        try:
            bundle = self.feed_fetcher.fetch()
        except FeedError as exc:
            self._log(
                "keep",
                "feed.rejected",
                "high",
                "情报包被拒绝：%s" % str(exc)[:180],
                action="reject",
                details={"trigger": trigger, "error": str(exc)[:300]},
                ts=now,
            )
            return {"ok": False, "status": "rejected", "error": str(exc)}
        self.store.set_meta("feed_checked_at", now)
        last = self.store.last_feed()
        if last is not None and bundle.version < int(last["version"]):
            error = "拒绝回滚：情报版本 %s 低于已应用的 %s" % (bundle.version, last["version"])
            self._log(
                "keep",
                "feed.rejected",
                "high",
                "情报包被拒绝：" + error,
                action="reject",
                details={"trigger": trigger, "version": bundle.version, "active_version": last["version"]},
                ts=now,
            )
            return {"ok": False, "status": "rejected", "error": error}
        if last is not None and bundle.version == int(last["version"]):
            return {
                "ok": True,
                "status": "up_to_date",
                "version": bundle.version,
                "message": "已是最新情报版本",
            }
        try:
            new_rules = RuleSet.from_custom_pack(bundle.rules_pack)
        except Exception as exc:
            error = "规则包无法加载：%s" % exc
            self._log(
                "keep",
                "feed.rejected",
                "high",
                "情报包被拒绝：" + error,
                action="reject",
                details={"trigger": trigger, "version": bundle.version},
                ts=now,
            )
            return {"ok": False, "status": "rejected", "error": error}

        entries: List[Dict[str, Any]] = []
        skipped_expired = 0
        skipped_policy = 0
        for item in bundle.ips:
            if item["expires_at"] <= now:
                skipped_expired += 1
                continue
            allowed, _code = self.policy.check(item["ip"])
            if not allowed:
                skipped_policy += 1
                continue
            entries.append(
                {
                    "ip": item["ip"],
                    "expires_at": item["expires_at"],
                    "reason": "情报库：%s" % item["reason"],
                }
            )
        meta = {
            "version": bundle.version,
            "source": bundle.source,
            "generated_at": bundle.generated_at,
            "applied_at": now,
            "manifest_sha256": bundle.manifest_sha256,
            "rules_count": len(new_rules.rules),
        }
        try:
            with self.store.transaction() as conn:
                stats = self.store.apply_feed_bans(entries, now, conn=conn)
                self.store.set_meta("custom_rule_pack", bundle.rules_pack, conn=conn)
                self.store.set_meta("feed_meta", meta, conn=conn)
                self.store.set_meta("feed_version", bundle.version, conn=conn)
                self.store.add_feed_history(
                    version=bundle.version,
                    applied_at=now,
                    manifest_sha256=bundle.manifest_sha256,
                    ips_active=len([entry for entry in entries]),
                    rules_count=len(new_rules.rules),
                    details={
                        "feed": bundle.source,
                        "trigger": trigger,
                        "ban_stats": stats,
                        "skipped_expired": skipped_expired,
                        "skipped_policy": skipped_policy,
                        "custom_rules": len([r for r in new_rules.rules if not r.id.startswith("core.")]),
                    },
                    conn=conn,
                )
        except Exception as exc:
            error = "应用情报包失败：%s" % exc
            self._log(
                "keep",
                "feed.rejected",
                "high",
                "情报包被拒绝：" + error,
                action="reject",
                details={"trigger": trigger, "version": bundle.version, "error": str(exc)[:300]},
                ts=now,
            )
            return {"ok": False, "status": "rejected", "error": error}

        self.rules = new_rules
        self.engine.rules = new_rules
        custom_count = len([rule for rule in new_rules.rules if not rule.id.startswith("core.")])
        self._log(
            "keep",
            "feed.applied",
            "medium",
            "已验签并应用情报 v%s：%d 条 IP，%d 条规则" % (bundle.version, len(entries), len(new_rules.rules)),
            action="update",
            details={
                "version": bundle.version,
                "source": bundle.source,
                "ips_submitted": len(entries),
                "ip_ban_stats": stats,
                "skipped_expired": skipped_expired,
                "skipped_policy": skipped_policy,
                "rules_total": len(new_rules.rules),
                "rules_custom": custom_count,
                "signature": "verified-ed25519",
            },
            ts=now,
        )
        self._bump_fleet_policy()
        self.sync_enforcement()
        return {
            "ok": True,
            "status": "applied",
            "version": bundle.version,
            "ips_submitted": len(entries),
            "ban_stats": stats,
            "rules_count": len(new_rules.rules),
            "message": "已验签并应用 v%s" % bundle.version,
        }

    def feed_details(self) -> Dict[str, Any]:
        last = self.store.last_feed()
        history = self.store.feed_history(limit=20)
        rules = self.rules.describe()
        core_count = len([rule for rule in rules if rule["id"].startswith("core.")])
        return {
            "enabled": self.config.feeds.enabled,
            "last": last,
            "checked_at": self.store.get_meta("feed_checked_at"),
            "history": history,
            "rules": rules,
            "rules_total": len(rules),
            "rules_core": core_count,
            "rules_custom": len(rules) - core_count,
            "sync_seconds": self.config.feeds.sync_seconds,
            "manifest": self.config.manifest_location,
            "public_key_configured": self.config.feeds.public_key is not None,
        }

    # --------------------------------------------------------------- enforcement
    def enforcement_summary(self) -> Dict[str, Any]:
        info = self.enforcer.describe()
        try:
            preflight = self.enforcer.preflight()
        except Exception as exc:
            preflight = {"ok": False, "message": str(exc)[:200]}
        info["preflight"] = preflight
        info["active_bans"] = len(self.store.active_bans(now=self.clock()))
        info["last"] = self._enforcement_state
        return info

    def sync_enforcement(self) -> EnforcementResult:
        now = self.clock()
        active = self.store.active_bans(now=now)
        ips = sorted({ban["ip"] for ban in active})
        try:
            result = self.enforcer.apply(ips)
        except EnforcementError as exc:
            if now - self._last_enforcement_error_at > 60:
                self._log(
                    "outer_wall",
                    "system.enforcement_error",
                    "high",
                    "系统级封禁应用失败：%s" % str(exc)[:160],
                    action="error",
                    details={"error": str(exc)[:300], "mode": self.config.enforcement.mode},
                    ts=now,
                )
                self._last_enforcement_error_at = now
            result = EnforcementResult(
                mode=self.config.enforcement.mode,
                applied=0,
                would_apply=len(ips),
                detail=str(exc),
            )
        fingerprint = tuple(ips)
        self._enforcement_state = {
            "at": now,
            "time": iso_time(now),
            "mode": result.mode,
            "applied": result.applied,
            "would_apply": result.would_apply,
            "detail": result.detail,
        }
        self._last_enforcement_fingerprint = fingerprint
        return result

    # --------------------------------------------------------------------- bans
    def ban_ip(
        self, ip: str, minutes: int = 60, reason: str = "管理员手动封禁", source: str = "manual"
    ) -> Dict[str, Any]:
        try:
            address = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError as exc:
            raise ValueError("不是合法的 IP 地址") from exc
        allowed, code = self.policy.check(address)
        if not allowed:
            raise ValueError("安全护栏阻止封禁：%s" % self.policy.reason_text(code))
        now = self.clock()
        minutes = max(1, min(int(minutes), 525600))
        expires_at = now + minutes * 60
        clean_reason = (reason or "管理员手动封禁").strip()[:300]
        self.store.put_ban(address, clean_reason, source, now, expires_at)
        self.risk.clear(address)
        self.limiter.reset(address)
        self._log(
            "keep",
            "ban.manual" if source == "manual" else "ban.%s" % source,
            "high",
            "手动封禁 %s，%d 分钟" % (address, minutes),
            ip=address,
            action="ban",
            details={
                "reason": clean_reason,
                "minutes": minutes,
                "expires_time": iso_time(expires_at),
                "source": source,
            },
            ts=now,
        )
        self._bump_fleet_policy()
        result = self.sync_enforcement()
        ban = self.store.get_ban(address, now=now)
        if ban is not None:
            ban["enforcement"] = result.detail
        return ban or {}

    def unban_ip(self, ip: str, reason: str = "admin_unban") -> Dict[str, Any]:
        try:
            address = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError as exc:
            raise ValueError("不是合法的 IP 地址") from exc
        now = self.clock()
        revoked = self.store.revoke_ban(address, reason, now=now)
        if revoked is None:
            return {"ok": False, "error": "当前没有生效中的封禁"}
        self.risk.clear(address)
        self.limiter.reset(address)
        self._log(
            "keep",
            "ban.revoked",
            "medium",
            "已解封 %s" % address,
            ip=address,
            action="unban",
            details={"reason": reason},
            ts=now,
        )
        self._bump_fleet_policy()
        result = self.sync_enforcement()
        return {"ok": True, "ip": address, "enforcement": result.detail}

    # ------------------------------------------------------------------ integrity
    def run_integrity_check(self) -> Dict[str, Any]:
        return self.integrity.check(now=self.clock())

    # -------------------------------------------------------------------- views
    def _layer_cards(self, now: float, since: float, integrity: Dict[str, Any], last_feed: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        prot = self.config.protection
        enforcement = self.enforcement_summary()
        blocked = self.store.count_events(since, types=["request.blocked"])
        throttled = self.store.count_events(since, types=["request.throttled"])
        deceived = self.store.count_events(since, types=["request.deceived"])
        integrity_events = self.store.count_events(since, types=["integrity.changed"])
        high_events = self.store.count_events(since, severity_at_least="high")
        auto_bans = self.store.count_events(since, types=["ban.auto"])
        integrity_state = integrity.get("status", "pending")
        integrity_map = {
            "clean": ("正常", "文件完整"),
            "baseline": ("正常", "基线已建立"),
            "changed": ("告警", "发现篡改"),
            "not_configured": ("待配置", "未设置监控目录"),
            "disabled": ("关闭", "监控已停用"),
            "pending": ("待检", "等待检查"),
        }
        integ_status, integ_label = integrity_map.get(integrity_state, ("观察", str(integrity_state)))
        feed_status = "正常" if last_feed else ("待同步" if self.config.feeds.enabled else "关闭")
        return [
            {
                "id": "outer_wall",
                "name": "边界防护",
                "tagline": "封禁名单 + WAF",
                "status": "运行中",
                "tone": "ok",
                "metric": "%d 次拦截" % blocked,
                "detail": "%d 个 IP 正在封禁 · %s" % (enforcement["active_bans"], enforcement["label"]),
                "count": blocked,
            },
            {
                "id": "moat",
                "name": "速率限制",
                "tagline": "令牌桶 + 延迟响应",
                "status": "运行中",
                "tone": "ok",
                "metric": "%d 次限流" % throttled,
                "detail": "容量 %d，每秒回补 %.2f；命中后累积风险分" % (prot.rate_capacity, prot.rate_refill_per_second),
                "count": throttled,
            },
            {
                "id": "barbican",
                "name": "诱饵检测",
                "tagline": "蜜罐路径 + 误导响应",
                "status": "已启用" if prot.honeypot_paths else "未配置",
                "tone": "ok" if prot.honeypot_paths else "warn",
                "metric": "%d 次诱捕" % deceived,
                "detail": "%d 个诱饵入口，触碰即记 100 风险分并自动封禁" % len(prot.honeypot_paths),
                "count": deceived,
            },
            {
                "id": "inner_wall",
                "name": "文件完整性",
                "tagline": "SHA-256 基线 + 变更告警",
                "status": integ_status,
                "tone": "alert" if integrity_state in {"changed"} else ("ok" if integrity_state in {"clean", "baseline"} else "warn"),
                "metric": "%d 个文件受保护" % int(integrity.get("files", 0) or 0),
                "detail": integrity.get("summary", "等待首次完整性检查"),
                "count": integrity_events,
            },
            {
                "id": "beacon",
                "name": "告警通知",
                "tagline": "告警队列 + Webhook",
                "status": "已接通" if self.config.beacon.webhook_url else "仅控制台",
                "tone": "ok",
                "metric": "%d 条高危事件" % high_events,
                "detail": "Webhook 已配置" if self.config.beacon.webhook_url else "使用控制台事件流；按需配置 Webhook",
                "count": high_events,
            },
            {
                "id": "keep",
                "name": "策略与情报",
                "tagline": "签名情报 + 自动规则更新",
                "status": feed_status,
                "tone": "ok" if last_feed else "warn",
                "metric": "%d 条规则" % len(self.rules.rules),
                "detail": "情报 v%s" % last_feed["version"] if last_feed else "等待首个签名情报包",
                "count": auto_bans,
            },
        ]

    def overview(self, now: Optional[float] = None) -> Dict[str, Any]:
        stamp = self.clock() if now is None else now
        since = stamp - 86400
        active_bans = self.store.active_bans(now=stamp)
        last_feed = self.store.last_feed()
        integrity = self.integrity.status()
        requests_24h = self.store.count_events(since, type_prefix="request.")
        blocked_24h = self.store.count_events(
            since, types=["request.blocked", "request.throttled", "request.deceived"]
        )
        high_24h = self.store.count_events(since, severity_at_least="high")
        auto_bans_24h = self.store.count_events(since, types=["ban.auto"])
        recent_high = self.store.count_events(stamp - 300, severity_at_least="high")
        if recent_high >= 4:
            threat = {"level": "alert", "label": "高风险", "detail": "近 5 分钟出现 %d 条高危事件" % recent_high}
        elif recent_high >= 1:
            threat = {"level": "guarded", "label": "需关注", "detail": "近 5 分钟出现 %d 条高危事件" % recent_high}
        else:
            threat = {"level": "calm", "label": "正常", "detail": "近 5 分钟无高危事件"}
        alert_summary = self.store.alert_summary()
        tokens = self.store.list_api_tokens()
        return {
            "name": "Citadel Security Operations",
            "version": __version__,
            "now": iso_time(stamp),
            "started_at": iso_time(self.started_at),
            "mode": self.config.mode,
            "demo": self.config.demo,
            "threat": threat,
            "alerts": alert_summary,
            "stats": {
                "requests_24h": requests_24h,
                "blocked_24h": blocked_24h,
                "allowed_24h": max(0, requests_24h - blocked_24h),
                "high_events_24h": high_24h,
                "auto_bans_24h": auto_bans_24h,
                "active_bans": len(active_bans),
                "risk_sources": self.risk.active_count(now=stamp),
                "open_alerts": alert_summary["by_status"]["open"],
                "acknowledged_alerts": alert_summary["by_status"]["acknowledged"],
            },
            "risk": {"active_sources": self.risk.active_count(now=stamp), "top": self.risk.top(now=stamp, limit=8)},
            "timeline": self.store.minute_series(stamp, minutes=20),
            "traffic_series": self.store.minute_breakdown(stamp, minutes=60),
            "top_attackers": self.store.recent_attackers(since, limit=5),
            "layers": self._layer_cards(stamp, since, integrity, last_feed),
            "feed": {
                "enabled": self.config.feeds.enabled,
                "last": last_feed,
                "version": last_feed["version"] if last_feed else None,
                "rules_total": len(self.rules.rules),
                "sync_seconds": self.config.feeds.sync_seconds,
            },
            "integrity": integrity,
            "enforcement": self.enforcement_summary(),
            "urls": {
                "gateway": self.gateway_url,
                "control": self.control_url,
                "protected": self.config.gateway.upstream or (str(self.config.gateway.demo_site) if self.config.gateway.demo_site else ""),
            },
            "beacon": {"enabled": bool(self.config.beacon.webhook_url)},
            "fleet": dict(self._fleet_status),
            "fleet_summary": self.fleet_summary(),
            "tokens": {"active": len([item for item in tokens if item["active"]]), "total": len(tokens)},
            "token_configured": True,
        }

    def list_events(
        self,
        limit: int = 80,
        ip: Optional[str] = None,
        layer: Optional[str] = None,
        min_severity: Optional[str] = None,
        types: Optional[List[str]] = None,
        node_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        items = self.store.list_events(limit=500, ip=ip, types=types, node_id=node_id)
        if layer:
            items = [item for item in items if item["layer"] == layer]
        if min_severity:
            threshold = SEVERITY_ORDER.get(min_severity, 0)
            items = [item for item in items if SEVERITY_ORDER.get(item["severity"], 0) >= threshold]
        return items[: max(1, min(int(limit), 500))]

    def list_bans(self, active_only: bool = False) -> List[Dict[str, Any]]:
        return self.store.list_bans(active_only=active_only, now=self.clock(), limit=500)

    def health_status(self) -> Dict[str, Any]:
        now = self.clock()
        try:
            self.store.ping()
            database = "ok"
        except Exception:
            database = "error"
        feed = self.store.last_feed()
        alert_summary = self.store.alert_summary()
        fleet_summary = self.fleet_summary()
        return {
            "ok": database == "ok",
            "name": "citadel-control",
            "version": __version__,
            "mode": self.config.mode,
            "fleet_role": self.config.fleet.role,
            "uptime_seconds": int(now - self.started_at),
            "checks": {
                "database": database,
                "enforcement": self.enforcer.mode,
                "feed": "ok" if feed else ("pending" if self.config.feeds.enabled else "disabled"),
                "active_alerts": alert_summary["active"],
                "nodes_online": fleet_summary["online"],
                "nodes_total": fleet_summary["total"],
            },
        }

    def metrics_text(self, now: Optional[float] = None) -> str:
        stamp = self.clock() if now is None else now
        since = stamp - 86400
        stats_counts = {
            "requests_24h": self.store.count_events(since, type_prefix="request."),
            "blocked_24h": self.store.count_events(
                since, types=["request.blocked", "request.throttled", "request.deceived"]
            ),
            "active_bans": len(self.store.active_bans(now=stamp)),
            "risk_sources": self.risk.active_count(now=stamp),
            "events_total": self.store.count_events(0, type_prefix=""),
        }
        alerts = self.store.alert_summary()
        feed = self.store.last_feed()
        integrity = self.integrity.status()
        fleet_summary = self.fleet_summary()
        metrics = [
            ("citadel_up", 1, "Whether the control plane is up"),
            ("citadel_requests_24h", stats_counts["requests_24h"], "HTTP requests processed in the last 24h"),
            ("citadel_blocked_24h", stats_counts["blocked_24h"], "Requests blocked, throttled or deceived in the last 24h"),
            ("citadel_active_bans", stats_counts["active_bans"], "Active IP bans"),
            ("citadel_risk_sources", stats_counts["risk_sources"], "Sources with active risk scores"),
            ("citadel_events_total", stats_counts["events_total"], "Stored events"),
            ("citadel_alerts_open", alerts["by_status"]["open"], "Open alerts"),
            ("citadel_alerts_acknowledged", alerts["by_status"]["acknowledged"], "Acknowledged alerts"),
            ("citadel_alerts_resolved", alerts["by_status"]["resolved"], "Resolved alerts"),
            ("citadel_rules_total", len(self.rules.rules), "Active WAF rules"),
            ("citadel_feed_version", feed["version"] if feed else 0, "Applied intelligence feed version"),
            ("citadel_integrity_files", int(integrity.get("files", 0) or 0), "Files tracked by integrity baseline"),
            ("citadel_integrity_changed", 1 if integrity.get("status") == "changed" else 0, "Integrity changes detected"),
            ("citadel_nodes_total", fleet_summary["total"], "Registered edge nodes"),
            ("citadel_nodes_online", fleet_summary["online"], "Edge nodes with fresh heartbeats"),
            ("citadel_nodes_offline", fleet_summary["offline"] + fleet_summary["pending"], "Edge nodes offline or waiting for heartbeat"),
            ("citadel_nodes_revoked", fleet_summary["revoked"], "Revoked edge nodes"),
            ("citadel_policy_revision", fleet_summary["policy_revision"], "Current center policy revision"),
        ]
        lines = []
        for name, value, help_text in metrics:
            lines.append("# HELP %s %s" % (name, help_text))
            lines.append("# TYPE %s gauge" % name)
            lines.append("%s %s" % (name, value))
        return "\n".join(lines) + "\n"

    def export_evidence(self, ip: str) -> Dict[str, Any]:
        try:
            address = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError as exc:
            raise ValueError("不是合法的 IP 地址") from exc
        events = self.list_events(limit=500, ip=address)
        events.sort(key=lambda item: item["id"])
        return {
            "schema": 1,
            "exported_at": iso_time(self.clock()),
            "ip": address,
            "current_ban": self.store.get_ban(address, now=self.clock()),
            "events": events,
            "note": "证据包仅含截断并脱敏后的请求摘要，不含管理员令牌或完整凭据。",
        }

    def poll_beacon(self) -> Dict[str, Any]:
        return self.beacon.poll_once()

    def purge_old(self) -> int:
        return self.store.purge_old(self.clock() - self.config.retention_days * 86400)

    def close(self) -> None:
        self.store.close()
