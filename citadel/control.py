from __future__ import annotations

import json
import logging
import mimetypes
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlsplit

from .service import Citadel
from .simulator import Simulator


LOGGER = logging.getLogger("citadel.control")
STATIC_DIR = Path(__file__).resolve().parent / "static"
READ_ROLES = {"admin", "analyst", "viewer"}
OPERATOR_ROLES = {"admin", "analyst"}
ADMIN_ROLES = {"admin"}
INGEST_ROLES = {"admin", "ingest"}


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, service: Citadel):
        self.service = service
        self.simulator = (
            Simulator(service)
            if service.config.demo and service.config.fleet.role != "center"
            else None
        )
        super().__init__((service.config.control.host, service.config.control.port), ControlHandler)


class ControlHandler(BaseHTTPRequestHandler):
    server: ControlServer
    server_version = "CitadelControl"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        LOGGER.debug("%s - %s", self.client_address[0], fmt % args)

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        try:
            self._route(method)
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            LOGGER.exception("control request failed")
            self._json(500, {"error": "internal_error", "message": "控制台内部错误，请查看服务日志"})

    def _route(self, method: str) -> None:
        service = self.server.service
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)

        if method == "GET" and path == "/healthz":
            self._json(200, service.health_status())
            return
        if method == "GET" and path == "/readyz":
            self._json(200, service.health_status())
            return
        if method == "GET" and path == "/metrics":
            body = service.metrics_text().encode("utf-8")
            self._respond(200, body, "text/plain; version=0.0.4; charset=utf-8", {"Cache-Control": "no-store"})
            return
        if method == "GET" and (path == "/" or path.startswith("/static/")):
            self._serve_static(path)
            return
        if not path.startswith("/api/"):
            self._json(404, {"error": "not_found"})
            return

        if method == "POST" and path == "/api/node/enroll":
            header = self.headers.get("Authorization", "")
            supplied = header[len("Bearer ") :].strip() if header.startswith("Bearer ") else ""
            if not service.check_enrollment_token(supplied):
                self._json(
                    401,
                    {"error": "unauthorized", "message": "节点入网令牌无效"},
                    {"WWW-Authenticate": 'Bearer realm="citadel-enrollment"'},
                )
                return
            body = self._read_json()
            if body is None:
                return
            try:
                result = service.register_node(body, source_ip=self.client_address[0])
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, result)
            return

        principal = self._authenticate(service)
        if principal is None:
            self._json(
                401,
                {"error": "unauthorized", "message": "需要有效的 API 或控制台令牌"},
                {"WWW-Authenticate": 'Bearer realm="citadel-control"'},
            )
            return
        if method == "GET" and path == "/api/auth/me":
            self._json(200, {"principal": principal, "permissions": self._permissions(principal)})
            return
        if principal.get("role") == "node":
            if not path.startswith("/api/node/"):
                self._json(403, {"error": "forbidden", "message": "节点令牌只能访问 /api/node/*"})
                return
            self._route_node(method, path, query, service, principal)
            return
        if method == "GET":
            self._route_get(path, query, service, principal)
            return
        if method == "POST":
            self._route_post(path, service, principal)
            return
        self._json(405, {"error": "method_not_allowed"})

    def _route_node(
        self,
        method: str,
        path: str,
        query: Dict[str, Any],
        service: Citadel,
        principal: Dict[str, Any],
    ) -> None:
        node_id = str(principal["node_id"])
        if method == "GET" and path == "/api/node/policy":
            known_raw = query.get("known_revision", [None])[0]
            known: Optional[int] = None
            if known_raw not in {None, ""}:
                try:
                    known = int(known_raw)
                except (TypeError, ValueError):
                    known = None
            self._json(200, service.fleet_policy_snapshot(known_revision=known))
            return
        if method == "POST" and path == "/api/node/heartbeat":
            body = self._read_json()
            if body is None:
                return
            try:
                result = service.record_node_heartbeat(
                    node_id, body, source_ip=self.client_address[0]
                )
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, result)
            return
        if method == "POST" and path == "/api/node/events":
            body = self._read_json(max_bytes=262144)
            if body is None:
                return
            try:
                result = service.ingest_node_events(node_id, body.get("events"))
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, result)
            return
        self._json(404, {"error": "not_found"})

    @staticmethod
    def _permissions(principal: Dict[str, Any]) -> Dict[str, bool]:
        role = principal.get("role")
        return {
            "read": role in READ_ROLES,
            "operate": role in OPERATOR_ROLES,
            "admin": role in ADMIN_ROLES,
            "ingest": role in INGEST_ROLES,
        }

    def _route_get(self, path: str, query: Dict[str, Any], service: Citadel, principal: Dict[str, Any]) -> None:
        if principal["role"] not in READ_ROLES:
            self._json(403, {"error": "forbidden", "message": "当前令牌角色不能读取运营数据"})
            return
        if path == "/api/overview":
            self._json(200, service.overview())
            return
        if path == "/api/events":
            limit = self._positive_int(query.get("limit", ["200"])[0], 200, 1, 500)
            ip = query.get("ip", [None])[0] or None
            layer = query.get("layer", [None])[0] or None
            severity = query.get("min_severity", [None])[0] or None
            node_id = query.get("node_id", [None])[0] or None
            items = service.list_events(
                limit=limit, ip=ip, layer=layer, min_severity=severity, node_id=node_id
            )
            self._json(200, {"events": items, "count": len(items)})
            return
        if path == "/api/alerts":
            status = query.get("status", [None])[0] or None
            severity = query.get("severity", [None])[0] or None
            limit = self._positive_int(query.get("limit", ["200"])[0], 200, 1, 500)
            node_id = query.get("node_id", [None])[0] or None
            self._json(
                200,
                {
                    "alerts": service.list_alerts(
                        status=status, severity=severity, limit=limit, node_id=node_id
                    ),
                    "summary": service.store.alert_summary(),
                },
            )
            return
        if path == "/api/bans":
            active_only = query.get("active_only", ["0"])[0] in {"1", "true", "yes"}
            self._json(200, {"bans": service.list_bans(active_only=active_only)})
            return
        if path == "/api/feed":
            self._json(200, service.feed_details())
            return
        if path == "/api/allowlist":
            self._json(
                200,
                {
                    "allowlist": service.list_allowlist(),
                    "note": "allowlist 优先级高于封禁；来自配置文件的静态项不能在控制台移除。",
                },
            )
            return
        if path == "/api/tokens":
            if principal["role"] not in ADMIN_ROLES:
                self._json(403, {"error": "forbidden", "message": "只有管理员令牌可以管理 API 令牌"})
                return
            self._json(200, {"tokens": service.list_api_tokens()})
            return
        if path == "/api/evidence":
            ip = query.get("ip", [""])[0]
            try:
                payload = service.export_evidence(ip)
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, payload)
            return
        if path == "/api/integrity":
            self._json(200, service.integrity.status())
            return
        if path == "/api/nodes":
            self._json(
                200,
                {"nodes": service.list_nodes(), "summary": service.fleet_summary()},
            )
            return
        self._json(404, {"error": "not_found"})

    def _route_post(self, path: str, service: Citadel, principal: Dict[str, Any]) -> None:
        role = principal["role"]
        if path == "/api/ingest/events":
            if role not in INGEST_ROLES:
                self._json(403, {"error": "forbidden", "message": "当前令牌没有事件接入权限"})
                return
            body = self._read_json(max_bytes=131072)
            if body is None:
                return
            try:
                result = service.ingest_events(
                    str(body.get("source", "")),
                    body.get("events"),
                    actor=principal["name"],
                )
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, result)
            return

        if path == "/api/sync":
            if role not in ADMIN_ROLES:
                self._json(403, {"error": "forbidden", "message": "只有管理员可以同步情报"})
                return
            self._json(200, service.sync_feed(trigger="dashboard"))
            return
        if path == "/api/integrity/check":
            if role not in OPERATOR_ROLES:
                self._json(403, {"error": "forbidden", "message": "当前令牌没有执行巡检的权限"})
                return
            self._json(200, service.run_integrity_check())
            return
        if path == "/api/simulate":
            if role not in OPERATOR_ROLES:
                self._json(403, {"error": "forbidden", "message": "当前令牌没有演练权限"})
                return
            if self.server.simulator is None or not service.config.demo:
                self._json(403, {"error": "demo_only", "message": "演练接口只在 demo 模式开放"})
                return
            body = self._read_json()
            if body is None:
                return
            kind = str(body.get("kind", ""))
            supplied_ip = body.get("ip")
            try:
                result = self.server.simulator.run(kind, str(supplied_ip) if supplied_ip else None)
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, result)
            return
        if path == "/api/alerts/update":
            if role not in OPERATOR_ROLES:
                self._json(403, {"error": "forbidden", "message": "当前令牌没有告警处置权限"})
                return
            body = self._read_json()
            if body is None:
                return
            try:
                alert_id = int(body.get("id"))
                updated = service.update_alert(
                    alert_id,
                    status=body.get("status") if "status" in body else None,
                    assignee=body.get("assignee") if "assignee" in body else None,
                    note=body.get("note") if "note" in body else None,
                    actor=principal["name"],
                )
            except (TypeError, ValueError) as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            if updated is None:
                self._json(404, {"error": "not_found", "message": "告警不存在"})
                return
            self._json(200, {"ok": True, "alert": updated})
            return
        if path == "/api/allowlist":
            if role not in ADMIN_ROLES:
                self._json(403, {"error": "forbidden", "message": "只有管理员可以修改白名单"})
                return
            body = self._read_json()
            if body is None:
                return
            try:
                result = service.add_allowlist(str(body.get("network", "")), str(body.get("note") or ""))
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, {"ok": True, **result})
            return
        if path == "/api/allowlist/remove":
            if role not in ADMIN_ROLES:
                self._json(403, {"error": "forbidden", "message": "只有管理员可以修改白名单"})
                return
            body = self._read_json()
            if body is None:
                return
            try:
                service.remove_allowlist(str(body.get("network", "")))
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, {"ok": True})
            return
        if path == "/api/tokens":
            if role not in ADMIN_ROLES:
                self._json(403, {"error": "forbidden", "message": "只有管理员可以创建 API 令牌"})
                return
            body = self._read_json()
            if body is None:
                return
            try:
                result = service.create_api_token(str(body.get("name", "")), str(body.get("role", "")))
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, {"ok": True, **result})
            return
        if path == "/api/tokens/revoke":
            if role not in ADMIN_ROLES:
                self._json(403, {"error": "forbidden", "message": "只有管理员可以吊销 API 令牌"})
                return
            body = self._read_json()
            if body is None:
                return
            try:
                record = service.revoke_api_token(int(body.get("id")))
            except (TypeError, ValueError) as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, {"ok": True, "token": record})
            return
        if path == "/api/nodes/revoke":
            if role not in ADMIN_ROLES:
                self._json(403, {"error": "forbidden", "message": "只有管理员可以吊销节点"})
                return
            body = self._read_json()
            if body is None:
                return
            try:
                node = service.revoke_node(str(body.get("node_id", "")))
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, {"ok": True, "node": node})
            return

        body = self._read_json()
        if body is None:
            return
        if path == "/api/ban":
            if role not in OPERATOR_ROLES:
                self._json(403, {"error": "forbidden", "message": "当前令牌没有封禁权限"})
                return
            try:
                minutes = int(body.get("minutes", 60))
                reason = str(body.get("reason") or "管理员手动封禁")
                ban = service.ban_ip(str(body.get("ip", "")), minutes=minutes, reason=reason)
            except (ValueError, TypeError) as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200, {"ok": True, "ban": ban})
            return
        if path == "/api/unban":
            if role not in OPERATOR_ROLES:
                self._json(403, {"error": "forbidden", "message": "当前令牌没有解封权限"})
                return
            try:
                result = service.unban_ip(str(body.get("ip", "")))
            except ValueError as exc:
                self._json(400, {"error": "bad_request", "message": str(exc)})
                return
            self._json(200 if result.get("ok") else 404, result)
            return
        self._json(404, {"error": "not_found"})

    def _authenticate(self, service: Citadel) -> Optional[Dict[str, Any]]:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        supplied = header[len("Bearer ") :].strip()
        if not supplied:
            return None
        token_principal = service.authenticate_token(supplied)
        if token_principal is not None:
            return token_principal
        return service.authenticate_node_token(supplied)

    def _read_json(self, max_bytes: int = 65536) -> Optional[Dict[str, Any]]:
        length_header = self.headers.get("Content-Length", "0")
        try:
            length = int(length_header)
        except ValueError:
            self._json(400, {"error": "bad_request", "message": "Content-Length 无效"})
            return None
        if length < 0 or length > max_bytes:
            self._json(413, {"error": "payload_too_large"})
            return None
        raw = self.rfile.read(length) if length else b"{}"
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "bad_request", "message": "请求体必须是 JSON"})
            return None
        if not isinstance(value, dict):
            self._json(400, {"error": "bad_request", "message": "JSON 根节点必须是对象"})
            return None
        return value

    @staticmethod
    def _positive_int(raw: str, default: int, low: int, high: int) -> int:
        try:
            return max(low, min(high, int(raw)))
        except (TypeError, ValueError):
            return default

    def _serve_static(self, path: str) -> None:
        if path == "/":
            relative = "index.html"
        elif path.startswith("/static/"):
            relative = path[len("/static/") :]
        else:
            self._json(404, {"error": "not_found"})
            return
        if not relative or ".." in relative or relative.startswith("/"):
            self._json(404, {"error": "not_found"})
            return
        target = (STATIC_DIR / relative).resolve()
        try:
            target.relative_to(STATIC_DIR.resolve())
        except ValueError:
            self._json(404, {"error": "not_found"})
            return
        if not target.is_file():
            self._json(404, {"error": "not_found"})
            return
        data = target.read_bytes()
        content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in {"application/javascript", "application/json"}:
            content_type += "; charset=utf-8"
        extra = {
            "Cache-Control": "no-store",
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
            ),
        }
        self._respond(200, data, content_type, extra)

    def _json(self, status: int, payload: Any, extra: Optional[Dict[str, str]] = None) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {"Cache-Control": "no-store"}
        if extra:
            headers.update(extra)
        self._respond(status, body, "application/json; charset=utf-8", headers)

    def _respond(self, status: int, body: bytes, content_type: str, extra: Optional[Dict[str, str]] = None) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


def run_control(service: Citadel) -> ControlServer:
    server = ControlServer(service)
    thread = threading.Thread(target=server.serve_forever, name="citadel-control", daemon=True)
    thread.start()
    return server
