from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlsplit

from .models import Decision, RequestView
from .service import Citadel


LOGGER = logging.getLogger("citadel.gateway")
HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}
SPOOFABLE_FORWARD_HEADERS = {"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "forwarded", "x-real-ip"}


def _normalise_address(raw: str) -> str:
    address = ipaddress.ip_address(raw.strip())
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


class GatewayServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, service: Citadel):
        self.service = service
        self.trusted_proxies = [
            ipaddress.ip_network(value, strict=False)
            for value in service.config.gateway.trusted_proxies
        ]
        super().__init__((service.config.gateway.host, service.config.gateway.port), GatewayHandler)


class GatewayHandler(BaseHTTPRequestHandler):
    server: GatewayServer
    server_version = "Citadel"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        LOGGER.debug("%s - %s", self.client_address[0], fmt % args)

    def do_GET(self) -> None:
        self._handle()

    def do_HEAD(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def do_PUT(self) -> None:
        self._handle()

    def do_PATCH(self) -> None:
        self._handle()

    def do_DELETE(self) -> None:
        self._handle()

    def do_OPTIONS(self) -> None:
        self._handle()

    def do_TRACE(self) -> None:
        self._handle()

    def do_CONNECT(self) -> None:
        self._handle()

    # ---------------------------------------------------------------- request
    def _client_ip(self) -> str:
        peer_raw = str(self.client_address[0])
        try:
            peer = _normalise_address(peer_raw)
        except ValueError:
            peer = peer_raw
        gw = self.server.service.config.gateway
        if gw.trust_client_ip_header and self.server.service.config.demo and peer in {"127.0.0.1", "::1"}:
            supplied = self.headers.get("X-Citadel-Client-IP")
            if supplied:
                try:
                    return _normalise_address(supplied)
                except ValueError:
                    return peer
        if self.server.trusted_proxies and peer not in {"", "unknown"}:
            try:
                peer_address = ipaddress.ip_address(peer)
            except ValueError:
                return peer
            if any(peer_address in network for network in self.server.trusted_proxies):
                candidates: List[str] = []
                for raw in self.headers.get("X-Forwarded-For", "").split(","):
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        candidates.append(_normalise_address(raw))
                    except ValueError:
                        continue
                if candidates:
                    for candidate in reversed(candidates):
                        address = ipaddress.ip_address(candidate)
                        if not any(address in network for network in self.server.trusted_proxies):
                            return candidate
                    return candidates[0]
        return peer

    def _read_body(self) -> Tuple[Optional[bytes], Optional[str]]:
        header = self.headers.get("Content-Length")
        if header is None:
            return b"", None
        try:
            length = int(header)
        except ValueError:
            return None, "invalid-content-length"
        if length < 0:
            return None, "invalid-content-length"
        if length > self.server.service.config.gateway.max_body_bytes:
            return None, "body-too-large"
        return self.rfile.read(length), None

    def _handle(self) -> None:
        service = self.server.service
        try:
            body_bytes, body_error = self._read_body()
        except (OSError, ValueError):
            body_bytes, body_error = None, "body-read-error"
        if body_error == "body-too-large":
            self.close_connection = True
            self._respond(413, b'{"error":"payload_too_large"}', "application/json; charset=utf-8", service=service)
            return
        if body_error:
            self._respond(400, b'{"error":"bad_request"}', "application/json; charset=utf-8", service=service)
            return
        if len(self.path) > 16384:
            self._respond(414, b'{"error":"uri_too_long"}', "application/json; charset=utf-8", service=service)
            return
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            self._respond(400, b'{"error":"bad_request"}', "application/json; charset=utf-8", service=service)
            return
        path = parsed.path or "/"
        query = parsed.query
        headers: Dict[str, str] = {}
        for key, value in self.headers.items():
            headers[key.lower()] = value
        view = RequestView(
            ip=self._client_ip(),
            method=self.command,
            path=path,
            query=query,
            headers=headers,
            body=(body_bytes or b"").decode("utf-8", errors="replace")[:65536],
        )
        decision = service.engine.evaluate(view)
        if decision.ban_created is not None:
            service.sync_enforcement()
        if decision.delay_ms > 0:
            time.sleep(min(decision.delay_ms, 5000) / 1000.0)
        base_headers = self._decision_headers(service, decision)

        if decision.action == "block":
            self._respond(
                decision.status,
                json.dumps({"error": "forbidden", "message": "请求已被安全网关拦截"}).encode("utf-8"),
                "application/json; charset=utf-8",
                headers=base_headers,
                service=service,
            )
            return
        if decision.action == "throttle":
            headers_with_retry = dict(base_headers)
            headers_with_retry["Retry-After"] = str(max(1, decision.retry_after))
            self._respond(
                429,
                json.dumps(
                    {
                        "error": "too_many_requests",
                        "message": "请求过于频繁，请稍后再试",
                        "retry_after": max(1, decision.retry_after),
                    }
                ).encode("utf-8"),
                "application/json; charset=utf-8",
                headers=headers_with_retry,
                service=service,
            )
            return
        if decision.action == "deceive":
            content_type, body = self._decoy(path, query)
            self._respond(
                decision.status,
                body,
                content_type,
                headers=base_headers,
                service=service,
            )
            return
        if not decision.allowed:
            self._respond(
                400,
                b'{"error":"bad_request"}',
                "application/json; charset=utf-8",
                headers=base_headers,
                service=service,
            )
            return
        if self.command == "CONNECT":
            self._respond(
                403,
                b'{"error":"forbidden"}',
                "application/json; charset=utf-8",
                headers=base_headers,
                service=service,
            )
            return
        if service.config.gateway.upstream:
            self._proxy(service, view, body_bytes or b"", base_headers)
        else:
            self._serve_demo(service, path, query, base_headers)

    @staticmethod
    def _decision_headers(service: Citadel, decision: Decision) -> Dict[str, str]:
        headers = {
            "X-Citadel-Layer": decision.layer,
            "X-Citadel-Decision": decision.action,
        }
        if service.config.demo:
            headers["X-Citadel-Risk"] = str(decision.risk_score)
            if decision.rule_ids:
                headers["X-Citadel-Rule-Ids"] = ",".join(decision.rule_ids[:5])
        return headers

    # --------------------------------------------------------------- responder
    def _respond(
        self,
        status: int,
        body: bytes,
        content_type: str,
        headers: Optional[Dict[str, str]] = None,
        service: Optional[Citadel] = None,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            if service is not None and service.config.demo:
                self.send_header("X-Citadel-Mode", "demo")
            elif service is not None:
                self.send_header("X-Citadel-Mode", "production")
            for key, value in (headers or {}).items():
                if key.lower() in {"content-type", "content-length", "connection"}:
                    continue
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _serve_demo(self, service: Citadel, path: str, query: str, headers: Dict[str, str]) -> None:
        site = service.config.gateway.demo_site
        if path in {"/", "/index.html"} and self.command in {"GET", "HEAD"}:
            if site is None or not site.is_file():
                self._respond(503, "受保护演示站点尚未配置。".encode("utf-8"), "text/plain; charset=utf-8", headers, service)
                return
            try:
                data = site.read_bytes()
            except OSError:
                self._respond(503, "受保护演示站点暂时不可用。".encode("utf-8"), "text/plain; charset=utf-8", headers, service)
                return
            self._respond(200, data, "text/html; charset=utf-8", headers, service)
            return
        if path == "/favicon.ico":
            self._respond(204, b"", "image/x-icon", headers, service)
            return
        if path == "/robots.txt":
            self._respond(200, b"User-agent: *\nDisallow:\n", "text/plain; charset=utf-8", headers, service)
            return
        if self.command not in {"GET", "HEAD"}:
            self._respond(405, b'{"error":"method_not_allowed"}', "application/json; charset=utf-8", headers, service)
            return
        self._respond(
            404,
            b'<!doctype html><meta charset="utf-8"><title>404</title><h1>404</h1><p>This is not the gate you are looking for.</p>',
            "text/html; charset=utf-8",
            headers,
            service,
        )

    @staticmethod
    def _decoy(path: str, query: str) -> Tuple[str, bytes]:
        """Pure fiction. Nothing returned here is read from a real credential store."""
        lowered = path.lower()
        if any(token in lowered for token in (".env", "config", "actuator", "server-status")):
            fake_key = secrets.token_urlsafe(24)
            body = (
                "APP_NAME=internal-portal\n"
                "APP_ENV=production\n"
                "APP_DEBUG=false\n"
                "APP_KEY=base64:%s\n"
                "DB_HOST=10.0.0.12\n"
                "DB_DATABASE=portal\n"
                "DB_USERNAME=portal_ro\n"
                "DB_PASSWORD=%s\n"
                "CACHE_DRIVER=redis\n"
                "# Decoy file generated by Citadel; all values are fabricated.\n"
                % (fake_key, secrets.token_hex(12))
            )
            return "text/plain; charset=utf-8", body.encode("utf-8")
        token = secrets.token_urlsafe(16)
        body = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            "<title>Operations Console</title>"
            "<style>body{font:15px system-ui;background:#0d1117;color:#d9e1ea;display:grid;place-items:center;height:100vh;margin:0}"
            "form{width:320px;padding:28px;border:1px solid #2b3643;border-radius:12px;background:#131a22}"
            "h1{font-size:19px;margin:0 0 5px}p{color:#788797;font-size:13px}input{box-sizing:border-box;width:100%;padding:10px;margin:6px 0;background:#0b1117;border:1px solid #354352;color:#fff;border-radius:6px}"
            "button{width:100%;padding:10px;margin-top:10px;border:0;border-radius:6px;background:#cc5a3f;color:white;font-weight:600}</style></head>"
            "<body><form method=\"post\" action=\"%s\"><h1>Operations Console</h1><p>Restricted area — authorised staff only</p>"
            "<input name=\"username\" placeholder=\"Username\" autocomplete=\"off\"><input type=\"password\" name=\"password\" placeholder=\"Password\">"
            "<button type=\"submit\">Sign in</button><input type=\"hidden\" name=\"nonce\" value=\"%s\"></form></body></html>"
            % (path, token)
        )
        return "text/html; charset=utf-8", body.encode("utf-8")

    # ------------------------------------------------------------------ proxy
    def _proxy(self, service: Citadel, view: RequestView, raw_body: bytes, citadel_headers: Dict[str, str]) -> None:
        base = urlparse(service.config.gateway.upstream or "")
        connection_cls = http.client.HTTPSConnection if base.scheme == "https" else http.client.HTTPConnection
        connection: Optional[http.client.HTTPConnection] = None
        try:
            host = base.hostname or ""
            port = base.port or (443 if base.scheme == "https" else 80)
            if base.scheme == "https":
                connection = http.client.HTTPSConnection(
                    host, port, timeout=15, context=ssl.create_default_context()
                )
            else:
                connection = http.client.HTTPConnection(host, port, timeout=15)
            target = (base.path.rstrip("/") if base.path else "") + view.path
            if view.query:
                target += "?" + view.query
            forwarded: Dict[str, str] = {}
            for key, value in self.headers.items():
                lowered = key.lower()
                if lowered in HOP_HEADERS or lowered in SPOOFABLE_FORWARD_HEADERS:
                    continue
                if lowered.startswith("x-citadel-") or lowered in {"content-length", "host"}:
                    continue
                forwarded[key] = value
            forwarded["Host"] = base.netloc
            forwarded["X-Forwarded-For"] = view.ip
            forwarded["X-Forwarded-Proto"] = "http"
            forwarded["X-Forwarded-Host"] = self.headers.get("Host", "")
            if raw_body or view.method in {"POST", "PUT", "PATCH"}:
                forwarded["Content-Length"] = str(len(raw_body))
            connection.request(view.method, target, body=raw_body if raw_body else None, headers=forwarded)
            response = connection.getresponse()
            body = response.read(5 * 1024 * 1024 + 1)
            if len(body) > 5 * 1024 * 1024:
                self._respond(502, b'{"error":"upstream_response_too_large"}', "application/json; charset=utf-8", citadel_headers, service)
                return
            headers = dict(citadel_headers)
            for key, value in response.getheaders():
                lowered = key.lower()
                if lowered in HOP_HEADERS or lowered in {"content-length", "server", "date"}:
                    continue
                headers[key] = value
            self._respond(
                response.status,
                body,
                response.getheader("Content-Type") or "application/octet-stream",
                headers,
                service,
            )
        except (OSError, http.client.HTTPException) as exc:
            service._log(
                "outer_wall",
                "upstream.error",
                "high",
                "受保护上游暂时不可用",
                ip=view.ip,
                action="error",
                details={"error": str(exc)[:200], "path": view.path[:200]},
            )
            self._respond(
                502,
                b'{"error":"bad_gateway"}',
                "application/json; charset=utf-8",
                citadel_headers,
                service,
            )
        finally:
            if connection is not None:
                connection.close()


def run_gateway(service: Citadel) -> GatewayServer:
    server = GatewayServer(service)
    thread = threading.Thread(target=server.serve_forever, name="citadel-gateway", daemon=True)
    thread.start()
    return server
