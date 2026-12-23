from __future__ import annotations

import http.client
import json
import threading
from contextlib import contextmanager
from typing import Any, Callable, Dict, Optional

from citadel.control import ControlServer
from citadel.gateway import GatewayServer
from citadel.service import Citadel
from tests.helpers import FakeClock, make_config


def _call(
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Any = None,
) -> tuple[int, Dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    outgoing = dict(headers or {})
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        outgoing.setdefault("Content-Type", "application/json")
    try:
        connection.request(method, path, body=payload, headers=outgoing)
        response = connection.getresponse()
        data = response.read()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, data
    finally:
        connection.close()


def _json(data: bytes) -> Any:
    return json.loads(data.decode("utf-8"))


@contextmanager
def running_gateway(tmp_path, configure: Optional[Callable[[Any], None]] = None):
    clock = FakeClock()
    config = make_config(tmp_path)
    if configure is not None:
        configure(config)
    service = Citadel(config, clock=clock)
    service.initialize()
    gateway = GatewayServer(service)
    gateway_thread = threading.Thread(target=gateway.serve_forever, daemon=True)
    gateway_thread.start()
    config.gateway.port = gateway.server_address[1]
    control = ControlServer(service)
    control_thread = threading.Thread(target=control.serve_forever, daemon=True)
    control_thread.start()
    config.control.port = control.server_address[1]
    try:
        yield service, gateway.server_address[1], control.server_address[1], clock
    finally:
        control.shutdown()
        control.server_close()
        gateway.shutdown()
        gateway.server_close()
        control_thread.join(timeout=2)
        gateway_thread.join(timeout=2)
        service.close()


def test_gateway_allows_normal_request_with_security_headers(tmp_path) -> None:
    with running_gateway(tmp_path) as (service, gateway_port, _control_port, _clock):
        status, headers, body = _call(gateway_port, "GET", "/")
        assert status == 200
        assert b"Protected demo site" in body
        assert headers["x-citadel-layer"] == "outer_wall"
        assert headers["x-citadel-decision"] == "allow"
        assert headers["x-citadel-mode"] == "demo"
        assert headers["x-content-type-options"] == "nosniff"
        allowed = [e for e in service.list_events(limit=100) if e["type"] == "request.allowed"]
        assert len(allowed) == 1


def test_gateway_honeypot_returns_decoy_and_bans_next_request(tmp_path) -> None:
    ip = "203.0.113.130"
    with running_gateway(tmp_path) as (service, gateway_port, _control_port, _clock):
        status, headers, body = _call(
            gateway_port, "GET", "/.env", headers={"X-Citadel-Client-IP": ip}
        )
        assert status == 200
        assert headers["x-citadel-layer"] == "barbican"
        assert headers["x-citadel-decision"] == "deceive"
        assert b"APP_KEY" in body and b"fabricated" in body
        assert service.store.get_ban(ip)["active"] is True

        status, headers, _body = _call(
            gateway_port, "GET", "/", headers={"X-Citadel-Client-IP": ip}
        )
        assert status == 403
        assert headers["x-citadel-layer"] == "outer_wall"
        assert headers["x-citadel-decision"] == "block"
        assert service.store.get_ban(ip)["source"] == "auto"


def test_gateway_waf_blocks_encoded_sqli(tmp_path) -> None:
    with running_gateway(tmp_path) as (service, gateway_port, _control_port, _clock):
        status, headers, _body = _call(
            gateway_port,
            "GET",
            "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
            headers={"X-Citadel-Client-IP": "203.0.113.131"},
        )
        assert status == 403
        assert headers["x-citadel-layer"] == "outer_wall"
        assert "core.sqli.union" in headers.get("x-citadel-rule-ids", "")
        blocked = [e for e in service.list_events(limit=100) if e["type"] == "request.blocked"]
        assert len(blocked) == 1
        assert blocked[0]["details"]["reason"] == "waf"


def test_gateway_oversized_body_is_rejected(tmp_path) -> None:
    def configure(config) -> None:
        config.gateway.max_body_bytes = 32

    with running_gateway(tmp_path, configure) as (_service, gateway_port, _control_port, _clock):
        status, _headers, body = _call(gateway_port, "POST", "/", body={"payload": "x" * 100})
        assert status == 413
        assert _json(body)["error"] == "payload_too_large"


def test_control_requires_token_and_exposes_dashboard(tmp_path) -> None:
    with running_gateway(tmp_path) as (service, gateway_port, control_port, _clock):
        status, _headers, body = _call(control_port, "GET", "/")
        assert status == 200
        assert b"<!doctype html>" in body.lower() or b"<html" in body.lower()
        # CSP comes from the server even though the HTML file is static.
        status, headers, _body = _call(control_port, "GET", "/")
        assert status == 200
        assert "script-src 'self'" in headers.get("content-security-policy", "")
        status, _headers, _body = _call(control_port, "GET", "/api/overview")
        assert status == 401
        token = service.token
        auth = {"Authorization": "Bearer " + token}
        status, _headers, body = _call(control_port, "GET", "/api/overview", headers=auth)
        assert status == 200
        overview = _json(body)
        assert overview["mode"] == "demo"
        assert len(overview["layers"]) == 6
        assert overview["stats"]["active_bans"] == 0
        assert token not in body.decode("utf-8")
        status, _headers, _body = _call(control_port, "GET", "/static/../control.py")
        assert status == 404
        assert gateway_port != control_port


def test_control_ban_unban_round_trip_and_guardrail(tmp_path) -> None:
    ip = "203.0.113.140"
    with running_gateway(tmp_path) as (service, gateway_port, control_port, _clock):
        auth = {"Authorization": "Bearer " + service.token}
        status, _headers, body = _call(
            control_port, "POST", "/api/ban", headers=auth, body={"ip": "127.0.0.1", "minutes": 10}
        )
        assert status == 400
        assert "安全护栏" in _json(body)["message"]

        status, _headers, body = _call(
            control_port,
            "POST",
            "/api/ban",
            headers=auth,
            body={"ip": ip, "minutes": 10, "reason": "dashboard test"},
        )
        assert status == 200
        assert _json(body)["ban"]["active"] is True
        status, headers, _body = _call(
            gateway_port, "GET", "/", headers={"X-Citadel-Client-IP": ip}
        )
        assert status == 403 and headers["x-citadel-decision"] == "block"

        status, _headers, body = _call(control_port, "POST", "/api/unban", headers=auth, body={"ip": ip})
        assert status == 200 and _json(body)["ok"] is True
        status, _headers, _body = _call(gateway_port, "GET", "/", headers={"X-Citadel-Client-IP": ip})
        assert status == 200

        status, _headers, body = _call(control_port, "GET", "/api/events?limit=50", headers=auth)
        assert status == 200
        kinds = {event["type"] for event in _json(body)["events"]}
        assert {"ban.manual", "ban.revoked", "request.blocked"}.issubset(kinds)


def test_dashboard_simulation_triggers_real_demo_pipeline(tmp_path) -> None:
    with running_gateway(tmp_path) as (service, _gateway_port, control_port, _clock):
        auth = {"Authorization": "Bearer " + service.token}
        status, _headers, body = _call(
            control_port, "POST", "/api/simulate", headers=auth, body={"kind": "honeypot"}
        )
        assert status == 200
        result = _json(body)
        assert result["ok"] is True
        assert result["ip"] == "203.0.113.69"
        assert result["status_counts"] == {"200": 1}
        assert result["active_ban"] is True
        status, _headers, body = _call(
            control_port,
            "GET",
            "/api/events?limit=30&ip=203.0.113.69",
            headers=auth,
        )
        kinds = {event["type"] for event in _json(body)["events"]}
        assert {"request.deceived", "ban.auto", "simulation.completed"}.issubset(kinds)

        second = _call(
            control_port, "POST", "/api/simulate", headers=auth, body={"kind": "honeypot"}
        )
        assert _json(second[2])["status_counts"] == {"403": 1}


def test_rate_drill_goes_from_200_to_429_to_403(tmp_path) -> None:
    def configure(config) -> None:
        config.protection.rate_capacity = 2
        config.protection.rate_refill_per_second = 0.0

    with running_gateway(tmp_path, configure) as (service, _gateway_port, control_port, _clock):
        auth = {"Authorization": "Bearer " + service.token}
        status, _headers, body = _call(
            control_port, "POST", "/api/simulate", headers=auth, body={"kind": "rate"}
        )
        assert status == 200
        result = _json(body)
        assert result["requests_sent"] == 12
        assert result["status_counts"] == {"200": 2, "429": 6, "403": 4}
        assert result["active_ban"] is True
        assert 429 in result["statuses"] and 403 in result["statuses"]
