from __future__ import annotations

import json

import pytest

from citadel.config import Config, load_config
from citadel.models import RequestView
from citadel.service import Citadel
from tests.helpers import FakeClock, PROJECT_ROOT, make_config
from tests.test_gateway_control import _call, _json, running_gateway


ATTACK_QUERY = "q=1' UNION SELECT username,password FROM users--"


def test_high_events_create_grouped_alerts_and_can_be_triaged(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        ip = "203.0.113.201"
        attack = RequestView(ip, "GET", "/search", ATTACK_QUERY, {"user-agent": "Mozilla/5.0"})
        service.engine.evaluate(attack)
        service.engine.evaluate(attack)
        alerts = service.list_alerts()
        blocked = [item for item in alerts if item["type"] == "request.blocked"]
        assert len(blocked) == 1
        assert blocked[0]["occurrences"] == 2
        assert blocked[0]["status"] == "open"
        assert any(item["type"] == "ban.auto" for item in alerts)
        summary = service.store.alert_summary()
        assert summary["by_status"]["open"] == len(alerts)

        updated = service.update_alert(
            blocked[0]["id"],
            status="acknowledged",
            assignee="analyst@example.test",
            note="investigating source",
            actor="tester",
        )
        assert updated["status"] == "acknowledged"
        assert updated["assignee"] == "analyst@example.test"
        assert updated["note"] == "investigating source"
        resolved = service.update_alert(blocked[0]["id"], status="resolved", actor="tester")
        assert resolved["status"] == "resolved"
        assert service.store.alert_summary()["by_status"]["resolved"] == 1
        with pytest.raises(ValueError):
            service.update_alert(blocked[0]["id"], status="ignored")
        assert service.update_alert(999999, status="resolved") is None
    finally:
        service.close()


def test_scoped_api_tokens_authenticate_and_revoke(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        created = service.create_api_token("automation", "analyst")
        raw = created["token"]
        record = created["record"]
        assert raw.startswith("ct_ana_")
        assert record["role"] == "analyst"
        principal = service.authenticate_token(raw)
        assert principal["role"] == "analyst"
        assert principal["name"] == "automation"
        assert service.authenticate_token("ct_bad_token") is None
        assert service.authenticate_token(service.token)["role"] == "admin"
        assert any(item["id"] == record["id"] and item["active"] for item in service.list_api_tokens())
        service.revoke_api_token(record["id"])
        assert service.authenticate_token(raw) is None
        with pytest.raises(ValueError):
            service.create_api_token("bad role", "owner")
    finally:
        service.close()


def test_allowlist_is_persisted_overrides_bans_and_revokes_covered_ips(tmp_path) -> None:
    clock = FakeClock()
    service = Citadel(make_config(tmp_path), clock=clock)
    try:
        ip = "203.0.113.44"
        service.ban_ip(ip, minutes=30, reason="test")
        result = service.add_allowlist("203.0.113.0/24", "office egress")
        assert result["revoked_bans"] == [ip]
        assert service.store.get_ban(ip)["active"] is False
        assert service.policy.allowlisted("203.0.113.200") is True
        decision = service.engine.evaluate(
            RequestView("203.0.113.200", "GET", "/search", ATTACK_QUERY, {"user-agent": "Mozilla/5.0"})
        )
        assert decision.allowed is True
        assert service.list_allowlist()[0]["network"] == "203.0.113.0/24"
        service.remove_allowlist("203.0.113.0/24")
        assert service.policy.allowlisted("203.0.113.200") is False
        with pytest.raises(ValueError):
            service.add_allowlist("0.0.0.0/0")
        with pytest.raises(ValueError):
            service.remove_allowlist("192.0.2.0/24")
    finally:
        service.close()


def test_ingest_events_validates_and_creates_alerts(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        result = service.ingest_events(
            "edr-agent-01",
            [
                {
                    "type": "auth.failure",
                    "severity": "high",
                    "ip": "203.0.113.77",
                    "message": "SSH brute force",
                    "details": {"user": "root", "attempts": 20},
                }
            ],
            actor="agent-token",
        )
        assert result["accepted"] == 1
        events = service.store.list_events(limit=20)
        ingested = [event for event in events if event["type"] == "ingest.auth.failure"]
        assert len(ingested) == 1
        assert ingested[0]["layer"] == "ingest"
        assert ingested[0]["details"]["source"] == "edr-agent-01"
        assert any(alert["type"] == "ingest.auth.failure" for alert in service.list_alerts())
        with pytest.raises(ValueError):
            service.ingest_events("x", [])
        with pytest.raises(ValueError):
            service.ingest_events("x", [{"type": "Bad Type", "severity": "high"}])
        with pytest.raises(ValueError):
            service.ingest_events("x", [{"type": "ok", "severity": "extreme"}])
    finally:
        service.close()


def test_health_and_prometheus_metrics(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        health = service.health_status()
        assert health["ok"] is True
        assert health["checks"]["database"] == "ok"
        metrics = service.metrics_text()
        for metric in [
            "citadel_up 1", "citadel_active_bans", "citadel_alerts_open", "citadel_rules_total 12",
            "citadel_nodes_total 0", "citadel_policy_revision 0",
        ]:
            assert metric in metrics
        assert "# TYPE citadel_requests_24h gauge" in metrics
    finally:
        service.close()


def test_http_rbac_token_management_and_ingest(tmp_path) -> None:
    with running_gateway(tmp_path) as (service, _gateway_port, control_port, _clock):
        admin = {"Authorization": "Bearer " + service.token}
        analyst_token = service.create_api_token("ci-bot", "analyst")["token"]
        viewer_token = service.create_api_token("readonly", "viewer")["token"]
        ingest_token = service.create_api_token("edr-fleet", "ingest")["token"]
        analyst = {"Authorization": "Bearer " + analyst_token}
        viewer = {"Authorization": "Bearer " + viewer_token}
        ingest = {"Authorization": "Bearer " + ingest_token}

        assert _call(control_port, "GET", "/api/overview", headers=viewer)[0] == 200
        assert _call(control_port, "POST", "/api/ban", headers=viewer, body={"ip": "203.0.113.120"})[0] == 403
        assert _call(control_port, "GET", "/api/tokens", headers=viewer)[0] == 403
        status, _headers, _body = _call(
            control_port, "POST", "/api/ban", headers=analyst, body={"ip": "203.0.113.120", "minutes": 5}
        )
        assert status == 200
        status, _headers, body = _call(control_port, "GET", "/api/alerts", headers=viewer)
        assert status == 200 and "alerts" in _json(body)

        status, _headers, body = _call(
            control_port,
            "POST",
            "/api/tokens",
            headers=admin,
            body={"name": "from-http", "role": "analyst"},
        )
        assert status == 200
        created = _json(body)
        assert created["token"].startswith("ct_ana_")
        assert created["record"]["name"] == "from-http"

        status, _headers, body = _call(
            control_port,
            "POST",
            "/api/ingest/events",
            headers=ingest,
            body={
                "source": "agent-01",
                "events": [
                    {
                        "type": "firewall.deny",
                        "severity": "high",
                        "ip": "203.0.113.205",
                        "message": "blocked by upstream firewall",
                        "details": {"port": 22},
                    }
                ],
            },
        )
        assert status == 200
        assert _json(body)["accepted"] == 1
        assert _call(
            control_port,
            "POST",
            "/api/alerts/update",
            headers=ingest,
            body={"id": 1, "status": "resolved"},
        )[0] == 403
        events = _call(control_port, "GET", "/api/events?limit=50", headers=viewer)
        assert any(event["type"] == "ingest.firewall.deny" for event in _json(events[2])["events"])
        status, _headers, body = _call(control_port, "GET", "/metrics")
        assert status == 200 and b"citadel_up 1" in body
        status, headers, _body = _call(control_port, "GET", "/api/overview", headers=viewer)
        assert status == 200 and headers.get("cache-control") == "no-store"

        status, _headers, body = _call(
            control_port,
            "POST",
            "/api/alerts/update",
            headers=analyst,
            body={"id": 1, "status": "acknowledged", "assignee": "soc", "note": "triage"},
        )
        assert status == 200
        assert _json(body)["alert"]["status"] == "acknowledged"

        status, _headers, _body = _call(
            control_port, "POST", "/api/tokens/revoke", headers=admin, body={"id": created["record"]["id"]}
        )
        assert status == 200
        assert _call(control_port, "GET", "/api/overview", headers={"Authorization": "Bearer " + created["token"]})[0] == 401


def test_trusted_proxy_header_resolution(tmp_path) -> None:
    def configure(config):
        config.mode = "production"
        config.gateway.trust_client_ip_header = False
        config.gateway.trusted_proxies = ["127.0.0.1/32"]

    with running_gateway(tmp_path, configure) as (service, gateway_port, _control_port, _clock):
        status, _headers, _body = _call(
            gateway_port,
            "GET",
            "/",
            headers={"X-Forwarded-For": "198.51.100.30, 8.8.8.8, 127.0.0.1"},
        )
        assert status == 200
        events = service.store.list_events(limit=10, types=["request.allowed"])
        assert events and events[0]["ip"] == "8.8.8.8"


def test_remote_control_requires_explicit_production_opt_in(tmp_path) -> None:
    raw = json.loads((PROJECT_ROOT / "config.demo.json").read_text(encoding="utf-8"))
    raw["control"]["host"] = "0.0.0.0"
    raw["control"]["allow_remote"] = False
    with pytest.raises(ValueError):
        Config.from_mapping(raw, tmp_path)
    raw["control"]["allow_remote"] = True
    with pytest.raises(ValueError):  # demo mode is never allowed to bind a remote control plane
        Config.from_mapping(raw, tmp_path)
    raw["mode"] = "production"
    raw["gateway"]["trust_client_ip_header"] = False
    config = Config.from_mapping(raw, tmp_path)
    assert config.control.host == "0.0.0.0" and config.control.allow_remote


def test_config_environment_expansion(tmp_path, monkeypatch) -> None:
    raw = json.loads((PROJECT_ROOT / "config.demo.json").read_text(encoding="utf-8"))
    raw["gateway"]["upstream"] = "${CITADEL_TEST_UPSTREAM:-http://127.0.0.1:9001}"
    raw["data_dir"] = "${CITADEL_TEST_DATA:-" + str(tmp_path / "data") + "}"
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(raw), encoding="utf-8")
    monkeypatch.delenv("CITADEL_TEST_UPSTREAM", raising=False)
    config = load_config(config_path)
    assert config.gateway.upstream == "http://127.0.0.1:9001"
    assert config.data_dir == tmp_path / "data"
    monkeypatch.setenv("CITADEL_TEST_UPSTREAM", "https://upstream.internal:9443")
    config = load_config(config_path)
    assert config.gateway.upstream == "https://upstream.internal:9443"
