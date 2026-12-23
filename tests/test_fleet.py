from __future__ import annotations

import json

import pytest

from citadel.config import Config, load_config
from citadel.fleet import FleetRequestError, NodeAgent
from citadel.service import Citadel
from tests.helpers import FakeClock, PROJECT_ROOT, make_config
from tests.test_gateway_control import _call, _json, running_gateway


def _center_configure(config) -> None:
    config.fleet.role = "center"


def _node_config(tmp_path, center_url: str, enrollment_token: str) -> Config:
    config = make_config(tmp_path)
    config.fleet.role = "node"
    config.fleet.center_url = center_url
    config.fleet.enrollment_token = enrollment_token
    config.fleet.name = "edge-01"
    config.fleet.sync_seconds = 5
    return config


def test_example_fleet_configs_load_and_validate(tmp_path) -> None:
    center = load_config(PROJECT_ROOT / "config.center.example.json")
    node = load_config(PROJECT_ROOT / "config.node.example.json")
    assert center.fleet.role == "center"
    assert node.fleet.role == "node" and node.fleet.center_url
    raw = json.loads((PROJECT_ROOT / "config.demo.json").read_text(encoding="utf-8"))
    raw["fleet"] = {"role": "node"}
    with pytest.raises(ValueError):
        Config.from_mapping(raw, tmp_path)
    raw["fleet"] = {"role": "node", "center_url": "ftp://center", "enrollment_token": "x" * 32}
    with pytest.raises(ValueError):
        Config.from_mapping(raw, tmp_path)


def test_enroll_heartbeat_policy_events_and_revoke(tmp_path) -> None:
    clock = FakeClock()
    (tmp_path / "center").mkdir()
    (tmp_path / "edge").mkdir()
    with running_gateway(tmp_path / "center", _center_configure) as (
        center_service,
        _gateway_port,
        center_port,
        _center_clock,
    ):
        assert center_service.enrollment_token
        assert center_service.config.enrollment_token_path.is_file()
        node_service = Citadel(
            _node_config(tmp_path / "edge", f"http://127.0.0.1:{center_port}", center_service.enrollment_token),
            clock=clock,
        )
        agent = NodeAgent(node_service)
        try:
            agent.tick()
            nodes = center_service.list_nodes()
            assert len(nodes) == 1
            node_id = nodes[0]["node_id"]
            assert nodes[0]["name"] == "edge-01"
            assert nodes[0]["status"] == "online" and nodes[0]["online"] is True
            assert center_service.fleet_summary()["online"] == 1
            credentials = json.loads(node_service.config.node_credentials_path.read_text(encoding="utf-8"))
            node_token = credentials["node_token"]
            assert "node_token" not in json.dumps(center_service.list_nodes())

            # Center ban + allowlist + rule pack are pulled on the next heartbeat.
            center_service.ban_ip("203.0.113.120", minutes=60, reason="center policy test")
            center_service.add_allowlist("192.0.2.0/24", "office egress")
            rule_pack = json.loads((PROJECT_ROOT / "feeds" / "waf_rules.json").read_text(encoding="utf-8"))
            center_service.store.set_meta("custom_rule_pack", rule_pack)
            center_service._bump_fleet_policy()
            agent.tick()
            local_ban = node_service.store.get_ban("203.0.113.120", now=clock())
            assert local_ban and local_ban["active"] and local_ban["source"] == "center"
            assert node_service.policy.allowlisted("192.0.2.5") is True
            assert len(node_service.rules.rules) > 12
            assert node_service.applied_center_policy_revision() == center_service.fleet_policy_revision()

            # Center unban is reflected by a later policy revision.
            center_service.unban_ip("203.0.113.120")
            agent.tick()
            assert node_service.store.get_ban("203.0.113.120", now=clock())["active"] is False

            # Node events arrive with node attribution and produce a center alert.
            node_service.store.add_event(
                layer="outer_wall",
                type="request.blocked",
                severity="high",
                message="中心测试：节点拦截",
                ip="203.0.113.66",
                action="block",
                details={"rule_ids": ["core.sqli.union"]},
            )
            node_service.store.add_event(
                layer="outer_wall",
                type="request.allowed",
                severity="info",
                message="节点正常请求",
                ip="203.0.113.60",
                action="allow",
            )
            agent.tick()
            events = center_service.list_events(limit=300, node_id=node_id)
            assert any(event["type"] == "request.blocked" for event in events)
            assert all(event["node_id"] == node_id for event in events)
            alerts = center_service.list_alerts(limit=300, node_id=node_id)
            assert any(alert["type"] == "request.blocked" and alert["node_id"] == node_id for alert in alerts)

            status, _headers, body = _call(
                center_port,
                "GET",
                "/api/events?limit=200&node_id=" + node_id,
                headers={"Authorization": "Bearer " + center_service.token},
            )
            assert status == 200 and all(event["node_id"] == node_id for event in _json(body)["events"])
            status, _headers, body = _call(
                center_port,
                "GET",
                "/api/nodes",
                headers={"Authorization": "Bearer " + center_service.token},
            )
            assert status == 200 and _json(body)["summary"]["online"] == 1

            # Re-sending the same edge batch is idempotent (watermark based).
            duplicate_events = [
                {
                    "node_event_id": event["node_event_id"],
                    "ts": event["ts"],
                    "layer": event["layer"],
                    "type": event["type"],
                    "severity": event["severity"],
                    "ip": event["ip"],
                    "action": event["action"],
                    "message": event["message"],
                    "details": event["details"],
                }
                for event in events
            ]
            before = len(center_service.list_events(limit=300, node_id=node_id))
            status, _headers, body = _call(
                center_port,
                "POST",
                "/api/node/events",
                headers={"Authorization": "Bearer " + node_token},
                body={"events": duplicate_events},
            )
            assert status == 200 and _json(body)["accepted"] == 0
            assert len(center_service.list_events(limit=300, node_id=node_id)) == before

            # A node token cannot use the normal console API.
            assert _call(
                center_port,
                "GET",
                "/api/overview",
                headers={"Authorization": "Bearer " + node_token},
            )[0] == 403
            assert _call(
                center_port,
                "POST",
                "/api/node/enroll",
                body={"name": "no-token"},
            )[0] == 401

            status, _headers, body = _call(
                center_port,
                "POST",
                "/api/nodes/revoke",
                headers={"Authorization": "Bearer " + center_service.token},
                body={"node_id": node_id},
            )
            assert status == 200 and center_service.list_nodes()[0]["status"] == "revoked"
            assert center_service.authenticate_node_token(node_token) is None
            with pytest.raises(FleetRequestError) as exc:
                agent.tick()
            assert exc.value.status == 401
        finally:
            node_service.close()


def test_node_heartbeat_lists_filter_and_offline_state(tmp_path) -> None:
    clock = FakeClock()
    center = Citadel(make_config(tmp_path), clock=clock)
    try:
        center.config.fleet.role = "center"
        center.enrollment_token = center.ensure_enrollment_token()
        enrollment = center.register_node(
            {"name": "edge-two", "hostname": "host-2", "version": "test", "sync_seconds": 5},
            source_ip="127.0.0.1",
        )
        node_id = enrollment["node_id"]
        node_token = enrollment["node_token"]
        assert center.authenticate_node_token(node_token)["node_id"] == node_id
        assert center.list_nodes()[0]["status"] == "online"
        clock.advance(500)
        assert center.list_nodes()[0]["status"] == "offline"
        center.record_node_heartbeat(
            node_id,
            {
                "version": "test",
                "hostname": "host-2",
                "mode": "production",
                "heartbeat_seconds": 5,
                "summary": {"stats": {"requests_24h": 7, "active_bans": 2}},
            },
            source_ip="127.0.0.1",
        )
        node = center.list_nodes()[0]
        assert node["status"] == "online"
        assert node["last_summary"]["stats"]["requests_24h"] == 7
    finally:
        center.close()
