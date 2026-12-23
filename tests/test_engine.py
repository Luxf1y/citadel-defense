from __future__ import annotations

from citadel.config import ProtectionConfig
from citadel.models import RequestView
from citadel.rules import BUILTIN_RULE_DICTS
from citadel.service import Citadel
from tests.helpers import FakeClock, make_config


def _req(ip: str, path: str = "/", query: str = "", method: str = "GET", ua: str = "Mozilla/5.0", body: str = "") -> RequestView:
    return RequestView(ip, method, path, query, {"user-agent": ua}, body)


def _events(service: Citadel, kind: str):
    return [event for event in service.list_events(limit=500) if event["type"] == kind]


def test_normal_traffic_is_allowed_and_recorded(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        decision = service.engine.evaluate(_req("203.0.113.5", "/", "q=city+walls"))
        assert decision.allowed is True
        assert decision.status == 200
        assert decision.action == "allow"
        allowed = _events(service, "request.allowed")
        assert len(allowed) == 1
        assert allowed[0]["ip"] == "203.0.113.5"
        assert service.risk.score("203.0.113.5") == 0
    finally:
        service.close()


def test_waf_score_accumulates_then_auto_bans(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        ip = "203.0.113.44"
        attack = _req(ip, "/search", "q=1' UNION SELECT username,password FROM users--")
        first = service.engine.evaluate(attack)
        assert first.action == "block"
        assert first.status == 403
        assert first.layer == "outer_wall"
        assert first.risk_score == 45
        assert first.ban_created is None
        assert first.delay_ms == 120
        assert any(rule.startswith("core.sqli") for rule in first.rule_ids)
        second = service.engine.evaluate(attack)
        assert second.status == 403
        assert second.risk_score == 90
        assert second.ban_created is not None
        assert second.ban_created["active"] is True
        third = service.engine.evaluate(_req(ip, "/"))
        assert third.action == "block"
        assert third.status == 403
        assert third.reason == "active_ban"
        assert service.store.active_ban_ips() == [ip]
        auto_events = _events(service, "ban.auto")
        assert len(auto_events) == 1
        assert auto_events[0]["layer"] == "keep"
        assert auto_events[0]["details"]["minutes"] == 30
        assert service.risk.score(ip) == 0
    finally:
        service.close()


def test_honeypot_returns_decoy_then_blocks_next_request(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        ip = "203.0.113.45"
        decoy = service.engine.evaluate(_req(ip, "/.env"))
        assert decoy.action == "deceive"
        assert decoy.status == 200
        assert decoy.layer == "barbican"
        assert decoy.delay_ms == 120
        assert decoy.ban_created is not None
        decoy_events = _events(service, "request.deceived")
        assert len(decoy_events) == 1
        assert decoy_events[0]["details"]["reason"] == "honeypot"
        after = service.engine.evaluate(_req(ip, "/"))
        assert after.status == 403
        assert after.reason == "active_ban"
    finally:
        service.close()


def test_guardrail_prevents_banning_protected_address(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        decision = service.engine.evaluate(_req("127.0.0.1", "/.env"))
        assert decision.action == "deceive"
        assert decision.ban_created is None
        assert service.store.get_ban("127.0.0.1") is None
        skipped = _events(service, "ban.skipped")
        assert len(skipped) == 1
        assert skipped[0]["details"]["policy"] == "loopback"
    finally:
        service.close()


def test_rate_limit_throttles_and_accumulates_risk(tmp_path) -> None:
    config = make_config(tmp_path)
    config.protection.rate_capacity = 2
    config.protection.rate_refill_per_second = 0.0
    config.protection.ban_threshold = 1000
    service = Citadel(config, clock=FakeClock())
    try:
        ip = "203.0.113.46"
        assert service.engine.evaluate(_req(ip)).allowed is True
        assert service.engine.evaluate(_req(ip)).allowed is True
        throttled = service.engine.evaluate(_req(ip))
        assert throttled.action == "throttle"
        assert throttled.status == 429
        assert throttled.layer == "moat"
        assert throttled.retry_after == 60
        assert throttled.risk_score == 15
        assert throttled.ban_created is None
        assert len(_events(service, "request.throttled")) == 1
    finally:
        service.close()


def test_allowlist_is_explicit_override(tmp_path) -> None:
    config = make_config(tmp_path)
    config.protection.allowlist = ["203.0.113.0/24"]
    service = Citadel(config, clock=FakeClock())
    try:
        decision = service.engine.evaluate(
            _req("203.0.113.47", "/search", "q=1' UNION SELECT password FROM users--")
        )
        assert decision.allowed is True
        assert decision.reason == "allowlisted"
        assert service.risk.score("203.0.113.47") == 0
        assert service.store.count_events(0, types=["ban.skipped"]) == 0
    finally:
        service.close()


def test_auto_ban_switch_off_still_blocks_but_never_bans(tmp_path) -> None:
    config = make_config(tmp_path)
    config.protection.auto_ban = False
    service = Citadel(config, clock=FakeClock())
    try:
        ip = "203.0.113.48"
        for _ in range(3):
            decision = service.engine.evaluate(_req(ip, "/search", "q=1' UNION SELECT username FROM users--"))
            assert decision.status == 403
            assert decision.ban_created is None
        assert service.store.get_ban(ip) is None
    finally:
        service.close()


def test_ban_expires_and_traffic_is_allowed_again(tmp_path) -> None:
    clock = FakeClock()
    service = Citadel(make_config(tmp_path), clock=clock)
    try:
        ip = "203.0.113.49"
        assert service.engine.evaluate(_req(ip, "/.env")).ban_created is not None
        assert service.engine.evaluate(_req(ip)).status == 403
        clock.advance(30 * 60 + 1)
        decision = service.engine.evaluate(_req(ip))
        assert decision.allowed is True
        assert decision.reason == "passed"
    finally:
        service.close()


def test_banned_ip_never_reaches_waf_layer(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        ip = "203.0.113.50"
        service.ban_ip(ip, minutes=10)
        decision = service.engine.evaluate(_req(ip, "/.env"))
        assert decision.reason == "active_ban"
        assert decision.layer == "outer_wall"
        assert decision.rule_ids == []
        assert service.risk.score(ip) == 0
    finally:
        service.close()
