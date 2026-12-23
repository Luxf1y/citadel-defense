from __future__ import annotations

import json
from pathlib import Path

import pytest

from citadel.feeds import sign_unsigned_manifest
from citadel.models import RequestView
from citadel.service import Citadel
from citadel.util import iso_time, sha256_hex
from tests.helpers import FakeClock, copy_feeds, make_config


ATTACK_QUERY = "q=1' UNION SELECT username,password FROM users--"


def _resign(feed_dir: Path, *, version: int | None = None) -> None:
    manifest_path = feed_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if version is not None:
        manifest["version"] = version
    manifest["generated_at"] = iso_time()
    for item in manifest["files"]:
        item["sha256"] = sha256_hex((feed_dir / item["name"]).read_bytes())
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    signed = sign_unsigned_manifest(unsigned, (feed_dir / "demo_private.pem").read_bytes())
    manifest_path.write_text(json.dumps(signed, ensure_ascii=False, indent=2), encoding="utf-8")


def test_manual_ban_guardrails_and_unban(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        with pytest.raises(ValueError):
            service.ban_ip("127.0.0.1", minutes=5)
        with pytest.raises(ValueError):
            service.ban_ip("10.1.2.3", minutes=5)
        ip = "203.0.113.101"
        ban = service.ban_ip(ip, minutes=5, reason="manual drill")
        assert ban["active"] is True
        assert ban["source"] == "manual"
        assert service.enforcer.mode == "dry_run"
        assert any(event["type"] == "ban.manual" for event in service.list_events(ip=ip))
        result = service.unban_ip(ip)
        assert result["ok"] is True
        assert service.store.get_ban(ip)["active"] is False
        assert service.unban_ip(ip)["ok"] is False
        assert any(event["type"] == "ban.revoked" for event in service.list_events(ip=ip))
    finally:
        service.close()


def test_auto_ban_escalates_for_repeat_offender(tmp_path) -> None:
    clock = FakeClock()
    service = Citadel(make_config(tmp_path), clock=clock)
    try:
        ip = "203.0.113.102"
        attack = RequestView(ip, "GET", "/search", ATTACK_QUERY, {"user-agent": "Mozilla/5.0"})
        for _ in range(2):
            service.engine.evaluate(attack)
        first = service.store.get_ban(ip, now=clock())
        assert first is not None and first["active"]
        assert int(first["expires_at"] - clock()) == 30 * 60
        service.unban_ip(ip)
        for _ in range(2):
            service.engine.evaluate(attack)
        second = service.store.get_ban(ip, now=clock())
        assert second is not None and second["active"]
        assert int(second["expires_at"] - clock()) == 60 * 60
        auto_events = [event for event in service.list_events(limit=500) if event["type"] == "ban.auto"]
        assert [event["details"]["minutes"] for event in reversed(auto_events)] == [30, 60]
    finally:
        service.close()


def test_initialize_applies_signed_feed(tmp_path) -> None:
    service = Citadel(make_config(tmp_path, feeds=True), clock=FakeClock())
    try:
        startup = service.initialize()
        assert startup["feed"] == "applied"
        last = service.store.last_feed()
        assert last is not None and last["version"] == 2026122201
        assert last["ips_active"] == 3
        assert len(service.rules.rules) == 18
        active = service.store.active_ban_ips()
        assert "203.0.113.77" in active
        assert "198.51.100.24" in active
        assert service.engine.evaluate(
            RequestView(
                "203.0.113.88", "GET", "/eval-stdin.php", "", {"user-agent": "Mozilla/5.0"}
            )
        ).status == 403
        overview = service.overview()
        assert len(overview["layers"]) == 6
        assert overview["feed"]["version"] == 2026122201
        applied = [event for event in service.list_events(limit=500) if event["type"] == "feed.applied"]
        assert len(applied) == 1
        assert applied[0]["details"]["signature"] == "verified-ed25519"
        assert service.feed_details()["rules_custom"] == 6
    finally:
        service.close()


def test_tampered_manifest_is_rejected_without_state_change(tmp_path) -> None:
    feed_dir = copy_feeds(tmp_path / "feeds")
    manifest_path = feed_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["version"] += 1
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
    service = Citadel(make_config(tmp_path, feeds=True), clock=FakeClock())
    try:
        before_rules = len(service.rules.rules)
        result = service.sync_feed(trigger="test")
        assert result["ok"] is False
        assert result["status"] == "rejected"
        assert "signature" in result["error"]
        assert service.store.last_feed() is None
        assert service.store.active_ban_ips() == []
        assert len(service.rules.rules) == before_rules == 12
        assert any(event["type"] == "feed.rejected" for event in service.list_events(limit=500))
    finally:
        service.close()


def test_feed_antireplay_or_rollback_is_rejected(tmp_path) -> None:
    feed_dir = copy_feeds(tmp_path / "feeds")
    service = Citadel(make_config(tmp_path, feeds=True), clock=FakeClock())
    try:
        assert service.sync_feed(trigger="test")["status"] == "applied"
        manifest_path = feed_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["version"] = 1
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
        _resign(feed_dir, version=1)
        result = service.sync_feed(trigger="test")
        assert result["ok"] is False
        assert result["status"] == "rejected"
        assert "回滚" in result["error"]
        assert service.store.last_feed()["version"] == 2026122201
    finally:
        service.close()


def test_signed_update_changes_ip_and_rule_state(tmp_path) -> None:
    feed_dir = copy_feeds(tmp_path / "feeds")
    service = Citadel(make_config(tmp_path, feeds=True), clock=FakeClock())
    try:
        assert service.sync_feed(trigger="test")["status"] == "applied"
        again = service.sync_feed(trigger="test")
        assert again["status"] == "up_to_date"
        ips_path = feed_dir / "malicious_ips.json"
        ips = json.loads(ips_path.read_text(encoding="utf-8"))
        ips["entries"].append(
            {
                "ip": "203.0.113.99",
                "score": 99,
                "expires_at": "2027-12-31T23:59:59Z",
                "tags": ["demo", "update"],
                "reason": "signed update drill",
            }
        )
        ips_path.write_text(json.dumps(ips, ensure_ascii=False), encoding="utf-8")
        rules_path = feed_dir / "waf_rules.json"
        rules_pack = json.loads(rules_path.read_text(encoding="utf-8"))
        rules_pack["rules"].append(
            {
                "id": "ext.test.canary",
                "fields": ["path"],
                "pattern": "/citadel-update-canary",
                "score": 40,
                "severity": "high",
                "message": "signed update canary rule",
            }
        )
        rules_path.write_text(json.dumps(rules_pack, ensure_ascii=False), encoding="utf-8")
        _resign(feed_dir, version=2026122202)
        updated = service.sync_feed(trigger="test")
        assert updated["status"] == "applied"
        assert updated["version"] == 2026122202
        assert service.store.last_feed()["version"] == 2026122202
        assert len(service.feed_details()["history"]) == 2
        assert service.store.get_ban("203.0.113.99")["active"] is True
        assert len(service.rules.rules) == 19
        blocked = service.engine.evaluate(
            RequestView("203.0.113.90", "GET", "/citadel-update-canary", "", {"user-agent": "Mozilla/5.0"})
        )
        assert blocked.status == 403
        assert "ext.test.canary" in blocked.rule_ids
    finally:
        service.close()


def test_human_unban_is_not_undone_by_next_feed_refresh(tmp_path) -> None:
    feed_dir = copy_feeds(tmp_path / "feeds")
    service = Citadel(make_config(tmp_path, feeds=True), clock=FakeClock())
    try:
        assert service.sync_feed(trigger="test")["status"] == "applied"
        ip = "203.0.113.77"
        assert service.unban_ip(ip)["ok"] is True
        assert service.store.get_ban(ip)["active"] is False
        _resign(feed_dir, version=2026122202)
        assert service.sync_feed(trigger="test")["status"] == "applied"
        after = service.store.get_ban(ip)
        assert after["active"] is False
        assert after["revoked_at"] is not None
    finally:
        service.close()


def test_running_gateway_reloads_rules_applied_by_another_process(tmp_path) -> None:
    """A one-shot CLI sync must not leave the live server on stale in-memory rules."""
    feed_dir = copy_feeds(tmp_path / "feeds")
    running = Citadel(make_config(tmp_path, feeds=True), clock=FakeClock())
    one_shot = Citadel(make_config(tmp_path, feeds=True), clock=FakeClock())
    try:
        assert running.sync_feed(trigger="test")["status"] == "applied"
        assert len(running.rules.rules) == 18
        rules_path = feed_dir / "waf_rules.json"
        pack = json.loads(rules_path.read_text(encoding="utf-8"))
        pack["rules"].append(
            {
                "id": "ext.test.external-reload",
                "fields": ["path"],
                "pattern": "/reload-proof",
                "score": 40,
                "severity": "high",
                "message": "external reload proof",
            }
        )
        rules_path.write_text(json.dumps(pack, ensure_ascii=False), encoding="utf-8")
        _resign(feed_dir, version=2026122202)
        assert one_shot.sync_feed(trigger="test")["status"] == "applied"
        # The long-running instance now sees the same version, but must refresh
        # its in-memory WAF from the persisted snapshot before answering.
        assert running.sync_feed(trigger="schedule")["status"] == "up_to_date"
        assert len(running.rules.rules) == 19
        assert "ext.test.external-reload" in {rule.id for rule in running.engine.rules.rules}
    finally:
        running.close()
        one_shot.close()
