from __future__ import annotations

from citadel.config import ProtectionConfig
from citadel.policy import BanPolicy, RiskTracker, TokenBucketLimiter
from tests.helpers import FakeClock


def test_demo_policy_allows_documentation_networks_only_in_demo() -> None:
    demo = BanPolicy(ProtectionConfig(), demo=True)
    production = BanPolicy(ProtectionConfig(), demo=False)
    assert demo.check("203.0.113.5") == (True, "demo_documentation")
    assert demo.check("2001:db8::5") == (True, "demo_documentation")
    assert production.check("203.0.113.5")[0] is False
    assert demo.check("8.8.8.8") == (True, "public")
    assert production.check("8.8.8.8") == (True, "public")


def test_never_ban_loopback_private_link_local_or_allowlist() -> None:
    policy = BanPolicy(ProtectionConfig(allowlist=["8.8.8.0/24", "203.0.113.66"]), demo=True)
    for value in ["127.0.0.1", "::1", "10.1.2.3", "192.168.1.8", "169.254.10.1", "224.0.0.1"]:
        allowed, _ = policy.check(value)
        assert allowed is False, value
    assert policy.check("8.8.8.8") == (False, "allowlist")
    assert policy.check("203.0.113.66") == (False, "allowlist")
    assert policy.check("203.0.113.67")[0] is True
    assert policy.check("not-an-ip") == (False, "invalid_ip")


def test_token_bucket_limits_and_refills() -> None:
    clock = FakeClock(100.0)
    limiter = TokenBucketLimiter(capacity=2, refill_per_second=1.0, clock=clock)
    assert limiter.check("ip").allowed is True
    assert limiter.check("ip").allowed is True
    denied = limiter.check("ip")
    assert denied.allowed is False
    assert denied.retry_after == 1
    clock.advance(1.0)
    assert limiter.check("ip").allowed is True
    assert limiter.check("ip").allowed is False
    assert limiter.check("other-ip").allowed is True
    limiter.reset("ip")
    assert limiter.check("ip").allowed is True


def test_risk_tracker_uses_sliding_window_and_top() -> None:
    clock = FakeClock(100.0)
    tracker = RiskTracker(window_seconds=10, clock=clock)
    assert tracker.add("a", 30) == 30
    clock.advance(2)
    assert tracker.add("a", 50) == 80
    assert tracker.add("b", 20) == 20
    assert tracker.top() == [{"ip": "a", "score": 80}, {"ip": "b", "score": 20}]
    clock.advance(9)  # t=111, cutoff=101: the t=100 score expired, the t=102 score remains
    assert tracker.score("a") == 50
    assert tracker.score("b") == 20
    clock.advance(2)  # t=113, cutoff=103: everything has expired
    assert tracker.score("a") == 0
    assert tracker.score("b") == 0
    assert tracker.top() == []
    tracker.add("c", 10)
    tracker.clear("c")
    assert tracker.score("c") == 0
