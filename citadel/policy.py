from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from .config import ProtectionConfig


DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
]


class BanPolicy:
    """Hard guardrails around automatic or manual bans.

    Loopback, link-local, private and reserved addresses can never be banned.
    Demo mode additionally allows the RFC 5737 / RFC 3849 documentation
    networks so simulations never need to touch a routable host.
    """

    def __init__(self, config: ProtectionConfig, demo: bool):
        self.demo = demo
        self.allowlist = []
        for value in config.allowlist:
            try:
                self.allowlist.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                continue

    def allowlisted(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in network for network in self.allowlist)

    def check(self, ip: str) -> Tuple[bool, str]:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False, "invalid_ip"
        if self.allowlisted(str(address)):
            return False, "allowlist"
        if address.is_loopback:
            return False, "loopback"
        if address.is_link_local:
            return False, "link_local"
        if address.is_multicast:
            return False, "multicast"
        if address.is_unspecified:
            return False, "unspecified"
        if address.is_global:
            return True, "public"
        if self.demo:
            for network in DOCUMENTATION_NETWORKS:
                if address in network:
                    return True, "demo_documentation"
        return False, "non_global_or_private"

    def reason_text(self, code: str) -> str:
        return {
            "allowlist": "命中白名单，策略禁止封禁",
            "loopback": "回环地址受到保护",
            "link_local": "链路本地地址受到保护",
            "multicast": "组播地址受到保护",
            "unspecified": "未指定地址受到保护",
            "non_global_or_private": "私有、保留或非全局地址受到保护",
            "invalid_ip": "不是合法的 IP 地址",
            "public": "公网地址",
            "demo_documentation": "RFC 文档专用地址（仅演练）",
        }.get(code, code)


@dataclass
class RateDecision:
    allowed: bool
    remaining: int
    retry_after: int


class TokenBucketLimiter:
    def __init__(self, capacity: int, refill_per_second: float, clock: Callable[[], float] = time.time):
        self.capacity = max(1, int(capacity))
        self.refill_per_second = max(0.0, float(refill_per_second))
        self.clock = clock
        self._buckets: Dict[str, Tuple[float, float]] = {}
        self._lock = threading.RLock()

    def check(self, key: str, now: Optional[float] = None) -> RateDecision:
        stamp = self.clock() if now is None else now
        with self._lock:
            tokens, last = self._buckets.get(key, (float(self.capacity), stamp))
            tokens = min(self.capacity, tokens + max(0.0, stamp - last) * self.refill_per_second)
            if tokens >= 1.0:
                tokens -= 1.0
                self._buckets[key] = (tokens, stamp)
                return RateDecision(True, int(tokens), 0)
            self._buckets[key] = (tokens, stamp)
            if self.refill_per_second <= 0:
                retry = 60
            else:
                retry = max(1, int((1.0 - tokens) / self.refill_per_second + 0.999))
            return RateDecision(False, 0, retry)

    def reset(self, key: Optional[str] = None) -> None:
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)


class RiskTracker:
    """Sliding-window offense score kept in memory; bans themselves persist."""

    def __init__(self, window_seconds: int, clock: Callable[[], float] = time.time):
        self.window_seconds = max(1, int(window_seconds))
        self.clock = clock
        self._scores: Dict[str, Deque[Tuple[float, int]]] = {}
        self._lock = threading.RLock()

    def _prune(self, ip: str, now: float) -> None:
        values = self._scores.get(ip)
        if values is None:
            return
        cutoff = now - self.window_seconds
        while values and values[0][0] < cutoff:
            values.popleft()
        if not values:
            self._scores.pop(ip, None)

    def add(self, ip: str, points: int, now: Optional[float] = None) -> int:
        stamp = self.clock() if now is None else now
        with self._lock:
            self._prune(ip, stamp)
            values = self._scores.setdefault(ip, deque())
            values.append((stamp, max(0, int(points))))
            return sum(points for _, points in values)

    def score(self, ip: str, now: Optional[float] = None) -> int:
        stamp = self.clock() if now is None else now
        with self._lock:
            self._prune(ip, stamp)
            return sum(points for _, points in self._scores.get(ip, ()))

    def clear(self, ip: str) -> None:
        with self._lock:
            self._scores.pop(ip, None)

    def top(self, now: Optional[float] = None, limit: int = 10) -> List[Dict[str, Any]]:
        stamp = self.clock() if now is None else now
        with self._lock:
            for ip in list(self._scores):
                self._prune(ip, stamp)
            items = [
                {"ip": ip, "score": sum(points for _, points in values)}
                for ip, values in self._scores.items()
            ]
        items.sort(key=lambda item: (-item["score"], item["ip"]))
        return items[:limit]

    def active_count(self, now: Optional[float] = None) -> int:
        stamp = self.clock() if now is None else now
        with self._lock:
            for ip in list(self._scores):
                self._prune(ip, stamp)
            return len(self._scores)
