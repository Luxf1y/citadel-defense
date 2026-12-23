from __future__ import annotations

import ipaddress
import posixpath
import time
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import unquote

from .config import Config
from .models import Decision, RequestView
from .policy import BanPolicy, RiskTracker, TokenBucketLimiter
from .rules import RuleSet, WafMatch
from .store import Store
from .util import SEVERITY_ORDER, iso_time


class DefenseEngine:
    """Per-request defense pipeline: outer wall → moat → barbican → WAF."""

    def __init__(
        self,
        config: Config,
        store: Store,
        rules: RuleSet,
        limiter: TokenBucketLimiter,
        risk: RiskTracker,
        policy: BanPolicy,
        clock: Callable[[], float] = time.time,
    ):
        self.config = config
        self.store = store
        self.rules = rules
        self.limiter = limiter
        self.risk = risk
        self.policy = policy
        self.clock = clock
        self._honeypots = [self._normalise_path(p) for p in config.protection.honeypot_paths]

    @staticmethod
    def _normalise_path(path: str) -> str:
        value = path
        for _ in range(2):
            decoded = unquote(value)
            if decoded == value:
                break
            value = decoded
        value = value.replace("\\", "/").lower()
        value = posixpath.normpath("/" + value.lstrip("/"))
        return value

    def _is_honeypot(self, path: str) -> bool:
        normal = self._normalise_path(path)
        for prefix in self._honeypots:
            prefix = prefix.rstrip("/") or "/"
            if normal == prefix or normal.startswith(prefix + "/"):
                return True
            if prefix.startswith("/.") and normal.startswith(prefix):
                return True
        return False

    def _delay(self) -> int:
        if not self.config.protection.tarpit_enabled:
            return 0
        return max(0, min(int(self.config.protection.tarpit_delay_ms), 5000))

    @staticmethod
    def _highest_severity(matches: List[WafMatch]) -> str:
        if not matches:
            return "info"
        return max((m.severity for m in matches), key=lambda s: SEVERITY_ORDER.get(s, 0))

    def _log(
        self,
        layer: str,
        kind: str,
        severity: str,
        message: str,
        request: RequestView,
        action: str = "",
        details: Optional[Dict[str, Any]] = None,
        now: Optional[float] = None,
    ) -> int:
        return self.store.add_event(
            layer=layer,
            type=kind,
            severity=severity,
            message=message,
            ip=request.ip,
            action=action,
            details=details,
            ts=self.clock() if now is None else now,
        )

    def evaluate(self, request: RequestView, now: Optional[float] = None) -> Decision:
        stamp = self.clock() if now is None else now
        ip = request.ip
        # Normalize/validate locally; the gateway should already have done this.
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return Decision("block", 400, "outer_wall", "invalid_ip", delay_ms=0)
        request.ip = ip

        # Operator allowlist is an explicit, documented override.
        if self.policy.allowlisted(ip):
            self._log(
                "outer_wall",
                "request.allowed",
                "info",
                "白名单来源放行",
                request,
                action="allow",
                details={"allowlisted": True},
                now=stamp,
            )
            return Decision("allow", 200, "outer_wall", "allowlisted")

        # 外墙：先检查是否已在封禁名册中。这是所有后续逻辑的快速路径。
        ban = self.store.get_ban(ip, now=stamp)
        if ban and ban["active"]:
            self._log(
                "outer_wall",
                "request.blocked",
                "medium",
                "封禁生效：%s" % ban["reason"],
                request,
                action="block",
                details={
                    "reason": "active_ban",
                    "ban_source": ban["source"],
                    "expires_time": ban["expires_time"],
                },
                now=stamp,
            )
            return Decision("block", 403, "outer_wall", "active_ban")

        # 护城河：每来源令牌桶。超限来源累积风险，达到阈值即落入封禁名册。
        rate = self.limiter.check(ip, now=stamp)
        if not rate.allowed:
            score = self.risk.add(ip, 15, now=stamp)
            self._log(
                "moat",
                "request.throttled",
                "medium",
                "护城河限流：令牌桶耗尽",
                request,
                action="throttle",
                details={
                    "reason": "rate_limit",
                    "risk_score": score,
                    "retry_after": rate.retry_after,
                    "evidence": request.evidence(),
                },
                now=stamp,
            )
            ban_created = self._maybe_auto_ban(ip, score, "高频请求触发令牌桶限流", request, stamp)
            return Decision(
                "throttle",
                429,
                "moat",
                "rate_limit",
                risk_score=score,
                retry_after=rate.retry_after,
                ban_created=ban_created,
            )

        # 瓮城：诱饵路径。绝不执行请求，只返回纯伪造内容并给来源记高风险。
        if self._is_honeypot(request.path):
            score = self.risk.add(ip, 100, now=stamp)
            self._log(
                "barbican",
                "request.deceived",
                "high",
                "触发瓮城诱饵，已返回伪造响应并锁定来源",
                request,
                action="deceive",
                details={
                    "reason": "honeypot",
                    "risk_score": score,
                    "evidence": request.evidence(),
                },
                now=stamp,
            )
            ban_created = self._maybe_auto_ban(ip, score, "触碰诱饵路径", request, stamp)
            return Decision(
                "deceive",
                200,
                "barbican",
                "honeypot",
                risk_score=score,
                delay_ms=self._delay(),
                ban_created=ban_created,
            )

        # 外墙内侧：声明式 WAF 规则；规则库来自本地核心规则和签名规则包。
        matches = self.rules.match(request)
        if matches:
            points = sum(match.score for match in matches)
            score = self.risk.add(ip, points, now=stamp)
            severity = self._highest_severity(matches)
            messages: List[str] = []
            for match in matches:
                if match.message not in messages:
                    messages.append(match.message)
            self._log(
                "outer_wall",
                "request.blocked",
                severity,
                "拦截：" + "；".join(messages[:2]),
                request,
                action="block",
                details={
                    "reason": "waf",
                    "rule_ids": [match.rule_id for match in matches],
                    "rule_fields": [match.field for match in matches],
                    "risk_score": score,
                    "evidence": request.evidence(),
                },
                now=stamp,
            )
            ban_created = self._maybe_auto_ban(
                ip, score, "WAF 命中：" + matches[0].message, request, stamp
            )
            return Decision(
                "block",
                403,
                "outer_wall",
                "waf",
                risk_score=score,
                rule_ids=[match.rule_id for match in matches],
                delay_ms=self._delay(),
                ban_created=ban_created,
            )

        # 通过全部检查，放行。
        self._log(
            "outer_wall",
            "request.allowed",
            "info",
            "放行 %s %s" % (request.method, request.path[:160]),
            request,
            action="allow",
            details={"risk_score": self.risk.score(ip, now=stamp)},
            now=stamp,
        )
        return Decision("allow", 200, "outer_wall", "passed")

    def _maybe_auto_ban(
        self,
        ip: str,
        score: int,
        trigger: str,
        request: RequestView,
        now: float,
    ) -> Optional[Dict[str, Any]]:
        config = self.config.protection
        if not config.auto_ban or score < config.ban_threshold:
            return None
        allowed, code = self.policy.check(ip)
        if not allowed:
            self._log(
                "outer_wall",
                "ban.skipped",
                "medium",
                "自动封禁被安全护栏阻止：%s" % self.policy.reason_text(code),
                request,
                action="skip",
                details={"reason": "policy_guard", "policy": code, "risk_score": score},
                now=now,
            )
            return None
        # Exponential-ish escalation: repeat auto-bans within 24 hours double the duration.
        day_ago = now - 86400
        repeat_rows = self.store.list_events(limit=500, since=day_ago, ip=ip, types=["ban.auto"])
        repeat = len(repeat_rows) + 1
        minutes = min(config.max_ban_minutes, config.ban_minutes * repeat)
        expires_at = now + minutes * 60
        reason = "风险评分 %d ≥ %d：%s" % (score, config.ban_threshold, trigger)
        self.store.put_ban(ip, reason=reason, source="auto", issued_at=now, expires_at=expires_at)
        self.risk.clear(ip)
        self.limiter.reset(ip)
        self.store.add_event(
            layer="keep",
            type="ban.auto",
            severity="high",
            message="自动封禁 %s，%d 分钟" % (ip, minutes),
            ip=ip,
            action="ban",
            details={
                "reason": reason,
                "risk_score": score,
                "repeat": repeat,
                "minutes": minutes,
                "expires_time": iso_time(expires_at),
            },
            ts=now,
        )
        return self.store.get_ban(ip, now=now)
