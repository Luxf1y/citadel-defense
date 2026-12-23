from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .util import redact_excerpt


@dataclass
class RequestView:
    ip: str
    method: str
    path: str
    query: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""

    def scan_text(self) -> str:
        """A compact redacted representation used only for evidence excerpts."""
        target = self.path + (("?" + self.query) if self.query else "")
        return (self.method + " " + target)[:1024]

    def evidence(self, limit: int = 512) -> Dict[str, Any]:
        user_agent = self.headers.get("user-agent", "")
        excerpt = self.scan_text()
        if self.body:
            excerpt += " | " + self.body[:limit]
        return {
            "method": self.method,
            "target_excerpt": redact_excerpt(excerpt, limit=limit),
            "user_agent": redact_excerpt(user_agent, limit=160),
            "body_bytes": len(self.body.encode("utf-8", errors="replace")),
        }


@dataclass
class Decision:
    action: str
    status: int
    layer: str
    reason: str
    risk_score: int = 0
    rule_ids: List[str] = field(default_factory=list)
    delay_ms: int = 0
    retry_after: int = 0
    ban_created: Optional[Dict[str, Any]] = None

    @property
    def allowed(self) -> bool:
        return self.action == "allow"

