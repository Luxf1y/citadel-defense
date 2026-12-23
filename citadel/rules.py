from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple
from urllib.parse import unquote_plus

from .models import RequestView


SEVERITIES = {"info", "low", "medium", "high", "critical"}
RULE_FIELDS = {"path", "query", "body", "user_agent", "method"}


@dataclass(frozen=True)
class WafRule:
    id: str
    fields: Tuple[str, ...]
    pattern: str
    score: int
    severity: str
    message: str

    @property
    def compiled(self) -> re.Pattern:
        return re.compile(self.pattern, re.IGNORECASE)

    def to_public(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "fields": list(self.fields),
            "pattern": self.pattern,
            "score": self.score,
            "severity": self.severity,
            "message": self.message,
        }


@dataclass(frozen=True)
class WafMatch:
    rule_id: str
    message: str
    score: int
    severity: str
    field: str


BUILTIN_RULE_DICTS: List[Dict[str, Any]] = [
    {
        "id": "core.sqli.union",
        "fields": ["path", "query", "body"],
        "pattern": r"\bunion(?:\s+all)?\s+select\b",
        "score": 45,
        "severity": "high",
        "message": "SQL 注入特征：UNION SELECT",
    },
    {
        "id": "core.sqli.tautology",
        "fields": ["path", "query", "body"],
        "pattern": r"(?:(?:'|\")\s*(?:or|and)\s+[\w'\"()]+\s*=\s*[\w'\"()]+|\b(?:or|and)\s+\d+\s*=\s*\d+)",
        "score": 35,
        "severity": "high",
        "message": "SQL 注入特征：恒真条件",
    },
    {
        "id": "core.sqli.time",
        "fields": ["path", "query", "body"],
        "pattern": r"\b(?:sleep|benchmark|pg_sleep)\s*\(",
        "score": 35,
        "severity": "high",
        "message": "SQL 注入特征：时间盲注函数",
    },
    {
        "id": "core.sqli.schema",
        "fields": ["path", "query", "body"],
        "pattern": r"\b(?:information_schema|xp_cmdshell|load_file\s*\()",
        "score": 40,
        "severity": "high",
        "message": "SQL 注入特征：危险函数或系统库",
    },
    {
        "id": "core.xss.script",
        "fields": ["path", "query", "body"],
        "pattern": r"<\s*script\b|javascript\s*:|on(?:error|load|click)\s*=",
        "score": 35,
        "severity": "high",
        "message": "跨站脚本特征：脚本标签或事件处理器",
    },
    {
        "id": "core.path.traversal",
        "fields": ["path", "query", "body"],
        "pattern": r"(?:\.\.[/\\]){1,}|/etc/(?:passwd|shadow)|win\.ini",
        "score": 45,
        "severity": "high",
        "message": "目录穿越特征",
    },
    {
        "id": "core.cmd.injection",
        "fields": ["path", "query", "body"],
        "pattern": r"(?:;\s*|\|\s*|&&\s*|\$\()\s*(?:cat|ls|id|whoami|curl|wget|bash|sh|nc|powershell)\b|/bin/(?:ba)?sh\b",
        "score": 50,
        "severity": "critical",
        "message": "命令注入特征",
    },
    {
        "id": "core.scanner.ua",
        "fields": ["user_agent"],
        "pattern": r"\b(?:sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|nuclei|zgrab)\b",
        "score": 60,
        "severity": "high",
        "message": "已知扫描器 User-Agent",
    },
    {
        "id": "core.webshell.path",
        "fields": ["path"],
        "pattern": r"/(?:shell|webshell|c99|r57|b374k)\.(?:php\d?|jsp|aspx?)\b",
        "score": 55,
        "severity": "high",
        "message": "疑似 WebShell 访问路径",
    },
    {
        "id": "core.method.trace",
        "fields": ["method"],
        "pattern": r"^(?:TRACE|TRACK|CONNECT)$",
        "score": 30,
        "severity": "medium",
        "message": "不安全的 HTTP 方法",
    },
    {
        "id": "core.probe.log4j",
        "fields": ["path", "query", "body", "user_agent"],
        "pattern": r"\$\{jndi:(?:ldap|rmi|dns|http)",
        "score": 60,
        "severity": "critical",
        "message": "Log4Shell 类探测特征",
    },
    {
        "id": "core.path.secret",
        "fields": ["path"],
        "pattern": r"(?:/wp-config\.php|/\.aws/credentials|/\.ssh/id_rsa)\b",
        "score": 55,
        "severity": "high",
        "message": "敏感文件探测",
    },
]


BENIGN_SAMPLES: List[RequestView] = [
    RequestView("127.0.0.1", "GET", "/", "", {"user-agent": "Mozilla/5.0 Chrome/131 Safari/537.36"}),
    RequestView(
        "127.0.0.1",
        "GET",
        "/search",
        "q=city+defense+guide&page=2",
        {"user-agent": "Mozilla/5.0 Firefox/134.0"},
    ),
    RequestView(
        "127.0.0.1",
        "POST",
        "/feedback",
        "",
        {"user-agent": "Mozilla/5.0", "content-type": "application/json"},
        '{"message":"The walls look great","email":"user@example.invalid"}',
    ),
    RequestView("127.0.0.1", "GET", "/products/12", "sort=price", {"user-agent": "curl/8.7.1"}),
    RequestView("127.0.0.1", "GET", "/docs", "next=/guide?tab=walls&lang=zh", {"user-agent": "Mozilla/5.0"}),
    RequestView("127.0.0.1", "POST", "/api/notes", "", {"user-agent": "Mozilla/5.0"}, '{"text":"I use cat and ls commands daily"}'),
]


class RuleValidationError(ValueError):
    pass


def _value_for(field: str, request: RequestView) -> str:
    if field == "path":
        value = request.path
    elif field == "query":
        value = request.query
    elif field == "body":
        value = request.body
    elif field == "user_agent":
        value = request.headers.get("user-agent", "")
    elif field == "method":
        value = request.method
    else:
        return ""
    # Inspect both raw and URL-decoded forms, bounded to keep matching cheap.
    return value[:16384]


def _decoded_forms(value: str) -> List[str]:
    forms = [value[:16384]]
    current = value
    for _ in range(2):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        forms.append(decoded[:16384])
        current = decoded
    return forms


def _rule_from_mapping(raw: Mapping[str, Any], *, custom: bool) -> WafRule:
    rule_id = str(raw.get("id", "")).strip()
    if not rule_id or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,63}", rule_id):
        raise RuleValidationError("invalid rule id: %r" % rule_id)
    if custom and rule_id.startswith("core."):
        raise RuleValidationError("custom rules may not use the reserved core.* namespace")
    fields = raw.get("fields", ["path", "query", "body", "user_agent"])
    if not isinstance(fields, list) or not fields:
        raise RuleValidationError("rule %s needs a non-empty fields list" % rule_id)
    fields_t = tuple(str(field) for field in fields)
    invalid_fields = set(fields_t) - RULE_FIELDS
    if invalid_fields:
        raise RuleValidationError("rule %s uses unknown fields: %s" % (rule_id, sorted(invalid_fields)))
    pattern = raw.get("pattern")
    if not isinstance(pattern, str) or not (1 <= len(pattern) <= 600):
        raise RuleValidationError("rule %s has an invalid pattern" % rule_id)
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise RuleValidationError("rule %s regex failed: %s" % (rule_id, exc)) from exc
    if compiled.search(""):
        raise RuleValidationError("rule %s matches an empty string" % rule_id)
    try:
        score = int(raw.get("score", 30))
    except (TypeError, ValueError) as exc:
        raise RuleValidationError("rule %s has a non-integer score" % rule_id) from exc
    if not 1 <= score <= 100:
        raise RuleValidationError("rule %s score must be in 1..100" % rule_id)
    severity = str(raw.get("severity", "medium")).lower()
    if severity not in SEVERITIES - {"info"}:
        raise RuleValidationError("rule %s has an invalid severity" % rule_id)
    message = str(raw.get("message") or "规则命中：%s" % rule_id)[:200]
    return WafRule(rule_id, fields_t, pattern, score, severity, message)


def _compiled_rules(rule_drafts: Iterable[WafRule]) -> List[Tuple[WafRule, re.Pattern]]:
    return [(rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in rule_drafts]


class RuleSet:
    def __init__(self, rules: Sequence[WafRule]):
        self.rules: List[WafRule] = list(rules)
        self._compiled = _compiled_rules(self.rules)

    @classmethod
    def from_custom_pack(cls, pack: Any) -> "RuleSet":
        custom = validate_custom_pack(pack)
        return cls(builtin_rules() + custom)

    def match(self, request: RequestView) -> List[WafMatch]:
        matches: List[WafMatch] = []
        for rule, compiled in self._compiled:
            for field in rule.fields:
                raw = _value_for(field, request)
                hit = False
                for candidate in _decoded_forms(raw):
                    if compiled.search(candidate):
                        hit = True
                        break
                if hit:
                    matches.append(WafMatch(rule.id, rule.message, rule.score, rule.severity, field))
                    break
        return matches

    def describe(self) -> List[Dict[str, Any]]:
        return [rule.to_public() for rule in self.rules]


def builtin_rules() -> List[WafRule]:
    rules = []
    for raw in BUILTIN_RULE_DICTS:
        rule = _rule_from_mapping(raw, custom=False)
        rules.append(rule)
    return rules


def validate_custom_pack(pack: Any) -> List[WafRule]:
    if not isinstance(pack, dict):
        raise RuleValidationError("rule pack must be an object")
    if pack.get("schema") != 1:
        raise RuleValidationError("unsupported rule pack schema")
    raw_rules = pack.get("rules")
    if not isinstance(raw_rules, list):
        raise RuleValidationError("rule pack needs a rules array")
    if len(raw_rules) > 200:
        raise RuleValidationError("rule pack exceeds 200 custom rules")
    seen = set()
    custom: List[WafRule] = []
    for raw in raw_rules:
        if not isinstance(raw, dict):
            raise RuleValidationError("each rule must be an object")
        rule = _rule_from_mapping(raw, custom=True)
        if rule.id in seen:
            raise RuleValidationError("duplicate custom rule id: %s" % rule.id)
        seen.add(rule.id)
        custom.append(rule)
    candidate = RuleSet(builtin_rules() + custom)
    for sample in BENIGN_SAMPLES:
        hits = candidate.match(sample)
        if hits:
            ids = ", ".join(match.rule_id for match in hits)
            raise RuleValidationError("rule pack would block benign baseline traffic (%s)" % ids)
    return custom


def validate_sample_expectations(pack: Any) -> None:
    """Optional additional self-test entries supported by a signed rule pack."""
    if not isinstance(pack, dict):
        return
    samples = pack.get("tests")
    if samples is None:
        return
    if not isinstance(samples, list):
        raise RuleValidationError("tests must be an array")
    rules = RuleSet.from_custom_pack(pack)
    for item in samples:
        if not isinstance(item, dict):
            raise RuleValidationError("each self-test must be an object")
        request = RequestView(
            ip="127.0.0.1",
            method=str(item.get("method", "GET")),
            path=str(item.get("path", "/")),
            query=str(item.get("query", "")),
            headers={"user-agent": str(item.get("user_agent", ""))},
            body=str(item.get("body", "")),
        )
        matched = bool(rules.match(request))
        expected = bool(item.get("match", True))
        if matched != expected:
            raise RuleValidationError("rule pack self-test failed for %r" % (item.get("name") or request.path))
