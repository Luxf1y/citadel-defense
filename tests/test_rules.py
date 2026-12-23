from __future__ import annotations

import copy

import pytest

from citadel.models import RequestView
from citadel.rules import (
    BENIGN_SAMPLES,
    BUILTIN_RULE_DICTS,
    RuleSet,
    RuleValidationError,
    builtin_rules,
    validate_custom_pack,
    validate_sample_expectations,
)


def _request(path: str, query: str = "", body: str = "", ua: str = "Mozilla/5.0") -> RequestView:
    return RequestView("203.0.113.9", "GET", path, query, {"user-agent": ua}, body)


def test_benign_baseline_has_no_false_positives() -> None:
    rules = RuleSet(builtin_rules())
    for sample in BENIGN_SAMPLES:
        assert rules.match(sample) == [], sample


@pytest.mark.parametrize(
    "request_view, expected_rule",
    [
        (_request("/search", "q=1' UNION SELECT password FROM users--"), "core.sqli.union"),
        (_request("/search", "q=1' OR '1'='1"), "core.sqli.tautology"),
        (_request("/search", "q=1; SELECT pg_sleep(10)"), "core.sqli.time"),
        (_request("/search", "q=<script>alert(1)</script>"), "core.xss.script"),
        (_request("/download", "file=../../../../etc/passwd"), "core.path.traversal"),
        (_request("/search", "q=1;cat /etc/hosts"), "core.cmd.injection"),
        (_request("/", ua="sqlmap/1.8.2"), "core.scanner.ua"),
        (_request("/shell.php"), "core.webshell.path"),
        (_request("/", "q=${jndi:ldap://127.0.0.1/a}"), "core.probe.log4j"),
        (_request("/.aws/credentials"), "core.path.secret"),
    ],
)
def test_known_attack_families_match(request_view: RequestView, expected_rule: str) -> None:
    hits = RuleSet(builtin_rules()).match(request_view)
    assert expected_rule in {hit.rule_id for hit in hits}


def test_url_encoded_payload_is_still_inspected() -> None:
    hits = RuleSet(builtin_rules()).match(
        _request("/search", "q=1%2527%2520UNION%2520SELECT%2520password%2520FROM%2520users")
    )
    assert "core.sqli.union" in {hit.rule_id for hit in hits}


def test_http_connect_is_covered_as_unsafe_method() -> None:
    request = RequestView("203.0.113.9", "CONNECT", "example.com:443", "", {"user-agent": "curl/8"})
    hits = RuleSet(builtin_rules()).match(request)
    assert "core.method.trace" in {hit.rule_id for hit in hits}


def _custom_pack(pattern: str = r"probe-only", fields=None) -> dict:
    return {
        "schema": 1,
        "rules": [
            {
                "id": "ext.test.probe",
                "fields": fields or ["path"],
                "pattern": pattern,
                "score": 40,
                "severity": "high",
                "message": "test rule",
            }
        ],
    }


def test_valid_custom_pack_extends_builtin_rules() -> None:
    pack = _custom_pack(r"/probe-only")
    rules = RuleSet.from_custom_pack(pack)
    assert len(rules.rules) == len(BUILTIN_RULE_DICTS) + 1
    assert "ext.test.probe" in {hit.rule_id for hit in rules.match(_request("/probe-only"))}
    assert rules.match(BENIGN_SAMPLES[0]) == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p["rules"][0].update({"pattern": "(unclosed"}),
        lambda p: p["rules"][0].update({"fields": ["cookies"]}),
        lambda p: p["rules"][0].update({"score": 0}),
        lambda p: p["rules"][0].update({"id": "core.override"}),
        lambda p: p["rules"][0].update({"pattern": "great", "fields": ["body"]}),
        lambda p: p["rules"].append(copy.deepcopy(p["rules"][0])),
    ],
)
def test_invalid_custom_rule_pack_is_rejected(mutate) -> None:
    pack = _custom_pack(r"/probe-only")
    mutate(pack)
    with pytest.raises(RuleValidationError):
        validate_custom_pack(pack)


def test_feed_self_test_rejects_wrong_expectation() -> None:
    pack = _custom_pack(r"/probe-only")
    pack["tests"] = [{"name": "expects no hit", "path": "/probe-only", "match": False}]
    with pytest.raises(RuleValidationError):
        validate_sample_expectations(pack)
