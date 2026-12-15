"""P22 – kiểm thử hàm sinh Target Rule từ domain hoặc URL do người dùng nhập.

Không mạng, không ghi file.
"""

from __future__ import annotations

import ast
import json
import re
import time
from pathlib import Path
from typing import Any

import pytest

from osint.detection import target_rules
from osint.detection.rule_models import DetectionRule, RuleSet
from osint.detection.target_rules import (
    build_target_rule_set,
    normalize_target_host,
)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_FILE = ROOT / "rules" / "targets" / "example_portal.json"
TIME_LIMIT_SECONDS = 2.0
N = 100_000

VALID_INPUTS = [
    ("portal.example.org", "portal.example.org"),
    ("Portal.Example.ORG", "portal.example.org"),
    ("portal.example.org.", "portal.example.org"),
    ("  portal.example.org  ", "portal.example.org"),
    ("https://Portal.Example.org:8443/a/b?x=1#f", "portal.example.org"),
    ("HTTP://portal.example.org", "portal.example.org"),
    ("http://user:pw@portal.example.org/x", "portal.example.org"),
    ("portal.example.org:8080/path", "portal.example.org"),
    ("bücher.example.com", "xn--bcher-kva.example.com"),
    ("a-b.c.gov.vn", "a-b.c.gov.vn"),
    ("sub1.sub2.sub3.example.vn", "sub1.sub2.sub3.example.vn"),
    ("xn--bcher-kva.example.com", "xn--bcher-kva.example.com"),
    ("a.com/../..", "a.com"),
]

INVALID_INPUTS = [
    "",
    "   ",
    "http://",
    "https:///path",
    "192.168.1.1",
    "http://10.0.0.1:8080/x",
    "[::1]",
    "http://[2001:db8::1]/",
    "localhost",
    "http://localhost:3000",
    "*.example.org",
    "a*.example.org",
    "a.com|evil.com",
    "a.com)(",
    "a b.com",
    "a.com\n.b.com",
    "a.com\r\nHost: evil",
    "a.com\t.b.com",
    "a.com\x00.b.com",
    "a.com​.b.com",
    "a..b.com",
    "-a.com",
    "a-.com",
    "a_b.com",
    "a%2eb.com",
    "http://a.com:99999",
    "http://a.com:abc",
    "ftp://a.com",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "x" * 64 + ".com",
    ("a" * 60 + ".") * 5 + "com",
    "a." * 2000 + "com",
]

SUBDOMAIN_RULE = "domain_subdomain.{slug}_subdomain"
EMAIL_RULE = "email_address.{slug}_email"


def _raw_rule(rule_set: RuleSet, category_id: str) -> DetectionRule:
    return next(rule for rule in rule_set.rules if rule.category_id == category_id)


def _pattern(rule: DetectionRule) -> re.Pattern[str]:
    flags = 0 if rule.matcher.case_sensitive else re.IGNORECASE
    return re.compile(rule.matcher.value, flags)


@pytest.mark.parametrize(("raw", "expected"), VALID_INPUTS)
def test_b01_normalization_accepts_domains_and_urls(raw: str, expected: str) -> None:
    assert normalize_target_host(raw) == expected


@pytest.mark.parametrize("raw", INVALID_INPUTS)
def test_b02_normalization_rejects_unsafe_input(raw: str) -> None:
    with pytest.raises(ValueError):
        normalize_target_host(raw)


@pytest.mark.parametrize("raw", [None, 123, b"a.com", ["a.com"], object()])
def test_b03_non_string_input_is_type_error(raw: Any) -> None:
    with pytest.raises(TypeError):
        normalize_target_host(raw)
    with pytest.raises(TypeError):
        build_target_rule_set(raw)


@pytest.mark.parametrize("raw", INVALID_INPUTS)
def test_b04_builder_never_returns_rule_set_for_invalid_input(raw: str) -> None:
    with pytest.raises(ValueError):
        build_target_rule_set(raw)


def test_b05_result_is_valid_target_specific_rule_set() -> None:
    rule_set = build_target_rule_set("https://Portal.Example.org:8443/x")
    assert isinstance(rule_set, RuleSet)
    assert rule_set.rule_set_id == "target_portal_example_org"
    assert RuleSet.from_dict(rule_set.to_dict()).to_dict() == rule_set.to_dict()
    assert len(rule_set.rules) == 2
    for rule in rule_set.rules:
        assert rule.origin == "target_specific"
        assert [target.host for target in rule.applicability.targets] == ["portal.example.org"]
        assert rule.validators == []
        assert rule.rule_version == 1
        assert rule.false_positive_notes
        assert rule.enabled is True
        assert rule.matcher.type == "regex"
        assert rule.matcher.case_sensitive is False
        assert rule.evidence.sensitive_value is False
        assert rule.metadata["generated_by"] == "build_target_rule_set"
        assert "severity" not in json.dumps(rule.to_dict())


def test_b06_rule_ids_follow_convention() -> None:
    rule_set = build_target_rule_set("portal.example.org")
    ids = [rule.rule_id for rule in rule_set.rules]
    assert ids == [
        SUBDOMAIN_RULE.format(slug="portal_example_org"),
        EMAIL_RULE.format(slug="portal_example_org"),
    ]


def test_b07_rule_ids_differ_for_hosts_that_differ_only_by_hyphen_or_dot() -> None:
    first = build_target_rule_set("a-b.example.com")
    second = build_target_rule_set("a.b.example.com")
    assert first.rule_set_id != second.rule_set_id
    assert not {r.rule_id for r in first.rules} & {r.rule_id for r in second.rules}


def test_b08_same_input_gives_same_output() -> None:
    first = build_target_rule_set("portal.example.org", "example.org")
    second = build_target_rule_set("https://PORTAL.example.org/", "example.org")
    assert first.to_dict() == second.to_dict()


def test_b09_long_hosts_still_produce_valid_rule_sets() -> None:
    host = ".".join(char * 60 for char in "xyzw") + ".com"
    rule_set = build_target_rule_set(host)
    assert all(len(rule.rule_id) <= 100 for rule in rule_set.rules)
    other = build_target_rule_set(host.replace("x", "q", 1))
    assert rule_set.rule_set_id != other.rule_set_id
    assert build_target_rule_set(host, host).rule_set_id == rule_set.rule_set_id


def test_b10_matches_golden_example_rules() -> None:
    golden = json.loads(EXAMPLE_FILE.read_text(encoding="utf-8"))["rules"]
    built = build_target_rule_set("portal.example.org", "example.org")
    assert len(golden) == len(built.rules)
    for expected, rule in zip(golden, built.rules, strict=True):
        assert expected["category_id"] == rule.category_id
        assert expected["matcher"]["value"] == rule.matcher.value
        assert expected["matcher"]["case_sensitive"] == rule.matcher.case_sensitive
        assert expected["scope"] == [scope.to_dict() for scope in rule.scope]
        assert expected["origin"] == rule.origin
        assert expected["applicability"] == rule.applicability.to_dict()


def test_b11_default_scope_is_the_entered_host() -> None:
    rule_set = build_target_rule_set("portal.example.org")
    pattern = _pattern(_raw_rule(rule_set, "domain_subdomain"))
    assert pattern.search("a.portal.example.org") is not None
    assert pattern.search("portal.example.org") is None
    assert pattern.search("admin.example.org") is None


def test_b12_org_domain_widens_scope_to_parent_domain() -> None:
    rule_set = build_target_rule_set("portal.example.org", "example.org")
    pattern = _pattern(_raw_rule(rule_set, "domain_subdomain"))
    assert pattern.search("admin.example.org") is not None
    assert pattern.search("a.portal.example.org") is not None
    assert pattern.search("portal.example.org") is None
    assert pattern.search("PORTAL.EXAMPLE.ORG/x") is None
    assert pattern.search("admin.example.com") is None


@pytest.mark.parametrize(
    "org_domain",
    ["other.org", "ample.org", "xexample.org", "org", "portal.example.org.evil.com", "192.168.1.1"],
)
def test_b13_org_domain_must_be_host_or_parent(org_domain: str) -> None:
    with pytest.raises(ValueError):
        build_target_rule_set("portal.example.org", org_domain)


def test_b14_email_rule_behaviour() -> None:
    rule_set = build_target_rule_set("portal.example.org", "example.org")
    pattern = _pattern(_raw_rule(rule_set, "email_address"))
    for text in ("a@example.org", "A.B@EXAMPLE.ORG", "x@mail.example.org", "y+z@portal.example.org"):
        assert pattern.search(text) is not None, text
    for text in ("a@example.com", "a@example.org.vn", "a@xexample.org", "a@exampleXorg", "example.org"):
        assert pattern.search(text) is None, text


@pytest.mark.parametrize("host", ["a-b.c.gov.vn", "x.y.z.example.com", "a.co", "xn--bcher-kva.de"])
def test_b15_dots_are_escaped_in_patterns(host: str) -> None:
    rule_set = build_target_rule_set(host)
    wrong = "a." + host.replace(".", "X")
    for rule in rule_set.rules:
        pattern = _pattern(rule)
        assert pattern.search(wrong) is None
        assert pattern.search("a@" + host.replace(".", "X")) is None
    assert _pattern(_raw_rule(rule_set, "domain_subdomain")).search("a." + host) is not None
    assert _pattern(_raw_rule(rule_set, "email_address")).search("a@" + host) is not None


@pytest.mark.parametrize(
    "host",
    ["a-b.c.gov.vn", "x.y.z.example.com", "a.b", "-".join(["a"] * 20) + ".example.com"],
)
def test_b16_generated_patterns_are_fast_on_adversarial_text(host: str) -> None:
    rule_set = build_target_rule_set(host)
    texts = [
        "a" * N,
        "a." * (N // 2),
        "a-" * (N // 2),
        "a@" * (N // 2),
        "a" * N + "@" + host,
        "a." * (N // 2) + host,
        host * (N // len(host)),
        ("a@" + host + " ") * (N // (len(host) + 3)),
    ]
    for rule in rule_set.rules:
        pattern = _pattern(rule)
        for text in texts:
            start = time.perf_counter()
            pattern.search(text)
            assert time.perf_counter() - start < TIME_LIMIT_SECONDS


def test_b17_module_has_no_io_or_network_imports() -> None:
    tree = ast.parse(Path(target_rules.__file__).read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add((node.module or "").split(".")[0])
    forbidden = {"os", "socket", "requests", "http", "pathlib", "subprocess", "shutil", "io"}
    assert not names & forbidden
    assert "urllib" in names
    assert not any(
        isinstance(node, ast.ImportFrom) and node.module == "urllib.request"
        for node in ast.walk(tree)
    )
    calls = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert "open" not in calls
