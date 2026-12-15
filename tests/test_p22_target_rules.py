"""P22 – kiểm thử bộ Target Rule (Rule riêng cho từng mục tiêu).

Kiểm thử chung cho MỌI file trong rules/targets/ (hiện có một bộ mẫu).
Chỉ dùng dữ liệu trong repo; không mạng, không ghi file.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import pytest

from osint.detection.rule_models import RuleSet

ROOT = Path(__file__).resolve().parents[1]
COMMON_DIR = ROOT / "rules" / "common"
TARGETS_DIR = ROOT / "rules" / "targets"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "rules" / "targets"

TIME_LIMIT_SECONDS = 2.0
N = 100_000
TARGET_ID_PATTERN = re.compile(r"^[a-z0-9_]+$")
EXAMPLE_TARGET_ID = "example_portal"
RESERVED_EXAMPLE_DOMAIN = "example.org"

ADVERSARIAL = {
    "alnum": "a" * N,
    "alnum_dot": "a." * (N // 2),
    "hyphen_dot": "a-" * (N // 2),
    "dots": "." * N,
    "at_repeat": "a@" * (N // 2),
    "at_long": "a" * N + "@example.org",
    "labels_domain": "a." * (N // 2) + "example.org",
    "hyphen_domain": "a-" * (N // 2) + ".example.org",
    "host_repeat": "portal.example.org" * (N // 18),
    "domain_repeat": "a.example.org" * (N // 13),
    "email_repeat": "a@example.org " * (N // 14),
    "spaces": " " * N,
    "slash": "/" * N,
}


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _target_ids() -> list[str]:
    return sorted(path.stem for path in TARGETS_DIR.glob("*.json"))


TARGET_IDS = _target_ids()
RAW_SETS = {target_id: _load_json(TARGETS_DIR / f"{target_id}.json") for target_id in TARGET_IDS}
RAW_RULES = [rule for data in RAW_SETS.values() for rule in data["rules"]]
RULES_BY_ID = {rule["rule_id"]: rule for rule in RAW_RULES}
RULE_IDS = [rule["rule_id"] for rule in RAW_RULES]
COMMON_RULE_IDS = [
    rule["rule_id"]
    for path in sorted(COMMON_DIR.glob("*.json"))
    for rule in _load_json(path)["rules"]
]
FIXTURES = {path.stem: _load_json(path) for path in sorted(FIXTURES_DIR.glob("*.json"))}


def _compile(rule: dict[str, Any]) -> re.Pattern[str]:
    flags = 0 if rule["matcher"]["case_sensitive"] else re.IGNORECASE
    return re.compile(rule["matcher"]["value"], flags)


def _fixture_entry(rule_id: str) -> dict[str, Any]:
    target_id = next(
        key for key, data in RAW_SETS.items() if any(r["rule_id"] == rule_id for r in data["rules"])
    )
    entry: dict[str, Any] = FIXTURES[target_id][rule_id]
    return entry


def _sample_params(kind: str) -> list[Any]:
    params = []
    for rule_id in RULE_IDS:
        for index, sample in enumerate(_fixture_entry(rule_id)[kind]):
            params.append(pytest.param(rule_id, sample, id=f"{rule_id}#{index}"))
    return params


def test_t01_at_least_one_target_rule_set() -> None:
    assert TARGET_IDS, "rules/targets/ phải có ít nhất một bộ Target Rule"


@pytest.mark.parametrize("target_id", TARGET_IDS)
def test_t02_target_id_is_valid_and_file_is_rule_set(target_id: str) -> None:
    assert TARGET_ID_PATTERN.fullmatch(target_id)
    rule_set = RuleSet.from_dict(RAW_SETS[target_id])
    assert len(rule_set.rules) == len(RAW_SETS[target_id]["rules"]) >= 1


@pytest.mark.parametrize("target_id", TARGET_IDS)
def test_t03_rule_set_id_matches_file_name(target_id: str) -> None:
    assert RAW_SETS[target_id]["rule_set_id"] == f"target_{target_id}"


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_t04_target_rule_invariants(rule_id: str) -> None:
    rule = RULES_BY_ID[rule_id]
    assert rule["origin"] == "target_specific"
    assert rule["applicability"]["targets"]
    assert rule["validators"] == []
    assert rule["rule_version"] == 1
    assert rule["false_positive_notes"]
    assert rule["matcher"]["type"] == "regex"
    assert '"severity"' not in json.dumps(rule)


@pytest.mark.parametrize("target_id", TARGET_IDS)
def test_t05_rule_id_carries_target_id(target_id: str) -> None:
    for rule in RAW_SETS[target_id]["rules"]:
        category_id, slug = rule["rule_id"].split(".", 1)
        assert category_id == rule["category_id"]
        assert slug.startswith(f"{target_id}_")


def test_t06_rule_ids_unique_across_target_and_common() -> None:
    assert len(RULE_IDS) == len(set(RULE_IDS))
    assert not set(RULE_IDS) & set(COMMON_RULE_IDS)


@pytest.mark.parametrize("target_id", TARGET_IDS)
def test_t07_fixture_file_matches_rule_set(target_id: str) -> None:
    assert target_id in FIXTURES
    rule_ids = {rule["rule_id"] for rule in RAW_SETS[target_id]["rules"]}
    assert set(FIXTURES[target_id]) == rule_ids


def test_t07_no_orphan_fixture_files() -> None:
    assert sorted(FIXTURES) == TARGET_IDS


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_t08_fixture_has_min_three_samples(rule_id: str) -> None:
    entry = _fixture_entry(rule_id)
    assert len(entry["should_match"]) >= 3
    assert len(entry["should_not_match"]) >= 3


@pytest.mark.parametrize(("rule_id", "sample"), _sample_params("should_match"))
def test_t09_should_match(rule_id: str, sample: str) -> None:
    assert _compile(RULES_BY_ID[rule_id]).search(sample) is not None


@pytest.mark.parametrize(("rule_id", "sample"), _sample_params("should_not_match"))
def test_t09_should_not_match(rule_id: str, sample: str) -> None:
    assert _compile(RULES_BY_ID[rule_id]).search(sample) is None


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_t10_adversarial_inputs_are_fast(rule_id: str) -> None:
    pattern = _compile(RULES_BY_ID[rule_id])
    for name, text in ADVERSARIAL.items():
        start = time.perf_counter()
        pattern.search(text)
        elapsed = time.perf_counter() - start
        assert elapsed < TIME_LIMIT_SECONDS, f"{rule_id} took {elapsed:.2f}s on {name!r}"


# --- Bộ mẫu example_portal --------------------------------------------------

def test_t11_example_set_uses_reserved_domain_only() -> None:
    data = RAW_SETS[EXAMPLE_TARGET_ID]
    for rule in data["rules"]:
        for target in rule["applicability"]["targets"]:
            assert target["host"].endswith(RESERVED_EXAMPLE_DOMAIN)
        assert "example\\.org" in rule["matcher"]["value"]
    text = json.dumps(FIXTURES[EXAMPLE_TARGET_ID])
    assert ".vn" not in text.replace("example.org.vn", "")


def test_t12_example_domain_rule_excludes_the_target_host_itself() -> None:
    rule = RULES_BY_ID["domain_subdomain.example_portal_org_subdomain"]
    pattern = _compile(rule)
    assert pattern.search("portal.example.org") is None
    assert pattern.search("a.portal.example.org") is not None
    assert pattern.search("admin.example.org") is not None


def test_t13_example_rules_escape_dots() -> None:
    for rule in RAW_SETS[EXAMPLE_TARGET_ID]["rules"]:
        pattern = _compile(rule)
        assert pattern.search("adminXexampleXorg") is None
        assert pattern.search("a@exampleXorg") is None
