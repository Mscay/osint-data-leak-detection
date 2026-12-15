"""P28b – validator ngữ cảnh: cơ chế ở P28 và validator dựng sẵn not_near_keywords/near_keywords/luhn_valid."""

from __future__ import annotations

import json
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from osint.detection.builtin_validators import (
    BUILTIN_CONTEXT_VALIDATORS,
    default_registry,
    luhn_valid,
    near_keywords,
    not_near_keywords,
)
from osint.detection.detection_input import COVERAGE_COMPLETE, DetectionInput, DetectionUnit
from osint.detection.regex_matching import match_plan
from osint.detection.rule_evaluator import plan_scan
from osint.detection.rule_models import DetectionRule
from osint.detection.validators import (
    CONTEXT_CHARS_AFTER,
    CONTEXT_CHARS_BEFORE,
    VALIDATION_PASSED,
    VALIDATION_UNVALIDATED,
    MatchContext,
    ValidatorRegistry,
    validate_results,
)

RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "common"
EMPTY: dict[str, Any] = {}


def make_input(*texts: str) -> DetectionInput:
    units = tuple(
        DetectionUnit(index=i, kind="text", text=text, data=None, locator=None, source_document_id=None)
        for i, text in enumerate(texts)
    )
    return DetectionInput(
        resource_id="123e4567-e89b-42d3-a456-426614174000",
        source_url="https://example.test/a.html",
        final_url="https://example.test/a.html",
        base_url="https://example.test/a.html",
        local_file_name="a.html",
        file_type="html",
        mime_type="text/html",
        content_hash=None,
        coverage=COVERAGE_COMPLETE,
        reasons=(),
        units=units,
        metadata=MappingProxyType({"http": MappingProxyType({}), "document": MappingProxyType({}), "normalized": MappingProxyType({})}),
    )


def rule_with(validators: list[dict[str, Any]], regex: str = r"\d{10}") -> DetectionRule:
    data = json.loads((RULES_DIR / "phone_number.json").read_text(encoding="utf-8"))["rules"][0]
    data = dict(data, validators=validators)
    data["matcher"] = {"type": "regex", "value": regex, "case_sensitive": False}
    return DetectionRule.from_dict(data)


def run(rule: DetectionRule, registry: ValidatorRegistry, *texts: str):
    plan = plan_scan(make_input(*texts), [rule])
    return validate_results(match_plan(plan, [rule]), [rule], registry)


# ---------------------------------------------------------------- cơ chế P28

def test_register_contextual_flag() -> None:
    registry = ValidatorRegistry()
    registry.register("plain_check", lambda value, params: True)
    registry.register("ctx_check", lambda value, params, context: True, context=True)
    assert registry.is_contextual("plain_check") is False
    assert registry.is_contextual("ctx_check") is True
    assert registry.is_contextual("missing") is False


def test_contextual_validator_receives_same_line_context() -> None:
    seen: list[MatchContext] = []

    def capture(value: str, params: Any, context: MatchContext) -> bool:
        seen.append(context)
        return True

    registry = ValidatorRegistry()
    registry.register("capture", capture, context=True)
    rule = rule_with([{"name": "capture", "params": {}}])
    results = run(rule, registry, "dòng trên\nMã vận đơn: 0912345678 hết dòng\ndòng dưới")
    assert seen == [MatchContext("Mã vận đơn: ", " hết dòng")]
    assert results[0].matches[0].validation == VALIDATION_PASSED


def test_context_is_limited_to_60_before_and_30_after() -> None:
    seen: list[MatchContext] = []

    def capture(value: str, params: Any, context: MatchContext) -> bool:
        seen.append(context)
        return True

    registry = ValidatorRegistry()
    registry.register("capture", capture, context=True)
    text = "a" * 200 + " 0912345678 " + "b" * 200
    run(rule_with([{"name": "capture", "params": {}}]), registry, text)
    assert len(seen[0].before) == CONTEXT_CHARS_BEFORE == 60
    assert len(seen[0].after) == CONTEXT_CHARS_AFTER == 30
    assert seen[0].before.endswith(" ") and seen[0].after.startswith(" ")


def test_context_at_text_edges() -> None:
    seen: list[MatchContext] = []
    registry = ValidatorRegistry()
    registry.register("capture", lambda value, params, context: seen.append(context) or True, context=True)
    run(rule_with([{"name": "capture", "params": {}}]), registry, "0912345678")
    assert seen == [MatchContext("", "")]


def test_carriage_return_also_ends_context() -> None:
    seen: list[MatchContext] = []
    registry = ValidatorRegistry()
    registry.register("capture", lambda value, params, context: seen.append(context) or True, context=True)
    run(rule_with([{"name": "capture", "params": {}}]), registry, "x\rA 0912345678 B\ry")
    assert seen == [MatchContext("A ", " B")]


def test_contextual_false_rejects_and_counts() -> None:
    registry = ValidatorRegistry()
    registry.register("never", lambda value, params, context: False, context=True)
    results = run(rule_with([{"name": "never", "params": {}}]), registry, "0912345678")
    assert results[0].matches == () and results[0].rejected_by == {"never": 1}


def test_contextual_error_keeps_match_unvalidated() -> None:
    def boom(value: str, params: Any, context: MatchContext) -> bool:
        raise RuntimeError("x")

    registry = ValidatorRegistry()
    registry.register("boom", boom, context=True)
    results = run(rule_with([{"name": "boom", "params": {}}]), registry, "0912345678")
    match = results[0].matches[0]
    assert match.validation == VALIDATION_UNVALIDATED and match.reasons == ("validator_error:boom",)
    assert results[0].validators_complete is False


def test_plain_validator_still_gets_two_arguments() -> None:
    registry = ValidatorRegistry()
    registry.register("plain", lambda value, params: value.startswith("09"))
    results = run(rule_with([{"name": "plain", "params": {}}]), registry, "0912345678 0812345678")
    assert [m.match.value for m in results[0].matches] == ["0912345678"]


def test_plain_and_contextual_validators_can_be_combined_in_order() -> None:
    registry = ValidatorRegistry()
    registry.register("plain", lambda value, params: True)
    registry.register("ctx", lambda value, params, context: "ok" in context.before, context=True)
    rule = rule_with([{"name": "plain", "params": {}}, {"name": "ctx", "params": {}}])
    results = run(rule, registry, "ok 0912345678\nno 0812345678")
    assert [m.match.value for m in results[0].matches] == ["0912345678"]


def test_default_registry_marks_context_validators() -> None:
    registry = default_registry()
    for name in BUILTIN_CONTEXT_VALIDATORS:
        assert registry.is_contextual(name)
    assert registry.is_contextual("luhn_valid") is False


# ---------------------------------------------------------------- not_near_keywords / near_keywords

def ctx(before: str = "", after: str = "") -> MatchContext:
    return MatchContext(before, after)


@pytest.mark.parametrize(
    ("before", "expected"),
    [
        ("Mã vận đơn: ", False),
        ("MÃ VẬN ĐƠN: ", False),
        ("ma van don: ", False),
        ("Mã  vận   đơn:\t", False),
        ("Liên hệ: ", True),
        ("Số điện thoại: ", True),
        ("trackings: ", True),  # từ khóa phải đủ nguyên từ
        ("", True),
    ],
)
def test_not_near_keywords_before(before: str, expected: bool) -> None:
    params = {"keywords": ["vận đơn", "tracking"], "distance": 12}
    assert not_near_keywords("0912345678", params, ctx(before)) is expected


def test_distance_is_the_gap_between_keyword_and_value() -> None:
    params = {"keywords": ["version"], "distance": 5}
    assert not_near_keywords("1.2.3.4", params, ctx("version ")) is False
    assert not_near_keywords("1.2.3.4", params, ctx("version " + "x" * 6)) is True
    assert not_near_keywords("1.2.3.4", {"keywords": ["version"]}, ctx("version " + "x" * 40)) is False  # không giới hạn


def test_side_after_and_both() -> None:
    params_after = {"keywords": ["mst"], "side": "after", "distance": 4}
    assert not_near_keywords("v", params_after, ctx("MST ", " MST")) is False
    assert not_near_keywords("v", params_after, ctx("MST ", " abc")) is True
    assert not_near_keywords("v", {"keywords": ["mst"], "side": "both"}, ctx("MST ", "")) is False
    assert not_near_keywords("v", {"keywords": ["mst"], "side": "before"}, ctx("", "MST")) is True


def test_near_keywords_is_the_inverse_gate() -> None:
    params = {"keywords": ["visa", "số thẻ"], "distance": 12}
    assert near_keywords("v", params, ctx("Số thẻ: ")) is True
    assert near_keywords("v", params, ctx("Mã: ")) is False


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"keywords": []},
        {"keywords": "abc"},
        {"keywords": [1]},
        {"keywords": [" "]},
        {"keywords": ["a"] * 51},
        {"keywords": ["a" * 61]},
        {"keywords": ["a"], "side": "middle"},
        {"keywords": ["a"], "distance": -1},
        {"keywords": ["a"], "distance": 101},
        {"keywords": ["a"], "distance": True},
        {"keywords": ["a"], "distance": "3"},
    ],
)
def test_bad_params_raise_value_error(params: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        not_near_keywords("v", params, ctx("a"))
    with pytest.raises(ValueError):
        near_keywords("v", params, ctx("a"))


def test_bad_params_keep_match_as_unvalidated_via_p28() -> None:
    rule = rule_with([{"name": "not_near_keywords", "params": {"keywords": []}}])
    results = run(rule, default_registry(), "Mã vận đơn: 0912345678")
    assert results[0].matches[0].reasons == ("validator_error:not_near_keywords",)


# ---------------------------------------------------------------- luhn_valid

@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("4111111111111111", True),
        ("4111 1111 1111 1111", True),
        ("4111-1111-1111-1111", True),
        ("5500000000000004", True),
        ("378282246310005", True),
        ("4111111111111112", False),
        ("411111111111", False),  # 12 chữ số
        ("41111111111111111111", False),  # 20 chữ số
        ("4111 1111 1111 111a", False),
        ("", False),
    ],
)
def test_luhn_valid(value: str, expected: bool) -> None:
    assert luhn_valid(value, EMPTY) is expected
