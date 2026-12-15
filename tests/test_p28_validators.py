"""P28 – kiểm thử Validators (bản tối thiểu)."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any

import pytest

from osint.detection.detection_input import COVERAGE_COMPLETE, DetectionInput, DetectionUnit
from osint.detection.regex_matching import (
    STATUS_COMPLETE,
    STATUS_TRUNCATED,
    MatchLimits,
    RawMatch,
    RuleMatchResult,
    match_plan,
)
from osint.detection.rule_evaluator import ScanItem, plan_scan
from osint.detection.rule_models import DetectionRule
from osint.detection.validators import (
    VALIDATION_NOT_REQUIRED,
    VALIDATION_PASSED,
    VALIDATION_UNVALIDATED,
    ValidatedMatch,
    ValidationResult,
    ValidatorRegistry,
    unknown_validator_names,
    validate_results,
)

RESOURCE_ID = "123e4567-e89b-42d3-a456-426614174000"
CONTENT_SCOPE = [{"target": "content", "unit_kinds": ["text"], "data_fields": [], "component": None}]


def make_rule(rule_id: str, value: str = r"\d+", validators: list[dict[str, Any]] | None = None) -> DetectionRule:
    return DetectionRule.from_dict(
        {
            "schema_version": "1.0",
            "rule_id": rule_id,
            "rule_version": 1,
            "name": "Rule thử",
            "description": "Rule dùng cho kiểm thử P28.",
            "category_id": rule_id.split(".")[0],
            "evidence_type": None,
            "origin": "common",
            "scope": CONTENT_SCOPE,
            "matcher": {"type": "regex", "value": value, "case_sensitive": True},
            "validators": validators or [],
            "applicability": {"targets": [], "file_types": []},
            "evidence": {"sensitive_value": False},
            "confidence_hint": "low",
            "false_positive_notes": ["Chỉ dùng trong kiểm thử."],
            "enabled": True,
            "status": "active",
            "metadata": {},
        }
    )


def make_input(text: str) -> DetectionInput:
    return DetectionInput(
        resource_id=RESOURCE_ID,
        source_url="https://example.test/a.pdf",
        final_url="https://example.test/a.pdf",
        base_url="https://example.test/a.pdf",
        local_file_name="a.pdf",
        file_type="pdf",
        mime_type="application/pdf",
        content_hash=None,
        coverage=COVERAGE_COMPLETE,
        reasons=(),
        units=(DetectionUnit(index=0, kind="text", text=text, data=None, locator=None, source_document_id=None),),
        metadata=MappingProxyType({"http": MappingProxyType({}), "document": MappingProxyType({}), "normalized": MappingProxyType({})}),
    )


def pipeline(rules: list[DetectionRule], text: str, registry: ValidatorRegistry) -> tuple[ValidationResult, ...]:
    plan = plan_scan(make_input(text), rules)
    return validate_results(match_plan(plan, rules), rules, registry)


def ref(name: str, **params: Any) -> dict[str, Any]:
    return {"name": name, "params": params}


def raw_result(rule_id: str, values: list[str], *, status: str = STATUS_COMPLETE, reasons: tuple[str, ...] = ()) -> RuleMatchResult:
    item = ScanItem("content", "content", None, MappingProxyType({"unit_index": 0}), " ".join(values))
    matches = tuple(RawMatch(rule_id, item, 0, len(v), v) for v in values)
    return RuleMatchResult(rule_id, status, reasons, matches, 1, 10, 0)


def is_even(value: str, params: Any) -> bool:
    return int(value) % 2 == 0


def shorter_than(value: str, params: Any) -> bool:
    return len(value) < params["limit"]


# ------------------------------------------------------------------ registry


def test_registry_register_get_names() -> None:
    registry = ValidatorRegistry()
    assert registry.names() == () and registry.get("is_even") is None
    registry.register("is_even", is_even)
    registry.register("shorter_than", shorter_than)
    assert registry.names() == ("is_even", "shorter_than")
    assert registry.get("is_even") is is_even


@pytest.mark.parametrize("name", ["", "Is_Even", "1abc", "a-b", "a b", "tên", "a.b"])
def test_registry_rejects_bad_names(name: str) -> None:
    with pytest.raises(ValueError):
        ValidatorRegistry().register(name, is_even)


def test_registry_rejects_non_string_name_duplicates_and_non_callable() -> None:
    registry = ValidatorRegistry()
    with pytest.raises(ValueError):
        registry.register(5, is_even)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        registry.register("x", "not callable")  # type: ignore[arg-type]
    registry.register("x", is_even)
    with pytest.raises(ValueError):
        registry.register("x", is_even)
    assert ValidatorRegistry().names() == ()  # không có trạng thái dùng chung giữa các đối tượng


# ------------------------------------------------------------------ không có validator


def test_rule_without_validators_is_not_required() -> None:
    rule = make_rule("phone_number.plain")
    (result,) = pipeline([rule], "12 34 5", ValidatorRegistry())
    assert [(v.match.value, v.validation, v.reasons) for v in result.matches] == [(x, VALIDATION_NOT_REQUIRED, ()) for x in ("12", "34", "5")]
    assert result.rejected_count == 0 and dict(result.rejected_by) == {} and result.validators_complete
    assert result.status == STATUS_COMPLETE and result.scan_reasons == ()


def test_empty_results_give_empty_tuple() -> None:
    assert validate_results([], [], ValidatorRegistry()) == ()


# ------------------------------------------------------------------ validator chạy


def test_single_validator_filters_and_counts() -> None:
    registry = ValidatorRegistry()
    registry.register("is_even", is_even)
    rule = make_rule("phone_number.even", validators=[ref("is_even")])
    (result,) = pipeline([rule], "1 2 3 4 5", registry)
    assert [(v.match.value, v.validation) for v in result.matches] == [("2", VALIDATION_PASSED), ("4", VALIDATION_PASSED)]
    assert result.rejected_count == 3 and dict(result.rejected_by) == {"is_even": 3}
    assert result.validators_complete


def test_all_validators_must_pass_and_stop_at_first_failure() -> None:
    calls: list[str] = []

    def first(value: str, params: Any) -> bool:
        calls.append("first:" + value)
        return value != "1"

    def second(value: str, params: Any) -> bool:
        calls.append("second:" + value)
        return len(value) == 1

    registry = ValidatorRegistry()
    registry.register("first", first)
    registry.register("second", second)
    rule = make_rule("phone_number.both", validators=[ref("first"), ref("second")])
    (result,) = pipeline([rule], "1 22 3", registry)
    assert [v.match.value for v in result.matches] == ["3"]
    assert dict(result.rejected_by) == {"first": 1, "second": 1} and result.rejected_count == 2
    assert calls == ["first:1", "first:22", "second:22", "first:3", "second:3"]


def test_params_are_passed_and_cannot_be_changed() -> None:
    seen: list[Any] = []

    def probe(value: str, params: Any) -> bool:
        seen.append(params)
        try:
            params["limit"] = 0
        except TypeError:
            seen.append("readonly")
        return len(value) < params["limit"]

    registry = ValidatorRegistry()
    registry.register("probe", probe)
    rule = make_rule("phone_number.limit", validators=[ref("probe", limit=3)])
    (result,) = pipeline([rule], "12 1234", registry)
    assert [v.match.value for v in result.matches] == ["12"]
    assert "readonly" in seen and dict(seen[0]) == {"limit": 3}
    assert rule.validators[0].params == {"limit": 3}


def test_validator_sees_only_the_matched_value() -> None:
    values: list[str] = []
    def collect(value: str, params: Any) -> bool:
        values.append(value)
        return True

    registry = ValidatorRegistry()
    registry.register("collect", collect)
    pipeline([make_rule("phone_number.c", validators=[ref("collect")])], "x 12 y 345", registry)
    assert values == ["12", "345"]


# ------------------------------------------------------------------ không tồn tại / lỗi


def test_unknown_validator_keeps_matches_as_unvalidated() -> None:
    rule = make_rule("phone_number.unk", validators=[ref("missing_one")])
    (result,) = pipeline([rule], "12 34", ValidatorRegistry())
    assert [(v.match.value, v.validation, v.reasons) for v in result.matches] == [
        ("12", VALIDATION_UNVALIDATED, ("validator_unknown:missing_one",)),
        ("34", VALIDATION_UNVALIDATED, ("validator_unknown:missing_one",)),
    ]
    assert result.rejected_count == 0 and not result.validators_complete


def test_unknown_validator_with_no_matches_still_marks_incomplete() -> None:
    rule = make_rule("phone_number.unk2", validators=[ref("missing_one")])
    (result,) = pipeline([rule], "không có số", ValidatorRegistry())
    assert result.matches == () and not result.validators_complete


def test_known_validator_can_still_reject_when_another_is_unknown() -> None:
    registry = ValidatorRegistry()
    registry.register("is_even", is_even)
    rule = make_rule("phone_number.mix", validators=[ref("missing_one"), ref("is_even")])
    (result,) = pipeline([rule], "1 2", registry)
    assert [(v.match.value, v.validation) for v in result.matches] == [("2", VALIDATION_UNVALIDATED)]
    assert result.rejected_count == 1 and dict(result.rejected_by) == {"is_even": 1}
    assert result.matches[0].reasons == ("validator_unknown:missing_one",)


def test_validator_exception_keeps_match_as_unvalidated_and_does_not_crash() -> None:
    def boom(value: str, params: Any) -> bool:
        if value == "13":
            raise RuntimeError("secret detail 13")
        return True

    registry = ValidatorRegistry()
    registry.register("boom", boom)
    rule = make_rule("phone_number.err", validators=[ref("boom")])
    (result,) = pipeline([rule], "12 13", registry)
    assert [(v.match.value, v.validation, v.reasons) for v in result.matches] == [
        ("12", VALIDATION_PASSED, ()),
        ("13", VALIDATION_UNVALIDATED, ("validator_error:boom",)),
    ]
    assert not result.validators_complete
    assert "secret" not in repr(result.matches[1].reasons)


@pytest.mark.parametrize("outcome", [None, 1, 0, "yes", [], 0.0])
def test_non_bool_result_is_an_error_not_a_pass_or_reject(outcome: Any) -> None:
    registry = ValidatorRegistry()
    registry.register("odd", lambda value, params: outcome)
    rule = make_rule("phone_number.odd", validators=[ref("odd")])
    (result,) = pipeline([rule], "5", registry)
    assert [(v.validation, v.reasons) for v in result.matches] == [(VALIDATION_UNVALIDATED, ("validator_error:odd",))]
    assert result.rejected_count == 0 and not result.validators_complete


def test_keyboard_interrupt_is_not_swallowed() -> None:
    def interrupt(value: str, params: Any) -> bool:
        raise KeyboardInterrupt

    registry = ValidatorRegistry()
    registry.register("interrupt", interrupt)
    with pytest.raises(KeyboardInterrupt):
        pipeline([make_rule("phone_number.ki", validators=[ref("interrupt")])], "5", registry)


def test_unknown_validator_names_helper() -> None:
    registry = ValidatorRegistry()
    registry.register("is_even", is_even)
    rules = [
        make_rule("phone_number.a", validators=[ref("zeta"), ref("is_even")]),
        make_rule("phone_number.b"),
        make_rule("phone_number.c", validators=[ref("alpha"), ref("zeta")]),
    ]
    assert unknown_validator_names(rules, registry) == ("zeta", "alpha")
    assert unknown_validator_names([], registry) == ()
    registry.register("zeta", is_even)
    registry.register("alpha", is_even)
    assert unknown_validator_names(rules, registry) == ()


# ------------------------------------------------------------------ hợp đồng chung


def test_status_and_scan_reasons_are_carried() -> None:
    rule = make_rule("phone_number.t")
    result = raw_result("phone_number.t", ["1"], status=STATUS_TRUNCATED, reasons=("match_limit_rule",))
    (validated,) = validate_results([result], [rule], ValidatorRegistry())
    assert validated.status == STATUS_TRUNCATED and validated.scan_reasons == ("match_limit_rule",)
    assert validated.matches[0].match is result.matches[0]


def test_results_keep_input_order_and_unrelated_rules_are_ignored() -> None:
    rule_a, rule_b, rule_c = make_rule("phone_number.a"), make_rule("phone_number.b"), make_rule("phone_number.c")
    results = [raw_result("phone_number.b", ["1"]), raw_result("phone_number.a", ["2"])]
    validated = validate_results(results, [rule_a, rule_b, rule_c], ValidatorRegistry())
    assert [v.rule_id for v in validated] == ["phone_number.b", "phone_number.a"]


def test_missing_rule_for_result_raises() -> None:
    with pytest.raises(ValueError):
        validate_results([raw_result("phone_number.zz", ["1"])], [make_rule("phone_number.a")], ValidatorRegistry())


def test_bad_registry_type() -> None:
    with pytest.raises(TypeError):
        validate_results([], [], {})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        unknown_validator_names([], None)  # type: ignore[arg-type]


def test_results_are_frozen_read_only_and_deterministic() -> None:
    registry = ValidatorRegistry()
    registry.register("is_even", is_even)
    rules = [make_rule("phone_number.even", validators=[ref("is_even")])]
    plan = plan_scan(make_input("1 2 3"), rules)
    raw = match_plan(plan, rules)
    first = validate_results(raw, rules, registry)
    assert first == validate_results(raw, rules, registry)
    (result,) = first
    with pytest.raises(AttributeError):
        result.rejected_count = 0  # type: ignore[misc]
    with pytest.raises(TypeError):
        result.rejected_by["x"] = 1  # type: ignore[index]
    assert isinstance(result.matches, tuple) and isinstance(result.matches[0], ValidatedMatch)


def test_input_results_are_not_modified() -> None:
    registry = ValidatorRegistry()
    registry.register("is_even", is_even)
    rules = [make_rule("phone_number.even", validators=[ref("is_even")])]
    raw = match_plan(plan_scan(make_input("1 2 3"), rules), rules, MatchLimits())
    before = [m.value for r in raw for m in r.matches]
    validate_results(raw, rules, registry)
    assert [m.value for r in raw for m in r.matches] == before == ["1", "2", "3"]
