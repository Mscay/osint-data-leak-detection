"""P27 – kiểm thử Regex Matching."""

from __future__ import annotations

import itertools
import re
import time
from types import MappingProxyType
from typing import Any, Callable

import pytest

from osint.detection.detection_input import COVERAGE_COMPLETE, DetectionInput, DetectionUnit
from osint.detection.regex_matching import (
    REASON_MATCH_LIMIT_ITEM,
    REASON_MATCH_LIMIT_RULE,
    REASON_TIME_BUDGET,
    STATUS_COMPLETE,
    STATUS_TIME_BUDGET,
    STATUS_TRUNCATED,
    MatchLimits,
    RawMatch,
    RuleMatchResult,
    compile_matcher,
    iter_matches,
    match_plan,
    match_rule,
)
from osint.detection.rule_evaluator import plan_scan
from osint.detection.rule_loader import load_rule_sets
from osint.detection.rule_models import DetectionRule

RESOURCE_ID = "123e4567-e89b-42d3-a456-426614174000"
NFD_NAME = "Nguye\u0302\u0303n"
NFC_NAME = "Nguy\u1ec5n"
CONTENT_SCOPE = [{"target": "content", "unit_kinds": ["text", "table", "structured_data"], "data_fields": [], "component": None}]
NAME_SCOPE = [{"target": "local_file_name"}, {"target": "source_url", "component": "basename"}]


def make_rule(rule_id: str, value: str, *, type_: str = "regex", case_sensitive: bool = True, scope: list[dict[str, Any]] | None = None, file_types: tuple[str, ...] = ()) -> DetectionRule:
    return DetectionRule.from_dict(
        {
            "schema_version": "1.0",
            "rule_id": rule_id,
            "rule_version": 1,
            "name": "Rule thử",
            "description": "Rule dùng cho kiểm thử P27.",
            "category_id": rule_id.split(".")[0],
            "evidence_type": None,
            "origin": "common",
            "scope": CONTENT_SCOPE if scope is None else scope,
            "matcher": {"type": type_, "value": value, "case_sensitive": case_sensitive},
            "validators": [],
            "applicability": {"targets": [], "file_types": list(file_types)},
            "evidence": {"sensitive_value": False},
            "confidence_hint": "low",
            "false_positive_notes": ["Chỉ dùng trong kiểm thử."],
            "enabled": True,
            "status": "active",
            "metadata": {},
        }
    )


def unit(index: int, kind: str, *, text: str | None = None, data: Any = None) -> DetectionUnit:
    return DetectionUnit(index=index, kind=kind, text=text, data=data, locator=None, source_document_id=None)


def make_input(*units: DetectionUnit, **overrides: Any) -> DetectionInput:
    values: dict[str, Any] = {
        "resource_id": RESOURCE_ID,
        "source_url": "https://example.test/files/report.bak",
        "final_url": "https://example.test/files/report.bak",
        "base_url": "https://example.test/files/report.bak",
        "local_file_name": "report.bak",
        "file_type": "pdf",
        "mime_type": "application/pdf",
        "content_hash": None,
        "coverage": COVERAGE_COMPLETE,
        "reasons": (),
        "units": tuple(units),
        "metadata": MappingProxyType({"http": MappingProxyType({}), "document": MappingProxyType({}), "normalized": MappingProxyType({})}),
    }
    values.update(overrides)
    return DetectionInput(**values)


def run(rule: DetectionRule, *units: DetectionUnit, limits: MatchLimits = MatchLimits(), **input_overrides: Any) -> RuleMatchResult:
    plan = plan_scan(make_input(*units, **input_overrides), [rule])
    return match_rule(plan, rule, limits)


def spans(result: RuleMatchResult) -> list[tuple[int, int, str]]:
    return [(m.start, m.end, m.value) for m in result.matches]


# ------------------------------------------------------------------ biên dịch matcher


def test_compile_regex_and_flags() -> None:
    sensitive = compile_matcher(make_rule("phone_number.r1", "ab").matcher)
    insensitive = compile_matcher(make_rule("phone_number.r2", "ab", case_sensitive=False).matcher)
    assert sensitive.flags & re.IGNORECASE == 0
    assert insensitive.flags & re.IGNORECASE
    assert sensitive.search("xAB") is None and insensitive.search("xAB")


def test_literal_is_escaped() -> None:
    pattern = compile_matcher(make_rule("phone_number.lit", "a.b+(c", type_="literal").matcher)
    assert pattern.search("xa.b+(cx") and pattern.search("axb+(c") is None
    assert pattern.search("a.b+c") is None


def test_unknown_matcher_type_is_rejected() -> None:
    class FakeMatcher:
        type = "fuzzy"
        value = "x"
        case_sensitive = True

    with pytest.raises(ValueError):
        compile_matcher(FakeMatcher())


# ------------------------------------------------------------------ khớp cơ bản


def test_regex_matches_positions_and_values() -> None:
    result = run(make_rule("phone_number.digits", r"\d{3}"), unit(0, "text", text="a123b45678"))
    assert result.status == STATUS_COMPLETE and result.reasons == ()
    assert spans(result) == [(1, 4, "123"), (5, 8, "456")]
    assert (result.items_scanned, result.chars_scanned, result.empty_matches_skipped) == (1, 10, 0)
    assert all(isinstance(m, RawMatch) and m.rule_id == "phone_number.digits" for m in result.matches)


def test_no_match_is_complete_with_zero_matches() -> None:
    result = run(make_rule("phone_number.none", r"\d{3}"), unit(0, "text", text="chữ thôi"))
    assert result.status == STATUS_COMPLETE and result.matches == ()
    assert result.items_scanned == 1


def test_case_insensitive_flag_applies() -> None:
    text = unit(0, "text", text="ABC abc")
    assert len(run(make_rule("phone_number.cs", "abc"), text).matches) == 1
    assert len(run(make_rule("phone_number.ci", "abc", case_sensitive=False), text).matches) == 2


def test_literal_rule_end_to_end_on_file_names() -> None:
    rule = make_rule("backup_file.lit", ".bak", type_="literal", case_sensitive=False, scope=NAME_SCOPE)
    result = run(rule, local_file_name="data.BAK", source_url="https://example.test/x.bakx", final_url=None)
    assert [(m.item.target, m.value) for m in result.matches] == [("local_file_name", ".BAK"), ("source_url", ".bak")]
    plain = run(rule, local_file_name="databak", source_url=None, final_url=None)
    assert plain.matches == ()


def test_match_keeps_scan_item_reference() -> None:
    table = {"rows": [{"record_index": 4, "is_header": False, "cells": [{"column_index": 2, "value": "tel 0912345678"}]}]}
    result = run(make_rule("phone_number.tbl", r"09\d{8}"), unit(7, "table", data=table))
    (match,) = result.matches
    assert match.item.origin == "content" and match.item.location["unit_index"] == 7
    assert (match.item.location["record_index"], match.item.location["column_index"]) == (4, 2)
    assert match.item.text[match.start : match.end] == match.value == "0912345678"


def test_offsets_are_on_nfc_text() -> None:
    result = run(make_rule("personal_information.name", NFC_NAME), unit(0, "text", text="Ông " + NFD_NAME + " A"))
    (match,) = result.matches
    assert (match.start, match.end) == (4, 4 + len(NFC_NAME))
    assert match.item.text == "Ông " + NFC_NAME + " A"


def test_matches_do_not_cross_item_boundaries() -> None:
    table = {"rows": [{"record_index": 0, "is_header": False, "cells": [{"column_index": 0, "value": "09123"}, {"column_index": 1, "value": "45678"}]}]}
    assert run(make_rule("phone_number.cross", r"09123\s*45678"), unit(0, "table", data=table)).matches == ()


def test_matches_are_non_overlapping_and_ordered() -> None:
    result = run(make_rule("phone_number.aa", "aa"), unit(0, "text", text="aaaaa"), unit(1, "text", text="aa"))
    assert [(m.item.location["unit_index"], m.start, m.end) for m in result.matches] == [(0, 0, 2), (0, 2, 4), (1, 0, 2)]


# ------------------------------------------------------------------ lần khớp rỗng


def test_empty_matches_are_skipped_and_counted() -> None:
    result = run(make_rule("phone_number.empty", "(?=a)|b"), unit(0, "text", text="ab"))
    assert spans(result) == [(1, 2, "b")]
    assert result.empty_matches_skipped == 1
    assert result.status == STATUS_COMPLETE


def test_only_empty_matches_gives_no_matches() -> None:
    result = run(make_rule("phone_number.word_boundary", r"\b"), unit(0, "text", text="ab cd"))
    assert result.matches == () and result.empty_matches_skipped == 4


def test_empty_matches_do_not_count_toward_limits() -> None:
    limits = MatchLimits(max_matches_per_item=1, max_matches_per_rule=1)
    result = run(make_rule("phone_number.empty2", "(?=a)|b"), unit(0, "text", text="aaab"), limits=limits)
    assert [m.value for m in result.matches] == ["b"]
    assert result.status == STATUS_COMPLETE


# ------------------------------------------------------------------ trần số lần khớp


def test_item_limit_truncates_item_but_continues_other_items() -> None:
    limits = MatchLimits(max_matches_per_item=2, max_matches_per_rule=100)
    result = run(make_rule("phone_number.x", "x"), unit(0, "text", text="xxxx"), unit(1, "text", text="x"), limits=limits)
    assert result.status == STATUS_TRUNCATED and result.reasons == (REASON_MATCH_LIMIT_ITEM,)
    assert [(m.item.location["unit_index"], m.start) for m in result.matches] == [(0, 0), (0, 1), (1, 0)]
    assert result.items_scanned == 2


def test_repeated_limit_reason_is_listed_once() -> None:
    limits = MatchLimits(max_matches_per_item=1, max_matches_per_rule=100)
    result = run(make_rule("phone_number.x", "x"), unit(0, "text", text="xx"), unit(1, "text", text="xx"), unit(2, "text", text="xx"), limits=limits)
    assert result.reasons == (REASON_MATCH_LIMIT_ITEM,) and len(result.matches) == 3


def test_rule_limit_stops_rule() -> None:
    limits = MatchLimits(max_matches_per_item=100, max_matches_per_rule=3)
    result = run(make_rule("phone_number.x", "x"), unit(0, "text", text="xx"), unit(1, "text", text="xxxx"), unit(2, "text", text="x"), limits=limits)
    assert result.status == STATUS_TRUNCATED and result.reasons == (REASON_MATCH_LIMIT_RULE,)
    assert len(result.matches) == 3 and result.items_scanned == 2


def test_exactly_at_limit_is_not_truncated() -> None:
    limits = MatchLimits(max_matches_per_item=2, max_matches_per_rule=2)
    result = run(make_rule("phone_number.x", "x"), unit(0, "text", text="xx"), limits=limits)
    assert result.status == STATUS_COMPLETE and len(result.matches) == 2 and result.reasons == ()


def test_both_limit_reasons_can_appear_in_order() -> None:
    limits = MatchLimits(max_matches_per_item=2, max_matches_per_rule=3)
    result = run(make_rule("phone_number.x", "x"), unit(0, "text", text="xxx"), unit(1, "text", text="xxx"), limits=limits)
    assert result.reasons == (REASON_MATCH_LIMIT_ITEM, REASON_MATCH_LIMIT_RULE)
    assert len(result.matches) == 3


@pytest.mark.parametrize(
    "kwargs",
    [{"max_matches_per_item": 0}, {"max_matches_per_rule": -1}, {"max_matches_per_item": True}, {"max_matches_per_rule": 1.5}, {"time_budget_seconds": 0}, {"time_budget_seconds": -1.0}, {"time_budget_seconds": True}, {"time_budget_seconds": "5"}],
)
def test_invalid_limits_are_rejected(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        MatchLimits(**kwargs)


def test_default_limits() -> None:
    limits = MatchLimits()
    assert (limits.max_matches_per_item, limits.max_matches_per_rule, limits.time_budget_seconds) == (200, 1000, 30.0)


# ------------------------------------------------------------------ ngân sách thời gian


def scripted_clock(*values: float) -> Callable[[], float]:
    iterator = itertools.chain(values, itertools.repeat(values[-1]))
    return lambda: next(iterator)


def test_time_budget_stops_after_a_match() -> None:
    rule = make_rule("phone_number.x", "x")
    plan = plan_scan(make_input(unit(0, "text", text="xxx"), unit(1, "text", text="x")), [rule])
    limits = MatchLimits(time_budget_seconds=10)
    result = match_rule(plan, rule, limits, clock=scripted_clock(0, 1, 100))
    assert result.status == STATUS_TIME_BUDGET and result.reasons == (REASON_TIME_BUDGET,)
    assert len(result.matches) == 1 and result.items_scanned == 1


def test_time_budget_checked_before_each_item() -> None:
    rule = make_rule("phone_number.x", "x")
    plan = plan_scan(make_input(unit(0, "text", text="x"), unit(1, "text", text="x")), [rule])
    result = match_rule(plan, rule, MatchLimits(time_budget_seconds=10), clock=scripted_clock(0, 1, 5, 100))
    assert result.status == STATUS_TIME_BUDGET and result.items_scanned == 1 and len(result.matches) == 1


def test_explicit_deadline_in_the_past_scans_nothing() -> None:
    rule = make_rule("phone_number.x", "x")
    plan = plan_scan(make_input(unit(0, "text", text="x")), [rule])
    result = match_rule(plan, rule, deadline=-1.0, clock=lambda: 0.0)
    assert result.status == STATUS_TIME_BUDGET and result.items_scanned == 0 and result.matches == ()


def test_match_plan_marks_remaining_rules_when_budget_runs_out() -> None:
    rules = [make_rule("phone_number.a", "a"), make_rule("phone_number.b", "b"), make_rule("phone_number.c", "c")]
    plan = plan_scan(make_input(unit(0, "text", text="abc")), rules)
    results = match_plan(plan, rules, MatchLimits(time_budget_seconds=10), clock=scripted_clock(0, 1, 1, 100))
    assert [(r.rule_id, r.status) for r in results] == [
        ("phone_number.a", STATUS_TIME_BUDGET),
        ("phone_number.b", STATUS_TIME_BUDGET),
        ("phone_number.c", STATUS_TIME_BUDGET),
    ]
    assert results[0].items_scanned == 1 and len(results[0].matches) == 1
    assert results[1].items_scanned == 0 and results[1].matches == () and results[1].reasons == (REASON_TIME_BUDGET,)


def test_once_expired_stays_expired_even_if_clock_goes_back() -> None:
    rules = [make_rule("phone_number.a", "a"), make_rule("phone_number.b", "b")]
    plan = plan_scan(make_input(unit(0, "text", text="ab")), rules)
    results = match_plan(plan, rules, MatchLimits(time_budget_seconds=10), clock=scripted_clock(0, 1, 1, 100, 0))
    assert [r.status for r in results] == [STATUS_TIME_BUDGET, STATUS_TIME_BUDGET]
    assert results[1].items_scanned == 0 and results[1].matches == ()


def test_real_clock_with_generous_budget_completes() -> None:
    rule = make_rule("phone_number.x", "x")
    plan = plan_scan(make_input(unit(0, "text", text="x" * 1000)), [rule])
    result = match_rule(plan, rule, MatchLimits(max_matches_per_item=2000, max_matches_per_rule=2000))
    assert result.status == STATUS_COMPLETE and len(result.matches) == 1000


# ------------------------------------------------------------------ match_plan / hợp đồng


def test_match_plan_order_and_skipped_rules() -> None:
    rule_a = make_rule("phone_number.a", "a")
    rule_b = make_rule("phone_number.b", "b")
    skipped = make_rule("phone_number.pdf_only", "a", file_types=("docx",))
    rules = [rule_b, rule_a, skipped]
    plan = plan_scan(make_input(unit(0, "text", text="ab")), rules)
    results = match_plan(plan, rules)
    assert [s.rule_id for s in plan.skipped] == ["phone_number.pdf_only"]
    assert [r.rule_id for r in results] == list(plan.applicable_rule_ids) == ["phone_number.b", "phone_number.a"]
    assert [list(iter_matches([r]))[0].value for r in results] == ["b", "a"]
    assert [m.value for m in iter_matches(results)] == ["b", "a"]


def test_match_plan_requires_rules_the_plan_needs() -> None:
    rules = [make_rule("phone_number.a", "a"), make_rule("phone_number.b", "b")]
    plan = plan_scan(make_input(unit(0, "text", text="ab")), rules)
    with pytest.raises(ValueError):
        match_plan(plan, rules[:1])
    assert len(match_plan(plan, rules + [make_rule("phone_number.extra", "z")])) == 2


def test_match_rule_unknown_rule_raises_key_error() -> None:
    rule = make_rule("phone_number.a", "a")
    plan = plan_scan(make_input(unit(0, "text", text="a")), [rule])
    with pytest.raises(KeyError):
        match_rule(plan, make_rule("phone_number.other", "a"))  # type: ignore[arg-type]
    with pytest.raises(KeyError):
        match_rule(plan, make_rule("phone_number.other", "a"), MatchLimits())


def test_bad_argument_types() -> None:
    rule = make_rule("phone_number.a", "a")
    plan = plan_scan(make_input(unit(0, "text", text="a")), [rule])
    with pytest.raises(TypeError):
        match_plan({"x": 1}, [rule])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        match_plan(plan, [rule], limits={"max": 1})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        match_rule(plan, rule, limits=5)  # type: ignore[arg-type]


def test_deterministic_and_results_are_frozen() -> None:
    rule = make_rule("phone_number.x", "x")
    plan = plan_scan(make_input(unit(0, "text", text="xx"), unit(1, "text", text="x")), [rule])
    assert match_plan(plan, [rule]) == match_plan(plan, [rule])
    (result,) = match_plan(plan, [rule])
    with pytest.raises(AttributeError):
        result.status = "x"  # type: ignore[misc]
    assert isinstance(result.matches, tuple) and isinstance(result.reasons, tuple)


def test_zero_applicable_rules_gives_empty_tuple() -> None:
    plan = plan_scan(make_input(), [])
    assert match_plan(plan, []) == ()


def test_not_scanned_input_has_url_matches_but_clean_content_is_not_claimed() -> None:
    content_rule = make_rule("phone_number.x", "x")
    url_rule = make_rule("backup_file.lit", ".bak", type_="literal", scope=NAME_SCOPE)
    plan = plan_scan(make_input(coverage="not_scanned", reasons=("no_content_units",)), [content_rule, url_rule])
    results = {r.rule_id: r for r in match_plan(plan, [content_rule, url_rule])}
    assert results["phone_number.x"].status == STATUS_COMPLETE and results["phone_number.x"].matches == ()
    assert len(results["backup_file.lit"].matches) == 2
    assert plan.coverage == "not_scanned"  # P29/P31 phải xét thêm coverage này, không chỉ status


# ------------------------------------------------------------------ canh chừng Rule thật


def adversarial_inputs(size: int) -> dict[str, str]:
    return {
        "a": "a" * size,
        "space": " " * size,
        "dots": "a." * (size // 2),
        "dotdig": "1." * (size // 2),
        "at": "a@b." * (size // 4),
        "bslash": "C:\\a" * (size // 4),
        "slash": "/a" * (size // 2),
        "colon": "password: " * (size // 10),
        "label_space": "ip " + " " * size,
        "ip": "192.168.1." * (size // 10),
        "mixed": "Liên hệ a@b.vn 0912345678 192.168.1.1/24 C:\\x\\y host.local CCCD: 012345678901 " * (size // 80),
        "hex": "0123456789abcdef" * (size // 16),
    }


def test_shipped_rules_do_not_blow_up_on_adversarial_text() -> None:
    inputs = adversarial_inputs(20000)
    slow: list[tuple[str, str, float]] = []
    count = 0
    for rule_set in load_rule_sets().rule_sets:
        for rule in rule_set.rules:
            pattern = compile_matcher(rule.matcher)
            count += 1
            for name, text in inputs.items():
                started = time.perf_counter()
                sum(1 for _ in pattern.finditer(text))
                elapsed = time.perf_counter() - started
                if elapsed > 1.0:
                    slow.append((rule.rule_id, name, elapsed))
    assert count >= 39
    assert slow == []
