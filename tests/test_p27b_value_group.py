"""P27 (mở rộng): nhóm đặt tên ``value`` quyết định vị trí và giá trị của bằng chứng."""

from __future__ import annotations

from types import MappingProxyType

from osint.detection.detection_input import COVERAGE_COMPLETE, DetectionInput, DetectionUnit
from osint.detection.regex_matching import RuleMatchResult, match_rule
from osint.detection.rule_evaluator import plan_scan
from osint.detection.rule_models import DetectionRule

CONTENT_SCOPE = [{"target": "content", "unit_kinds": ["text", "table", "structured_data"], "data_fields": [], "component": None}]


def make_rule(value: str, *, type_: str = "regex", case_sensitive: bool = True) -> DetectionRule:
    return DetectionRule.from_dict(
        {
            "schema_version": "1.0",
            "rule_id": "credentials_secrets.value_group_probe",
            "rule_version": 1,
            "name": "Rule thử",
            "description": "Rule dùng cho kiểm thử nhóm value.",
            "category_id": "credentials_secrets",
            "evidence_type": None,
            "origin": "common",
            "scope": CONTENT_SCOPE,
            "matcher": {"type": type_, "value": value, "case_sensitive": case_sensitive},
            "validators": [],
            "applicability": {"targets": [], "file_types": []},
            "evidence": {"sensitive_value": True},
            "confidence_hint": "low",
            "false_positive_notes": ["Chỉ dùng trong kiểm thử."],
            "enabled": True,
            "status": "active",
            "metadata": {},
        }
    )


def run(rule: DetectionRule, *texts: str) -> RuleMatchResult:
    units = tuple(
        DetectionUnit(index=i, kind="text", text=text, data=None, locator=None, source_document_id=None)
        for i, text in enumerate(texts)
    )
    detection_input = DetectionInput(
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
    return match_rule(plan_scan(detection_input, [rule]), rule)


def spans(result: RuleMatchResult) -> list[tuple[int, int, str]]:
    return [(m.start, m.end, m.value) for m in result.matches]


def test_value_group_defines_span_and_value() -> None:
    text = "pwd: Secret99!"
    result = run(make_rule(r"pwd:\s*(?P<value>\S+)"), text)
    assert spans(result) == [(5, 14, "Secret99!")]
    assert text[5:14] == "Secret99!"


def test_rule_without_value_group_keeps_whole_match() -> None:
    result = run(make_rule(r"pwd:\s*\S+"), "pwd: Secret99!")
    assert spans(result) == [(0, 14, "pwd: Secret99!")]


def test_other_named_or_numbered_groups_do_not_change_span() -> None:
    result = run(make_rule(r"(pwd):\s*(?P<secret>\S+)"), "pwd: Secret99!")
    assert spans(result) == [(0, 14, "pwd: Secret99!")]


def test_non_participating_value_group_falls_back_to_whole_match() -> None:
    result = run(make_rule(r"pwd:(?:\s*(?P<value>\d+))?x?"), "pwd:")
    assert spans(result) == [(0, 4, "pwd:")]


def test_empty_value_group_falls_back_to_whole_match() -> None:
    result = run(make_rule(r"pwd:(?P<value>\d*)x"), "pwd:x")
    assert spans(result) == [(0, 5, "pwd:x")]


def test_multiple_matches_in_one_item_and_across_items() -> None:
    result = run(make_rule(r"pwd=(?P<value>\w+)"), "pwd=aaa pwd=bbb", "pwd=ccc")
    assert [(m.item.location["unit_index"], m.value) for m in result.matches] == [(0, "aaa"), (0, "bbb"), (1, "ccc")]
    assert [(m.start, m.end) for m in result.matches[:2]] == [(4, 7), (12, 15)]


def test_case_insensitive_rule_uses_group_text_as_in_item() -> None:
    result = run(make_rule(r"PWD=(?P<value>\w+)", case_sensitive=False), "pwd=AbC")
    assert spans(result) == [(4, 7, "AbC")]


def test_literal_matcher_is_unchanged() -> None:
    result = run(make_rule("pwd=", type_="literal"), "pwd=abc")
    assert spans(result) == [(0, 4, "pwd=")]


def test_value_span_is_on_item_text_code_points() -> None:
    text = "Họ tên: Nguyễn Văn A"
    result = run(make_rule(r"Họ tên:\s*(?P<value>.+)"), text)
    (start, end, value), = spans(result)
    assert text[start:end] == value == "Nguyễn Văn A"
