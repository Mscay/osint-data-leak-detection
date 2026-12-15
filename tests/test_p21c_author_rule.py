"""P21c – kiểm thử Rule `personal_information.document_author_metadata` (rule_version 2)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from osint.detection.detection_input import COVERAGE_COMPLETE, DetectionInput
from osint.detection.detection_result import build_detection_results, mask_value
from osint.detection.regex_matching import match_plan
from osint.detection.rule_evaluator import plan_scan
from osint.detection.rule_models import DetectionRule
from osint.detection.builtin_validators import default_registry
from osint.detection.validators import validate_results

ROOT = Path(__file__).resolve().parents[1]
RULE_ID = "personal_information.document_author_metadata"
RULE_FILE = ROOT / "rules" / "common" / "personal_information.json"
EXPECTED_REGEX = r"\S(?:.*\S)?"
RESOURCE_ID = "123e4567-e89b-42d3-a456-426614174000"


def raw_rule() -> dict[str, Any]:
    data = json.loads(RULE_FILE.read_text(encoding="utf-8"))
    matches = [rule for rule in data["rules"] if rule["rule_id"] == RULE_ID]
    assert len(matches) == 1
    result: dict[str, Any] = matches[0]
    return result


def pattern() -> re.Pattern[str]:
    matcher = raw_rule()["matcher"]
    return re.compile(matcher["value"], 0 if matcher["case_sensitive"] else re.IGNORECASE)


def values(text: str) -> list[str]:
    return [match.group() for match in pattern().finditer(text)]


def test_rule_version_and_matcher() -> None:
    rule = raw_rule()
    assert rule["rule_version"] == 3
    assert rule["matcher"] == {"type": "regex", "value": EXPECTED_REGEX, "case_sensitive": True}


def test_rule_scope_and_flags_are_unchanged() -> None:
    rule = raw_rule()
    assert rule["scope"][0]["target"] == "metadata"
    assert rule["scope"][0]["fields"] == [
        "document.pdf.author",
        "document.docx.core_properties.author",
        "document.docx.core_properties.last_modified_by",
        "document.xlsx.creator",
        "document.xlsx.last_modified_by",
    ]
    assert rule["evidence"] == {"sensitive_value": False}
    assert rule["confidence_hint"] == "low"
    assert rule["enabled"] is True


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Nguyễn Văn A", ["Nguyễn Văn A"]),
        ("  Nguyễn Văn A  ", ["Nguyễn Văn A"]),
        ("A", ["A"]),
        ("admin", ["admin"]),
        ("nguyen.van.a", ["nguyen.van.a"]),
        ("Tác giả\nHai dòng", ["Tác giả", "Hai dòng"]),
        ("", []),
        (" ", []),
        ("\t", []),
        ("   \t  ", []),
    ],
)
def test_matches_whole_trimmed_value(text: str, expected: list[str]) -> None:
    assert values(text) == expected


def test_compiles_and_does_not_match_empty_string() -> None:
    assert pattern().search("") is None


def test_is_fast_on_adversarial_input() -> None:
    inputs = ["x" + " " * 400_000, " " * 400_000, "a " * 200_000, "ab" * 200_000, "\n".join(["a b"] * 100_000)]
    start = time.perf_counter()
    for text in inputs:
        pattern().findall(text)
    assert time.perf_counter() - start < 2.0


def make_input(metadata: dict[str, Any], coverage: str = COVERAGE_COMPLETE) -> DetectionInput:
    frozen = {root: MappingProxyType(metadata.get(root, {})) for root in ("http", "document", "normalized")}
    return DetectionInput(
        resource_id=RESOURCE_ID,
        source_url="https://example.test/a.pdf",
        final_url="https://example.test/a.pdf",
        base_url="https://example.test/a.pdf",
        local_file_name="a.pdf",
        file_type="pdf",
        mime_type="application/pdf",
        content_hash="a" * 64,
        coverage=coverage,
        reasons=(),
        units=(),
        metadata=MappingProxyType(frozen),
    )


def evaluate(metadata: dict[str, Any]) -> Any:
    rule = DetectionRule.from_dict(raw_rule())
    di = make_input(metadata)
    plan = plan_scan(di, [rule])
    validation = validate_results(match_plan(plan, [rule]), [rule], default_registry())
    return build_detection_results(di, plan, validation, [rule])[0]


def test_pipeline_gives_one_evidence_per_author_value() -> None:
    result = evaluate({"document": {"pdf": {"author": "Nguyễn Văn A"}}})
    assert result.status == "matched"
    assert len(result.evidence) == 1
    evidence = result.evidence[0]
    assert (evidence.start, evidence.end, evidence.value_length) == (0, 12, 12)
    # P41: họ tên không còn bị che (chỉ khoá/mật khẩu/token bị che)
    assert evidence.value_masked is False
    assert evidence.value_display == "Nguyễn Văn A"


def test_pipeline_gives_one_evidence_per_field() -> None:
    result = evaluate({"document": {"docx": {"core_properties": {"author": "Nguyễn Văn A", "last_modified_by": "Trần B"}}}})
    assert len(result.evidence) == 2


def test_pdf_creator_is_not_a_scanned_field() -> None:
    result = evaluate({"document": {"pdf": {"author": "Nguyễn Văn A", "creator": "ReportLab PDF Library"}}})
    assert len(result.evidence) == 1


def test_software_name_in_last_modified_by_is_rejected_by_validator() -> None:
    result = evaluate({"document": {"docx": {"core_properties": {"author": "Trần Văn Nam", "last_modified_by": "python-docx"}}}})
    assert len(result.evidence) == 1
    assert result.evidence[0].location["field"] == "document.docx.core_properties.author"


def test_pipeline_ignores_empty_author() -> None:
    result = evaluate({"document": {"pdf": {"author": "   "}}})
    assert result.status == "not_matched"
    assert result.evidence == ()
