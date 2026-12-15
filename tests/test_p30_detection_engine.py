"""P30 – kiểm thử Detection Engine."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest

from osint.detection import detection_engine as engine_module
from osint.detection.detection_engine import (
    ENGINE_ERROR,
    DetectionEngine,
    DetectionRunSummary,
    ResourceOutcome,
)
from osint.detection.detection_result import EvidencePolicy
from osint.detection.regex_matching import MatchLimits
from osint.detection.rule_models import DetectionRule
from osint.detection.validators import ValidatorRegistry
from osint.processing.models import (
    ContentUnit,
    ParserInfo,
    ProcessedResource,
    RawExtraction,
    RawExtractionDocument,
    RawExtractionSource,
)

RESOURCE_ID = "123e4567-e89b-42d3-a456-426614174000"
NOW = datetime(2026, 11, 15, 4, 0, 0, tzinfo=timezone.utc)
CONTENT_SCOPE = [{"target": "content", "unit_kinds": ["text"], "data_fields": [], "component": None}]
SECRET = "Sup3rS3cretPassw0rd"


# ------------------------------------------------------------------ dữ liệu thử


def text_unit(content_id: str, text: str | None, **overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "content_id": content_id,
        "kind": "text",
        "text": text,
        "data": None,
        "locator": {"page": 1},
        "source_document_id": "page-1",
    }
    values.update(overrides)
    return ContentUnit(**values).to_dict()


def raw_extraction(resource_id: str) -> RawExtraction:
    document = RawExtractionDocument(
        document_id="page-1",
        kind="page",
        ordinal=1,
        locator={"page": 1},
        text="x",
        blocks=[{"block_id": "b1", "kind": "paragraph", "start": 0, "end": 1}],
        tables=[],
        links=[],
        structured_data=[],
    )
    return RawExtraction(
        source=RawExtractionSource(resource_id=resource_id, file_type="pdf", mime_type="application/pdf"),
        parser=ParserInfo(name="pdf", version="1.0"),
        extraction_status="success",
        documents=[document],
        metadata={"title": "Example"},
        errors=[],
    )


def make_resource(text: str | None = "không có gì", *, resource_id: str = RESOURCE_ID, **overrides: Any) -> ProcessedResource:
    values: dict[str, Any] = {
        "schema_version": "1.0",
        "resource_id": resource_id,
        "source": {
            "source_url": "https://example.test/report.pdf",
            "final_url": "https://example.test/report.pdf",
            "discovery_input": "output/discovery_results.json",
            "discovered_from": "https://example.test/",
            "discovery_method": "html_link",
            "collection_run_id": None,
            "collected_at": "2026-10-31T10:37:01+00:00",
        },
        "file": {
            "file_name": "report.pdf",
            "file_path": "output/collected/documents/report.pdf",
            "file_type": "pdf",
            "mime_type": "application/pdf",
            "file_size": 1234,
            "http_status": 200,
        },
        "hash": {"algorithm": "sha256", "value": "a" * 64},
        "deduplication": {"status": "skipped", "is_duplicate": None, "duplicate_of": None},
        "processing_provenance": {"extraction_reused": False, "reused_from_resource_id": None},
        "metadata": {"http": {}, "document": {}, "normalized": {}},
        "raw_extraction": raw_extraction(resource_id).to_dict(),
        "content": {"units": [text_unit(f"{resource_id}:page-1:text", text)]},
        "status": {
            "processing": "success",
            "extraction": "success",
            "started_at": "2026-10-31T10:37:01+00:00",
            "completed_at": "2026-10-31T10:37:02+00:00",
        },
        "errors": [],
    }
    values.update(overrides)
    return ProcessedResource.from_dict(values)


def partial_resource(text: str = "không có gì") -> ProcessedResource:
    return make_resource(
        text,
        status={
            "processing": "failed",
            "extraction": "failed",
            "started_at": "2026-10-31T10:37:01+00:00",
            "completed_at": "2026-10-31T10:37:02+00:00",
        },
    )


def make_rule(
    rule_id: str,
    value: str = r"\d+",
    *,
    sensitive: bool = False,
    validators: list[dict[str, Any]] | None = None,
    file_types: list[str] | None = None,
) -> DetectionRule:
    return DetectionRule.from_dict(
        {
            "schema_version": "1.0",
            "rule_id": rule_id,
            "rule_version": 1,
            "name": "Rule thử",
            "description": "Rule dùng cho kiểm thử P30.",
            "category_id": rule_id.split(".")[0],
            "evidence_type": None,
            "origin": "common",
            "scope": CONTENT_SCOPE,
            "matcher": {"type": "regex", "value": value, "case_sensitive": True},
            "validators": validators or [],
            "applicability": {"targets": [], "file_types": file_types or []},
            "evidence": {"sensitive_value": sensitive},
            "confidence_hint": "low",
            "false_positive_notes": ["Chỉ dùng trong kiểm thử."],
            "enabled": True,
            "status": "active",
            "metadata": {},
        }
    )


def counter_ids() -> Any:
    state = {"n": 0}

    def make() -> str:
        state["n"] += 1
        return f"id-{state['n']}"

    return make


def make_engine(rules: list[Any] | None = None, **kwargs: Any) -> DetectionEngine:
    options: dict[str, Any] = {"clock": lambda: NOW, "id_factory": counter_ids()}
    options.update(kwargs)
    return DetectionEngine(rules if rules is not None else [make_rule("ip_address.v4")], **options)


class Exploding:
    """Rule giả: giống Rule thật nhưng truy cập ``scope`` thì ném lỗi chứa giá trị nhạy cảm."""

    def __init__(self, inner: DetectionRule) -> None:
        self._inner = inner

    @property
    def scope(self) -> Any:
        raise RuntimeError(f"boom {SECRET}")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


# ------------------------------------------------------------------ khởi tạo


def test_init_validates_rules() -> None:
    with pytest.raises(ValueError):
        DetectionEngine([])
    with pytest.raises(TypeError):
        DetectionEngine("abc")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        DetectionEngine(iter([make_rule("ip_address.v4")]))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="duplicate"):
        DetectionEngine([make_rule("ip_address.v4"), make_rule("ip_address.v4")])
    with pytest.raises(TypeError):
        DetectionEngine([object()])


def test_init_validates_options() -> None:
    rules = [make_rule("ip_address.v4")]
    with pytest.raises(TypeError):
        DetectionEngine(rules, registry="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        DetectionEngine(rules, limits="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        DetectionEngine(rules, policy="x")  # type: ignore[arg-type]
    for bad in (-1, True, 1.5):
        with pytest.raises(ValueError):
            DetectionEngine(rules, selection_skipped=bad)  # type: ignore[arg-type]


def test_rules_are_kept_in_order() -> None:
    rules = [make_rule("ip_address.b"), make_rule("ip_address.a")]
    assert [r.rule_id for r in DetectionEngine(rules).rules] == ["ip_address.b", "ip_address.a"]


# ------------------------------------------------------------------ quét một tài nguyên


def test_scan_resource_returns_one_result_per_rule() -> None:
    rules = [make_rule("phone_number.mobile", r"09\d{8}"), make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+")]
    outcome = make_engine(rules).scan_resource(make_resource("gọi 0912345678 ngay"))
    assert isinstance(outcome, ResourceOutcome)
    assert [r.rule.rule_id for r in outcome.results] == ["phone_number.mobile", "ip_address.v4"]
    assert [r.status for r in outcome.results] == ["matched", "not_matched"]
    assert outcome.resource_id == RESOURCE_ID
    assert outcome.coverage == "complete" and outcome.coverage_reasons == ()
    assert outcome.error_type is None


def test_scan_resource_rejects_other_types() -> None:
    engine = make_engine()
    for bad in (None, "x", {}, object()):
        with pytest.raises(TypeError):
            engine.scan_resource(bad)  # type: ignore[arg-type]


def test_skipped_rules_are_reported_per_resource() -> None:
    rules = [make_rule("ip_address.v4"), make_rule("email_address.x", file_types=["docx"])]
    outcome = make_engine(rules).scan_resource(make_resource("1"))
    assert [r.status for r in outcome.results] == ["matched", "skipped"]
    assert outcome.results[1].skip_reason == "file_type_mismatch"


def test_content_ids_follow_original_unit_positions() -> None:
    meta = text_unit(f"{RESOURCE_ID}:meta", None, kind="metadata", data={"k": "v"}, source_document_id=None, locator=None)
    content = {"units": [meta, text_unit(f"{RESOURCE_ID}:page-1:text", "ip 10.0.0.1")]}
    outcome = make_engine([make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+")]).scan_resource(make_resource(content=content))
    (evidence,) = outcome.results[0].evidence
    assert evidence.location["unit_index"] == 1
    assert evidence.content_id == f"{RESOURCE_ID}:page-1:text"


def test_coverage_is_reported_and_blocks_clean_status() -> None:
    outcome = make_engine().scan_resource(partial_resource())
    assert outcome.coverage == "partial"
    assert outcome.coverage_reasons == ("processing:failed", "extraction:failed")
    assert outcome.results[0].status == "incomplete"


def test_not_scanned_resource_has_incomplete_content_results() -> None:
    outcome = make_engine().scan_resource(make_resource(content={"units": []}))
    assert outcome.coverage == "not_scanned"
    assert outcome.results[0].status == "incomplete"


def test_policy_and_limits_are_applied() -> None:
    rule = make_rule("personal_information.x", r"[a-z]+")
    custom = make_engine([rule], policy=EvidencePolicy(context_chars=0), limits=MatchLimits(max_matches_per_item=1))
    outcome = custom.scan_resource(make_resource("abc def ghi"))
    assert len(outcome.results[0].evidence) == 1
    assert outcome.results[0].evidence[0].context_after == ""
    assert outcome.results[0].scan is not None and outcome.results[0].scan.status == "truncated"


def test_duplicate_content_is_scanned_and_gets_equal_fingerprints() -> None:
    rule = make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+")
    engine = make_engine([rule])
    first = engine.scan_resource(make_resource("host 10.0.0.1", resource_id="11111111-1111-4111-8111-111111111111"))
    second = engine.scan_resource(make_resource("host 10.0.0.1", resource_id="22222222-2222-4222-8222-222222222222"))
    assert first.results[0].status == second.results[0].status == "matched"
    assert first.results[0].evidence[0].fingerprint == second.results[0].evidence[0].fingerprint is not None
    assert first.results[0].resource.resource_id != second.results[0].resource.resource_id


# ------------------------------------------------------------------ cô lập lỗi


def test_failure_in_one_resource_does_not_stop_the_batch() -> None:
    good = make_rule("ip_address.v4")
    engine = make_engine([Exploding(good)])
    outcome = engine.scan_resource(make_resource("1"))
    assert outcome.error_type == "RuntimeError"
    (result,) = outcome.results
    assert result.status == "error" and result.error_code == ENGINE_ERROR
    blob = json.dumps(outcome.to_dict()) + repr(outcome)
    assert SECRET not in blob and "boom" not in blob


def test_batch_continues_after_a_failing_resource(monkeypatch: pytest.MonkeyPatch) -> None:
    real = engine_module.build_detection_input
    calls = {"n": 0}

    def flaky(resource: ProcessedResource) -> Any:
        calls["n"] += 1
        if calls["n"] == 2:
            raise ValueError(f"cannot read {SECRET}")
        return real(resource)

    monkeypatch.setattr(engine_module, "build_detection_input", flaky)
    engine = make_engine([make_rule("ip_address.v4"), make_rule("phone_number.x", r"09\d{8}")])
    resources = [make_resource("1", resource_id=f"00000000-0000-4000-8000-00000000000{i}") for i in range(3)]
    outcomes = list(engine.scan(resources))
    assert [o.error_type for o in outcomes] == [None, "ValueError", None]
    assert [len(o.results) for o in outcomes] == [2, 2, 2]
    failed = outcomes[1]
    assert all(r.status == "error" for r in failed.results)
    assert failed.coverage == "not_scanned" and failed.coverage_reasons == ("input_build_failed",)
    assert failed.resource_id == resources[1].resource_id
    assert SECRET not in json.dumps(failed.to_dict())
    assert engine.summary().resources_failed == 1


def test_keyboard_interrupt_is_not_swallowed(monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupt(resource: ProcessedResource) -> Any:
        raise KeyboardInterrupt

    monkeypatch.setattr(engine_module, "build_detection_input", interrupt)
    with pytest.raises(KeyboardInterrupt):
        make_engine().scan_resource(make_resource("1"))


def test_failure_after_input_is_built_keeps_real_coverage() -> None:
    outcome = make_engine([Exploding(make_rule("ip_address.v4"))]).scan_resource(partial_resource())
    assert outcome.coverage == "partial"
    assert outcome.results[0].resource.source_url == "https://example.test/report.pdf"


# ------------------------------------------------------------------ tổng hợp


def test_summary_counts_statuses_and_coverage() -> None:
    rules = [make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+"), make_rule("email_address.x", r"zzz", file_types=["docx"])]
    engine = make_engine(rules, selection_skipped=4)
    list(engine.scan([make_resource("ip 1.2.3.4"), make_resource("none", resource_id="22222222-2222-4222-8222-222222222222")]))
    summary = engine.summary()
    assert isinstance(summary, DetectionRunSummary)
    assert (summary.rules_total, summary.selection_skipped) == (2, 4)
    assert (summary.resources_scanned, summary.resources_failed, summary.results_total) == (2, 0, 4)
    assert dict(summary.status_counts) == {"matched": 1, "not_matched": 1, "incomplete": 0, "skipped": 2, "error": 0}
    assert dict(summary.coverage_counts) == {"complete": 2, "partial": 0, "not_scanned": 0}
    assert dict(summary.skip_reason_counts) == {"file_type_mismatch": 2}
    assert summary.fully_scanned is True and summary.fully_scanned_blockers == ()


def test_summary_of_empty_engine_is_not_fully_scanned() -> None:
    summary = make_engine().summary()
    assert summary.fully_scanned is False
    assert summary.fully_scanned_blockers == ("no_resources_scanned",)
    assert summary.resources_scanned == 0 and summary.results_total == 0


def test_summary_blockers() -> None:
    engine = make_engine()
    list(engine.scan([partial_resource(), make_resource(content={"units": []})]))
    summary = engine.summary()
    assert summary.fully_scanned is False
    assert summary.fully_scanned_blockers == ("incomplete_results:2", "coverage_partial:1", "coverage_not_scanned:1")


def test_summary_blockers_for_errors() -> None:
    engine = make_engine([Exploding(make_rule("ip_address.v4"))])
    engine.scan_resource(make_resource("1"))
    assert engine.summary().fully_scanned_blockers == ("resources_failed:1", "error_results:1")


def test_summary_reports_validators() -> None:
    always_no = make_rule("ip_address.a", validators=[{"name": "always_no", "params": {}}])
    ghost = make_rule("ip_address.b", validators=[{"name": "ghost", "params": {}}])
    registry = ValidatorRegistry()
    registry.register("always_no", lambda _value, _params: False)
    engine = make_engine([always_no, ghost], registry=registry)
    engine.scan_resource(make_resource("12345"))
    summary = engine.summary()
    assert summary.unknown_validators == ("ghost",)
    assert summary.unvalidated_matches == 1
    assert summary.rejected_matches == 1
    assert dict(summary.status_counts)["not_matched"] == 1 and dict(summary.status_counts)["matched"] == 1


def test_summary_counts_only_unvalidated_evidence() -> None:
    always_yes = make_rule("ip_address.a", validators=[{"name": "always_yes", "params": {}}])
    registry = ValidatorRegistry()
    registry.register("always_yes", lambda _value, _params: True)
    engine = make_engine([always_yes], registry=registry)
    engine.scan_resource(make_resource("12345"))
    summary = engine.summary()
    assert summary.unvalidated_matches == 0 and summary.rejected_matches == 0
    assert dict(summary.status_counts)["matched"] == 1


def test_summary_accumulates_and_snapshots_are_independent() -> None:
    engine = make_engine()
    engine.scan_resource(make_resource("1"))
    first = engine.summary()
    engine.scan_resource(make_resource("2"))
    second = engine.summary()
    assert (first.resources_scanned, second.resources_scanned) == (1, 2)
    with pytest.raises(TypeError):
        first.status_counts["matched"] = 9  # type: ignore[index]


def test_elapsed_time_uses_injected_timer() -> None:
    ticks = iter([0.0, 2.0, 10.0, 13.5])
    engine = make_engine(timer=lambda: next(ticks))
    engine.scan_resource(make_resource("1"))
    engine.scan_resource(make_resource("2"))
    assert engine.summary().elapsed_seconds == 5.5


def test_summary_to_dict_is_json_and_has_no_values() -> None:
    rule = make_rule("credentials_secrets.k", r"Sup3r\w+", sensitive=True)
    engine = make_engine([rule])
    engine.scan_resource(make_resource(f"password: {SECRET}"))
    blob = json.dumps(engine.summary().to_dict())
    assert SECRET not in blob
    assert json.loads(blob)["status_counts"]["matched"] == 1


def test_outcome_to_dict_does_not_leak_secret() -> None:
    rule = make_rule("credentials_secrets.k", r"Sup3r\w+", sensitive=True)
    outcome = make_engine([rule]).scan_resource(make_resource(f"password: {SECRET}"))
    for blob in (json.dumps(outcome.to_dict(), ensure_ascii=False), repr(outcome)):
        assert SECRET not in blob and "S3cretPassw0r" not in blob
    assert outcome.results[0].evidence[0].value_masked is True


# ------------------------------------------------------------------ quét lô, tất định


def test_scan_is_lazy_and_ordered() -> None:
    engine = make_engine()
    seen: list[str] = []

    def source() -> Any:
        for i in range(3):
            seen.append(str(i))
            yield make_resource("1", resource_id=f"00000000-0000-4000-8000-00000000000{i}")

    iterator = engine.scan(source())
    assert seen == []
    first = next(iterator)
    assert seen == ["0"] and first.resource_id.endswith("0")
    assert [o.resource_id[-1] for o in iterator] == ["1", "2"]


def test_scan_rejects_string() -> None:
    for bad in ("abc", "", b""):
        with pytest.raises(TypeError):
            list(make_engine().scan(bad))  # type: ignore[arg-type]


def test_scan_rejects_non_resources_inside_batch() -> None:
    with pytest.raises(TypeError):
        list(make_engine().scan([make_resource("1"), object()]))  # type: ignore[list-item]


def test_same_input_gives_same_output() -> None:
    def run() -> list[dict[str, Any]]:
        engine = make_engine([make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+")])
        return [o.to_dict() for o in engine.scan([make_resource("a 1.2.3.4"), make_resource("b", resource_id="22222222-2222-4222-8222-222222222222")])]

    assert run() == run()


# ------------------------------------------------------------------ Rule thật


def test_from_target_selects_real_rules_and_scans() -> None:
    engine = DetectionEngine.from_target("example.org", clock=lambda: NOW, id_factory=counter_ids())
    assert len(engine.rules) == 48
    outcome = engine.scan_resource(make_resource("Liên hệ " + "a.nguyen" + chr(64) + "example.org"))
    assert len(outcome.results) == 48
    matched = {r.rule.rule_id for r in outcome.results if r.status == "matched"}
    assert "email_address.address_standard" in matched
    summary = engine.summary()
    assert summary.selection_skipped is not None and summary.selection_skipped >= 1
    assert summary.rules_total == 48
    # P41: email không còn bị che
    assert "a.nguyen" + chr(64) + "example.org" in json.dumps(outcome.to_dict(), ensure_ascii=False)


def test_from_target_passes_focus_lines() -> None:
    plain = DetectionEngine.from_target("example.org")
    focused = DetectionEngine.from_target("example.org", "extension: .bak")
    assert len(focused.rules) > len(plain.rules)
