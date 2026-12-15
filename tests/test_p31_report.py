"""P31 – Analyzer lite, Finding và Reporter: gộp kết quả P29, findings.json, report.html, runner."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from osint.detection.detection_result import DetectionResult
from osint.report import findings as fnd
from osint.report import html_report as hr
from osint.report import report_runner as rr

FIXED = datetime(2026, 11, 16, 1, 2, 3, tzinfo=timezone.utc)
NONCE = "abc123DEF456"


# ------------------------------------------------------------------ dữ liệu thử


def ev(
    value: str,
    start: int = 0,
    *,
    origin: str = "content",
    target: str = "content",
    component: str | None = None,
    location: dict[str, Any] | None = None,
    validation: str = "not_required",
    before: str = "",
    after: str = "",
) -> dict[str, Any]:
    return {
        "origin": origin,
        "target": target,
        "component": component,
        "location": location if location is not None else {"unit_index": 0, "unit_kind": "text"},
        "start": start,
        "end": start + len(value),
        "position_basis": "nfc_item_text_code_points",
        "value_display": value,
        "value_length": len(value),
        "value_masked": False,
        "value_truncated": False,
        "context_before": before,
        "context_after": after,
        "validation": validation,
        "validation_reasons": [],
        "content_id": None,
        "fingerprint": None,
    }


def res(
    rule_id: str,
    evidence: list[dict[str, Any]],
    *,
    category: str = "email_address",
    hint: str = "medium",
    resource_id: str = "r1",
    url: str = "http://site.test/a",
    content_hash: str | None = None,
    status: str = "matched",
    sensitive: bool = False,
    file_type: str | None = None,
    mime_type: str | None = None,
    number: list[int] = [0],
) -> DetectionResult:
    number[0] += 1
    scan = {
        "status": "complete",
        "reasons": [],
        "coverage": "complete",
        "coverage_reasons": [],
        "coverage_applies": True,
        "rejected_count": 0,
        "rejected_by": {},
        "validators_complete": True,
    }
    return DetectionResult.from_dict(
        {
            "schema_version": "1.0",
            "result_id": f"res-{number[0]}",
            "rule": {
                "rule_id": rule_id,
                "rule_version": 1,
                "category_id": category,
                "evidence_type": None,
                "confidence_hint": hint,
                "sensitive_value": sensitive,
            },
            "resource": {
                "resource_id": resource_id,
                "source_url": url,
                "final_url": None,
                "file_name": None,
                "file_type": file_type,
                "mime_type": mime_type,
                "content_hash": content_hash,
            },
            "status": status,
            "scan": scan,
            "skip_reason": None,
            "error_code": None,
            "evidence": evidence if status == "matched" else [],
            "evaluated_at": "2026-11-16T00:00:00+00:00",
        }
    )


def build(*results: DetectionResult) -> fnd.FindingSet:
    return fnd.build_findings(results)


def write_run(root: Path, results: list[DetectionResult], *, summary_extra: dict[str, Any] | None = None) -> Path:
    run_dir = root / "run"
    (run_dir / "outcomes").mkdir(parents=True)
    run_info = {
        "run_id": "20261116T000000Z-test",
        "mode": "internal",
        "target": None,
        "started_at": "2026-11-16T00:00:00+00:00",
        "finished_at": "2026-11-16T00:00:01+00:00",
        "url_only": True,
        "rules": [{"rule_id": "x", "rule_version": 1, "origin": "common"}] * 3,
        "input": {"path": "p", "sha256": "e" * 64, "bytes": 1},
    }
    summary: dict[str, Any] = {
        "run_id": "20261116T000000Z-test",
        "collection": {"records": 2, "eligible": 2, "url_only": 0},
        "processing": {"processed": 2, "non_success": []},
        "outcomes": {"written": 1},
        "engine": {
            "resources_scanned": 2,
            "results_total": len(results),
            "status_counts": {"matched": len(results)},
            "coverage_counts": {"complete": 2},
            "rejected_matches": 4,
            "unvalidated_matches": 0,
        },
        "run_fully_scanned": True,
        "run_blockers": [],
    }
    summary.update(summary_extra or {})
    (run_dir / "run.json").write_text(json.dumps(run_info), encoding="utf-8")
    (run_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    outcome = {
        "resource_id": "r1",
        "results": [r.to_dict() for r in results],
        "coverage": "complete",
        "coverage_reasons": [],
        "error_type": None,
    }
    (run_dir / "outcomes" / "00001_r1.json").write_text(json.dumps(outcome), encoding="utf-8")
    return run_dir


def doc_for(*results: DetectionResult, tmp_path: Path, **kwargs: Any) -> dict[str, Any]:
    loaded = fnd.load_run(write_run(tmp_path, list(results), **kwargs))
    return fnd.build_document(loaded, fnd.build_findings(loaded.results), clock=lambda: FIXED)


# ------------------------------------------------------------------ đọc run


def test_load_run_reads_everything(tmp_path: Path) -> None:
    loaded = fnd.load_run(write_run(tmp_path, [res("email_address.address_standard", [ev("a@b.vn")])]))
    assert loaded.run_info["run_id"] == "20261116T000000Z-test"
    assert len(loaded.results) == 1 and loaded.outcome_files == 1


def test_load_run_missing_run_json(tmp_path: Path) -> None:
    run_dir = write_run(tmp_path, [])
    (run_dir / "run.json").unlink()
    with pytest.raises(fnd.ReportInputError, match="run.json"):
        fnd.load_run(run_dir)


def test_load_run_missing_outcomes(tmp_path: Path) -> None:
    run_dir = write_run(tmp_path, [])
    (run_dir / "outcomes" / "00001_r1.json").unlink()
    (run_dir / "outcomes").rmdir()
    with pytest.raises(fnd.ReportInputError, match="outcomes"):
        fnd.load_run(run_dir)


def test_load_run_not_a_directory(tmp_path: Path) -> None:
    with pytest.raises(fnd.ReportInputError):
        fnd.load_run(tmp_path / "nope")


def test_load_run_invalid_result_names_the_file(tmp_path: Path) -> None:
    run_dir = write_run(tmp_path, [])
    bad = {"resource_id": "r1", "results": [{"schema_version": "1.0"}], "coverage": "complete"}
    (run_dir / "outcomes" / "00002_bad.json").write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(fnd.ReportInputError, match="00002_bad.json"):
        fnd.load_run(run_dir)


def test_load_run_rejects_non_object_json(tmp_path: Path) -> None:
    run_dir = write_run(tmp_path, [])
    (run_dir / "summary.json").write_text("[1]", encoding="utf-8")
    with pytest.raises(fnd.ReportInputError, match="summary.json"):
        fnd.load_run(run_dir)


# ------------------------------------------------------------------ gộp


def test_unmatched_results_are_not_findings() -> None:
    found = build(res("email_address.address_standard", [], status="not_matched"))
    assert found.findings == () and found.stats["findings"] == 0


def test_single_evidence_becomes_one_finding() -> None:
    found = build(res("email_address.address_standard", [ev("an@x.vn", 5, before="mail ", after=" hết")], hint="high"))
    (f,) = found.findings
    assert f["finding_id"] == "F001"
    assert f["category_id"] == "email_address" and f["category_name"] == "Email Address"
    assert f["rule_id"] == "email_address.address_standard" and f["confidence"] == "high"
    assert f["value_display"] == "an@x.vn" and f["context_before"] == "mail "
    assert f["occurrence_count"] == 1 and f["also_matched"] == []
    assert f["resources"][0]["resource_id"] == "r1"
    assert f["occurrences"][0]["start"] == 5 and f["occurrences"][0]["end"] == 12


def test_overlap_merges_rules_and_prefers_longer_span_over_confidence() -> None:
    found = build(
        res("credentials_secrets.bearer_token", [ev("Bearer abcdefghijklmnopqrstuv", 0)], category="credentials_secrets", hint="medium"),
        res("credentials_secrets.jwt", [ev("abcdefghijklmnopqrstuv", 7)], category="credentials_secrets", hint="high"),
    )
    (f,) = found.findings
    assert f["rule_id"] == "credentials_secrets.bearer_token"
    assert f["confidence"] == "high"  # độ tin cậy vẫn là mức cao nhất trong các Rule đã gộp
    assert f["also_matched"] == ["credentials_secrets.jwt"]
    assert found.stats["merged_by_overlap"] == 1


def test_overlap_same_span_prefers_higher_confidence() -> None:
    found = build(
        res("a.rule", [ev("abcdefgh", 0)], category="hostname", hint="low"),
        res("z.rule", [ev("abcdefgh", 0)], category="hostname", hint="high"),
    )
    assert found.findings[0]["rule_id"] == "z.rule"


def test_jwt_is_preferred_over_bearer_token_on_equal_span_and_confidence() -> None:
    token = "eyJhbGciOi.eyJzdWIiOi.abcdefghij"
    found = build(
        res("credentials_secrets.bearer_token", [ev(token, 7)], category="credentials_secrets"),
        res("credentials_secrets.jwt", [ev(token, 7)], category="credentials_secrets"),
    )
    (f,) = found.findings
    assert f["rule_id"] == "credentials_secrets.jwt" and f["also_matched"] == ["credentials_secrets.bearer_token"]


def test_uri_with_password_beats_email_inside_it() -> None:
    uri = "postgresql://app:S3cretPw@db01.corp:5432/hr"
    found = build(
        res("email_address.address_standard", [ev("app:S3cretPw@db01.corp", 13)], hint="high"),
        res("credentials_secrets.uri_with_password", [ev(uri, 0)], category="credentials_secrets", hint="medium"),
    )
    (f,) = found.findings
    assert f["rule_id"] == "credentials_secrets.uri_with_password"
    assert f["also_matched"] == ["email_address.address_standard"] and f["confidence"] == "high"


def test_overlap_longer_span_wins_with_equal_confidence() -> None:
    found = build(
        res("ip_address.ipv4", [ev("10.0.0.2", 3)], category="ip_address"),
        res("network_infrastructure.device_config_line", [ev("ip address 10.0.0.2 255.255.255.0", 0)], category="network_infrastructure"),
    )
    (f,) = found.findings
    assert f["rule_id"] == "network_infrastructure.device_config_line"
    assert f["also_matched"] == ["ip_address.ipv4"]


def test_overlap_full_tie_uses_rule_id() -> None:
    found = build(
        res("b.rule", [ev("abcd", 0)], category="hostname"),
        res("a.rule", [ev("abcd", 0)], category="hostname"),
    )
    assert found.findings[0]["rule_id"] == "a.rule"


def test_touching_spans_do_not_merge() -> None:
    found = build(
        res("a.rule", [ev("abcd", 0)], category="hostname"),
        res("b.rule", [ev("efgh", 4)], category="hostname"),
    )
    assert len(found.findings) == 2


def test_chain_of_overlaps_is_one_cluster() -> None:
    found = build(
        res("a.rule", [ev("aaaaaa", 0)], category="hostname"),
        res("b.rule", [ev("bbbbbb", 4)], category="hostname"),
        res("c.rule", [ev("cccccc", 8)], category="hostname"),
    )
    assert len(found.findings) == 1 and found.stats["merged_by_overlap"] == 2


def test_same_value_in_text_and_table_is_one_finding_two_occurrences() -> None:
    text = ev("an@x.vn", 3, location={"unit_index": 0, "unit_kind": "text"})
    cell = ev("an@x.vn", 0, location={"unit_index": 1, "unit_kind": "table", "record_index": 2, "column_index": 1})
    found = build(res("email_address.address_standard", [text, cell]))
    (f,) = found.findings
    assert f["occurrence_count"] == 2 and found.stats["merged_by_duplicate"] == 1
    assert found.stats["occurrences"] == 2


def test_different_values_stay_separate() -> None:
    found = build(res("email_address.address_standard", [ev("an@x.vn", 0), ev("bo@x.vn", 20)]))
    assert len(found.findings) == 2


def test_same_hash_resources_merge() -> None:
    one = res("email_address.address_standard", [ev("an@x.vn")], resource_id="r1", url="http://s/a", content_hash="sha256:aa")
    two = res("email_address.address_standard", [ev("an@x.vn")], resource_id="r2", url="http://s/b", content_hash="sha256:aa")
    (f,) = build(one, two).findings
    assert [r["resource_id"] for r in f["resources"]] == ["r1", "r2"] and f["occurrence_count"] == 2


def test_sensitive_values_only_merge_with_same_hash() -> None:
    kw: dict[str, Any] = {"category": "credentials_secrets", "sensitive": True}
    a = res("credentials_secrets.generic_assignment", [ev("ab**ef")], resource_id="r1", content_hash="sha256:aa", **kw)
    b = res("credentials_secrets.generic_assignment", [ev("ab**ef")], resource_id="r2", content_hash="sha256:bb", **kw)
    c = res("credentials_secrets.generic_assignment", [ev("ab**ef")], resource_id="r3", **kw)
    d = res("credentials_secrets.generic_assignment", [ev("ab**ef")], resource_id="r4", **kw)
    assert len(build(a, b, c, d).findings) == 4


def test_non_sensitive_same_value_merges_across_resources() -> None:
    results = [
        res("email_address.address_standard", [ev("an@x.vn")], resource_id=f"r{i}", url=f"http://s/{i}", content_hash=h)
        for i, h in enumerate(["sha256:aa", "sha256:bb", None, None])
    ]
    found = build(*results)
    (f,) = found.findings
    assert [r["resource_id"] for r in f["resources"]] == ["r0", "r1", "r2", "r3"]
    assert f["occurrence_count"] == 4 and found.stats["merged_by_duplicate"] == 3
    assert found.stats["resources_with_findings"] == 4


def test_non_sensitive_different_values_or_rules_do_not_merge() -> None:
    a = res("email_address.address_standard", [ev("an@x.vn")], resource_id="r1")
    b = res("email_address.address_standard", [ev("bo@x.vn")], resource_id="r2")
    c = res("phone_number.landline_vn", [ev("an@x.vn")], category="phone_number", resource_id="r3")
    assert len(build(a, b, c).findings) == 3


def test_footer_value_on_many_pages_is_one_finding() -> None:
    pages = [
        res("email_address.address_standard", [ev("an@x.vn", 0), ev("bo@x.vn", 30)], resource_id=f"r{i}", url=f"http://s/{i}")
        for i in range(37)
    ]
    found = build(*pages)
    assert len(found.findings) == 2
    assert all(len(f["resources"]) == 37 and f["occurrence_count"] == 37 for f in found.findings)


def test_stats_counts() -> None:
    found = build(
        res("email_address.address_standard", [ev("an@x.vn", 0), ev("bo@x.vn", 20)], hint="high"),
        res("hostname.labeled_hostname", [ev("an@x.vn", 2)], category="hostname", hint="low"),
    )
    s = found.stats
    assert s["matched_results"] == 2 and s["evidence_total"] == 3 and s["occurrences"] == 2
    assert s["findings"] == 2 and s["merged_by_overlap"] == 1
    assert s["by_confidence"] == {"high": 2, "medium": 0, "low": 0}
    assert s["by_category"] == {"email_address": 2}
    assert s["resources_with_findings"] == 1


def test_unvalidated_flag() -> None:
    found = build(res("email_address.address_standard", [ev("an@x.vn", validation="unvalidated")]))
    assert found.findings[0]["unvalidated"] is True
    assert build(res("email_address.address_standard", [ev("an@x.vn")])).findings[0]["unvalidated"] is False


def test_sorting_confidence_then_priority_then_category() -> None:
    found = build(
        res("hostname.labeled_hostname", [ev("db01.corp")], category="hostname", hint="high"),
        res("credentials_secrets.generic_assignment", [ev("pw=abcdef", 50)], category="credentials_secrets", hint="high"),
        res("email_address.address_standard", [ev("an@x.vn", 100)], hint="medium"),
    )
    assert [f["category_id"] for f in found.findings] == ["credentials_secrets", "hostname", "email_address"]
    assert [f["finding_id"] for f in found.findings] == ["F001", "F002", "F003"]


def test_occurrences_are_capped() -> None:
    many = [ev("an@x.vn", i * 10) for i in range(fnd.MAX_OCCURRENCES_STORED + 5)]
    (f,) = build(res("email_address.address_standard", many)).findings
    assert f["occurrence_count"] == fnd.MAX_OCCURRENCES_STORED + 5
    assert len(f["occurrences"]) == fnd.MAX_OCCURRENCES_STORED and f["occurrences_truncated"] is True


def test_unknown_confidence_hint_counts_as_low() -> None:
    (f,) = build(res("email_address.address_standard", [ev("an@x.vn")], hint="weird")).findings
    assert f["confidence"] == "low"


def test_unknown_category_does_not_crash() -> None:
    (f,) = build(res("zzz.rule", [ev("abc")], category="not_a_category")).findings
    assert f["category_name"] == "not_a_category"


def own_host_ev(value: str) -> dict[str, Any]:
    return ev(value, 0, origin="url", target="source_url", component="host", location={})


def test_ip_equal_to_own_url_host_is_dropped_and_counted() -> None:
    found = build(
        res("ip_address.ipv4", [own_host_ev("127.0.0.1")], category="ip_address", url="http://127.0.0.1:8000/a"),
        res("ip_address.ipv4", [ev("10.0.0.2", 0)], category="ip_address", url="http://127.0.0.1:8000/a"),
    )
    assert [f["value_display"] for f in found.findings] == ["10.0.0.2"]
    assert found.stats["dropped_own_host_ip"] == 1 and found.stats["evidence_total"] == 2
    assert found.stats["evidence_kept"] == 1


def test_ip_in_content_equal_to_host_is_kept() -> None:
    found = build(res("ip_address.ipv4", [ev("127.0.0.1", 0)], category="ip_address", url="http://127.0.0.1:8000/a"))
    assert len(found.findings) == 1 and found.stats["dropped_own_host_ip"] == 0


def test_url_host_ip_different_from_own_host_is_kept() -> None:
    found = build(res("ip_address.ipv4", [own_host_ev("10.0.0.9")], category="ip_address", url="http://127.0.0.1:8000/a"))
    assert len(found.findings) == 1


def test_own_host_check_ignores_other_categories_and_bad_urls() -> None:
    found = build(
        res("hostname.labeled_hostname", [own_host_ev("127.0.0.1")], category="hostname", url="http://127.0.0.1/a"),
        res("ip_address.ipv4", [own_host_ev("1.2.3.4")], category="ip_address", url="http://[bad/a", resource_id="r2"),
    )
    assert len(found.findings) == 2 and found.stats["dropped_own_host_ip"] == 0


def test_url_origin_evidence_is_kept() -> None:
    url_ev = ev("backup.zip", 0, origin="url", target="source_url", component="basename", location={})
    (f,) = build(res("backup_file.suffix", [url_ev], category="backup_file")).findings
    assert f["occurrences"][0]["origin"] == "url" and f["occurrences"][0]["component"] == "basename"


# ------------------------------------------------------------------ tài liệu


def test_document_fields(tmp_path: Path) -> None:
    doc = doc_for(res("email_address.address_standard", [ev("an@x.vn")]), tmp_path=tmp_path)
    assert doc["schema_version"] == "1.3" and doc["sensitive"] is True
    assert doc["disclaimer"] == "candidates_not_verified"
    assert doc["generated_at"] == "2026-11-16T01:02:03+00:00"
    assert doc["run"]["run_id"] == "20261116T000000Z-test" and doc["run"]["rules_total"] == 3
    assert doc["run"]["input_sha256"] == "e" * 64
    assert doc["coverage"]["run_fully_scanned"] is True and doc["coverage"]["rejected_matches"] == 4
    assert doc["stats"]["findings"] == 1 and doc["notes"] == []


def test_document_notes_file_count_mismatch(tmp_path: Path) -> None:
    doc = doc_for(tmp_path=tmp_path, summary_extra={"outcomes": {"written": 5}})
    assert doc["notes"] == ["outcomes_files_mismatch:1/5"]


def test_document_requires_aware_clock(tmp_path: Path) -> None:
    loaded = fnd.load_run(write_run(tmp_path, []))
    with pytest.raises(ValueError):
        fnd.build_document(loaded, fnd.build_findings(()), clock=lambda: datetime(2026, 1, 1))


def test_document_tolerates_sparse_summary(tmp_path: Path) -> None:
    run_dir = write_run(tmp_path, [])
    (run_dir / "summary.json").write_text("{}", encoding="utf-8")
    loaded = fnd.load_run(run_dir)
    doc = fnd.build_document(loaded, fnd.build_findings(()), clock=lambda: FIXED)
    assert doc["coverage"]["run_blockers"] == [] and doc["coverage"]["resources_scanned"] is None


# ------------------------------------------------------------------ HTML


def html_for(tmp_path: Path, *results: DetectionResult, **kwargs: Any) -> str:
    return hr.render_html(doc_for(*results, tmp_path=tmp_path, **kwargs), nonce=NONCE)


def test_html_basic_structure(tmp_path: Path) -> None:
    page = html_for(tmp_path, res("email_address.address_standard", [ev("an@x.vn", before="mail: ")], hint="high"))
    assert page.startswith("<!doctype html>") and '<html lang="vi">' in page
    assert 'id="F001"' in page and "an@x.vn" in page and "Cao" in page
    assert "ứng viên" not in page and "dấu hiệu tự động, chưa được xác minh" in page and "Chưa có bước xác minh" in page


def test_html_escapes_untrusted_text(tmp_path: Path) -> None:
    evil = "<script>alert(1)</script>"
    page = html_for(
        tmp_path,
        res("email_address.address_standard", [ev(evil, before='"><img src=x onerror=1>')], url="http://s/<b>x</b>"),
    )
    assert "<script>alert(1)" not in page and "<img src=x" not in page and "<b>x</b>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert page.count("<script") == 1  # chỉ script lọc của báo cáo


def test_html_csp_uses_nonce(tmp_path: Path) -> None:
    page = html_for(tmp_path)
    assert f"script-src &#x27;nonce-{NONCE}&#x27;" in page and f'<script nonce="{NONCE}">' in page
    assert "default-src &#x27;none&#x27;" in page and "http://" not in page.split("<body>")[0]


@pytest.mark.parametrize("bad", ["", "a b", "x-y", "<s>", None, 5])
def test_html_rejects_bad_nonce(bad: Any, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        hr.render_html(doc_for(tmp_path=tmp_path), nonce=bad)


def test_html_empty_findings_message(tmp_path: Path) -> None:
    assert "không ghi nhận phát hiện nào" in html_for(tmp_path)


def test_html_not_fully_scanned_lists_glossed_blockers(tmp_path: Path) -> None:
    page = html_for(
        tmp_path,
        summary_extra={
            "run_fully_scanned": False,
            "run_blockers": ["content_not_collected:9", "engine:coverage_not_scanned:10", "mystery_code:3"],
        },
    )
    assert "chưa đầy đủ" in page and "nội dung chưa được tải" in page and "(9 tệp)" in page and "(10 tài nguyên)" in page
    assert "mystery_code" in page


def test_html_notes_dropped_own_host_ip(tmp_path: Path) -> None:
    page = html_for(
        tmp_path,
        res("ip_address.ipv4", [own_host_ev("127.0.0.1")], category="ip_address", url="http://127.0.0.1/a"),
        res("email_address.address_standard", [ev("an@x.vn")]),
    )
    assert "Không liệt kê 1 bằng chứng IP" in page
    assert "Không liệt kê" not in html_for(tmp_path / "second", res("email_address.address_standard", [ev("an@x.vn")]))


def test_html_many_resources_collapse(tmp_path: Path) -> None:
    results = [
        res(
            "credentials_secrets.generic_assignment", [ev("ab**ef")], category="credentials_secrets", sensitive=True,
            resource_id=f"r{i}", url=f"http://s/{i}", content_hash="sha256:aa",
        )
        for i in range(5)
    ]
    page = html_for(tmp_path, *results)
    assert "+2 tệp nữa" in page and "<details>" in page


def test_html_filter_options_per_category(tmp_path: Path) -> None:
    page = html_for(
        tmp_path,
        res("email_address.address_standard", [ev("an@x.vn")]),
        res("hostname.labeled_hostname", [ev("db01.corp", 50)], category="hostname"),
    )
    assert '<option value="email_address">Email Address (1)</option>' in page
    assert '<option value="hostname">Hostname (1)</option>' in page
    assert 'data-cat="hostname"' in page and 'data-conf="medium"' in page


def test_html_marks_also_matched_and_unvalidated(tmp_path: Path) -> None:
    page = html_for(
        tmp_path,
        res("a.rule", [ev("abcd", 0, validation="unvalidated")], category="hostname", hint="high"),
        res("b.rule", [ev("abcd", 0)], category="hostname", hint="low"),
    )
    assert "cũng khớp: b.rule" in page and "chưa kiểm tra được bằng validator" in page


def test_describe_where() -> None:
    assert hr.describe_where({"origin": "content", "location": {"unit_index": 2}}) == "trong nội dung tệp"
    cell = {"origin": "content", "location": {"unit_index": 1, "record_index": 3, "column_index": 0}}
    assert hr.describe_where(cell) == "hàng 3, cột 0"
    assert hr.describe_where({"origin": "url", "component": "path", "location": {}}) == "trong địa chỉ URL"
    assert hr.describe_where({"origin": "file_name", "location": {}}) == "trong tên tệp"
    meta = {"origin": "metadata", "target": "document.pdf.author", "location": {}}
    assert hr.describe_where(meta) == "metadata (document.pdf.author)"
    assert "khối" not in hr.describe_where({"origin": "content", "location": {"unit_index": 5}})
    assert hr.describe_where({"origin": "content", "location": {"unit_index": 5}}, "html") == "trong nội dung trang"


def test_describe_where_json_path_drops_processor_wrapper() -> None:
    occ = {"origin": "content", "location": {"unit_index": 1, "data_path": "$.value.admin_email"}}
    assert hr.describe_where(occ, "json") == "đường dẫn $.admin_email"
    assert hr.describe_where({"origin": "content", "location": {"data_path": "$.value"}}, "json") == "giá trị JSON"
    assert hr.describe_where(occ, "html") == "$.value.admin_email"  # html: không phải đường dẫn JSON
    link = {"origin": "content", "location": {"unit_index": 5, "data_path": "$.href"}}
    assert hr.describe_where(link, "html") == "địa chỉ liên kết (href)"


def test_gloss_blocker() -> None:
    assert hr.gloss_blocker("content_not_collected:9")[1] == "9"
    assert hr.gloss_blocker("engine:incomplete_results:315") == (hr.BLOCKER_GLOSS["engine:incomplete_results"], "315")
    assert hr.gloss_blocker("weird") == ("weird", "")


# ------------------------------------------------------------------ runner


def test_generate_report_writes_two_files(tmp_path: Path) -> None:
    run_dir = write_run(tmp_path, [res("email_address.address_standard", [ev("an@x.vn")])])
    out = tmp_path / "out"
    result = rr.generate_report(run_dir, out, clock=lambda: FIXED, nonce_factory=lambda: NONCE)
    assert sorted(p.name for p in out.iterdir()) == ["findings.json", "report.html"]
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert data["stats"]["findings"] == 1 and result.stats["findings"] == 1 and result.run_fully_scanned is True
    assert (out / "report.html").read_text(encoding="utf-8").startswith("<!doctype html>")


def test_generate_report_is_deterministic(tmp_path: Path) -> None:
    run_dir = write_run(tmp_path, [res("email_address.address_standard", [ev("an@x.vn")])])
    rr.generate_report(run_dir, tmp_path / "o1", clock=lambda: FIXED, nonce_factory=lambda: NONCE)
    rr.generate_report(run_dir, tmp_path / "o2", clock=lambda: FIXED, nonce_factory=lambda: NONCE)
    for name in ("findings.json", "report.html"):
        assert (tmp_path / "o1" / name).read_bytes() == (tmp_path / "o2" / name).read_bytes()


def test_generate_report_refuses_existing_out_dir(tmp_path: Path) -> None:
    run_dir = write_run(tmp_path, [])
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_text("x", encoding="utf-8")
    with pytest.raises(FileExistsError):
        rr.generate_report(run_dir, out)
    assert [p.name for p in out.iterdir()] == ["keep.txt"]


def test_generate_report_failure_creates_nothing(tmp_path: Path) -> None:
    out = tmp_path / "out"
    with pytest.raises(fnd.ReportInputError):
        rr.generate_report(tmp_path / "missing", out)
    assert not out.exists()


def test_generate_report_does_not_modify_run_dir(tmp_path: Path) -> None:
    run_dir = write_run(tmp_path, [res("email_address.address_standard", [ev("an@x.vn")])])
    before = {p.relative_to(run_dir): p.read_bytes() for p in run_dir.rglob("*") if p.is_file()}
    rr.generate_report(run_dir, tmp_path / "out")
    after = {p.relative_to(run_dir): p.read_bytes() for p in run_dir.rglob("*") if p.is_file()}
    assert before == after


def test_report_never_reads_original_text(tmp_path: Path) -> None:
    run_dir = write_run(tmp_path, [res("email_address.address_standard", [ev("an@x.vn")])])
    raw = run_dir / "processing" / "resources"
    raw.mkdir(parents=True)
    (raw / "r1.json").write_text('{"text": "RAW_SECRET_TEXT_12345"}', encoding="utf-8")
    out = tmp_path / "out"
    rr.generate_report(run_dir, out)
    for name in ("findings.json", "report.html"):
        assert "RAW_SECRET_TEXT_12345" not in (out / name).read_text(encoding="utf-8")


def test_main_success_prints_counts_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    run_dir = write_run(tmp_path, [res("email_address.address_standard", [ev("SECRETVAL@x.vn")])])
    code = rr.main(["--run-dir", str(run_dir), "--out-dir", str(tmp_path / "out")])
    out = capsys.readouterr().out
    assert code == 0 and "findings: 1" in out and "run_fully_scanned: True" in out and "SECRETVAL" not in out


def test_main_errors_return_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert rr.main(["--run-dir", str(tmp_path / "nope"), "--out-dir", str(tmp_path / "o")]) == 2
    run_dir = write_run(tmp_path, [])
    (tmp_path / "exists").mkdir()
    assert rr.main(["--run-dir", str(run_dir), "--out-dir", str(tmp_path / "exists")]) == 2
    assert "LỖI" in capsys.readouterr().err


# ------------------------------------------------------------------ P36: phân loại ý định công khai

EMAIL = "email_address.address_standard"


def tier_of(*results: DetectionResult) -> list[tuple[str, str]]:
    return [(f["tier"], f["tier_reason"]) for f in build(*results).findings]


def test_public_contact_info_in_page_text_is_public_tier() -> None:
    assert tier_of(res(EMAIL, [ev("an@x.vn")])) == [("public_info", "visible_page_text")]
    assert tier_of(res("phone_number.landline_vn", [ev("02**5")], category="phone_number")) == [("public_info", "visible_page_text")]
    assert tier_of(res("domain_subdomain.fqdn_vn_public_sector", [ev("a.x.gov.vn")], category="domain_subdomain")) == [
        ("public_info", "visible_page_text")
    ]
    assert tier_of(res("national_id.tax_id_labeled", [ev("28*0")], category="national_id")) == [("public_info", "visible_page_text")]


def test_page_with_html_mime_or_file_type_counts_as_page() -> None:
    assert tier_of(res(EMAIL, [ev("an@x.vn")], file_type="html"))[0][0] == "public_info"
    assert tier_of(res(EMAIL, [ev("an@x.vn")], mime_type="text/html; charset=utf-8", url="http://s/a.pdf"))[0][0] == "public_info"


def test_same_info_in_documents_is_exposure() -> None:
    assert tier_of(res(EMAIL, [ev("an@x.vn")], file_type="xlsx")) == [("exposure", "non_page_resource")]
    assert tier_of(res(EMAIL, [ev("an@x.vn")], url="http://s/files/ds.PDF")) == [("exposure", "non_page_resource")]
    assert tier_of(res(EMAIL, [ev("an@x.vn")], url="http://s/files/a.csv?x=1")) == [("exposure", "non_page_resource")]


def test_one_document_among_pages_makes_merged_finding_exposure() -> None:
    page = res(EMAIL, [ev("an@x.vn")], resource_id="r1", url="http://s/a")
    doc = res(EMAIL, [ev("an@x.vn")], resource_id="r2", url="http://s/b.docx")
    assert tier_of(page, doc) == [("exposure", "non_page_resource")]


def test_contact_info_outside_content_is_exposure_but_domain_in_url_is_not() -> None:
    assert tier_of(res(EMAIL, [ev("an@x.vn", origin="url", target="url", component="query")])) == [
        ("exposure", "non_content_origin")
    ]
    assert tier_of(res(EMAIL, [ev("an@x.vn", origin="metadata", target="metadata")])) == [("exposure", "non_content_origin")]
    host = ev("a.x.gov.vn", origin="url", target="url", component="host")
    assert tier_of(res("domain_subdomain.fqdn_vn_public_sector", [host], category="domain_subdomain")) == [
        ("public_info", "visible_page_text")
    ]


def test_other_categories_are_exposure() -> None:
    assert tier_of(res("hostname.labeled_hostname", [ev("db01.corp")], category="hostname")) == [("exposure", "category_exposure")]
    assert tier_of(res("internal_path.url_admin_debug_route", [ev("/admin/")], category="internal_path")) == [
        ("exposure", "category_exposure")
    ]
    assert tier_of(res("network_infrastructure.ip_port_endpoint", [ev("1.2.3.4:80")], category="network_infrastructure")) == [
        ("exposure", "category_exposure")
    ]


def test_sensitive_rule_is_never_public_even_in_public_category() -> None:
    assert tier_of(res("national_id.cccd_cmnd_labeled", [ev("0*9")], category="national_id", sensitive=True)) == [
        ("exposure", "category_exposure")
    ]
    assert tier_of(res(EMAIL, [ev("an@x.vn")], sensitive=True)) == [("exposure", "category_exposure")]


def test_email_overlapping_an_exposure_rule_is_exposure() -> None:
    email = res(EMAIL, [ev("an:pw@x.vn", 0)])
    secret = res("credentials_secrets.uri_with_password", [ev("an:pw", 0)], category="credentials_secrets", sensitive=True)
    found = build(email, secret)
    (f,) = found.findings
    assert f["rule_id"] == EMAIL and (f["tier"], f["tier_reason"]) == ("exposure", "also_matched_exposure")


def test_exposure_sorts_before_public_and_stats_count_tiers() -> None:
    found = build(
        res(EMAIL, [ev("an@x.vn")], hint="high"),
        res("hostname.labeled_hostname", [ev("db01.corp", 50)], category="hostname", hint="low"),
    )
    assert [f["tier"] for f in found.findings] == ["exposure", "public_info"]
    assert [f["finding_id"] for f in found.findings] == ["F001", "F002"]
    assert found.stats["by_tier"] == {"exposure": 1, "public_info": 1}


def test_html_splits_tiers_and_compacts_public(tmp_path: Path) -> None:
    results = [
        res(EMAIL, [ev("an@x.vn")], resource_id=f"r{i}", url=f"http://s/{i}") for i in range(4)
    ] + [res("internal_path.url_admin_debug_route", [ev("/admin/", 40)], category="internal_path", resource_id="r9", url="http://s/admin/login.aspx")]
    page = html_for(tmp_path, *results)
    assert "Nghi lộ lọt (xem trước)" in page and "Thông tin công khai (tham khảo)" in page
    exposure_part, _, public_part = page.partition('<details class="pubgroup">')
    assert "/admin/" in exposure_part and "an@x.vn" not in exposure_part.split("<h3>Nghi lộ lọt (xem trước)</h3>")[1]
    assert "an@x.vn" in public_part and 'class="fnd pub"' in public_part and "+3 tệp khác" in public_part
    assert "Tài nguyên đã quét" not in page and "Đã quét nội dung" in page and "Chỉ quét tên/URL" in page


def test_html_without_exposure_says_so(tmp_path: Path) -> None:
    page = html_for(tmp_path, res(EMAIL, [ev("an@x.vn")]))
    assert "Không có mục nào được xếp vào “nghi lộ lọt”" in page and 'class="pubgroup"' in page


def test_html_public_compact_escapes(tmp_path: Path) -> None:
    evil = "<img src=x onerror=alert(1)>"
    page = html_for(tmp_path, res(EMAIL, [ev(evil)], url="http://s/<b>"))
    assert evil not in page and "&lt;img src=x onerror=alert(1)&gt;" in page and "http://s/<b>" not in page


def test_old_documents_without_tier_render_as_exposure(tmp_path: Path) -> None:
    doc = doc_for(res(EMAIL, [ev("an@x.vn")]), tmp_path=tmp_path)
    for f in doc["findings"]:
        del f["tier"], f["tier_reason"]
    page = hr.render_html(doc, nonce=NONCE)
    assert "an@x.vn" in page and 'class="fnd pub"' not in page


def test_blocker_units_in_html(tmp_path: Path) -> None:
    page = html_for(tmp_path, summary_extra={"run_fully_scanned": False, "run_blockers": ["engine:incomplete_results:12160"]})
    assert "(12.160 kết quả Rule)" in page


def test_tax_id_is_public_even_though_rule_is_sensitive() -> None:
    assert tier_of(res("national_id.tax_id_labeled", [ev("28*0")], category="national_id", sensitive=True)) == [
        ("public_info", "visible_page_text")
    ]
    assert tier_of(res("national_id.tax_id_labeled", [ev("28*0")], category="national_id", sensitive=True, file_type="pdf")) == [
        ("exposure", "non_page_resource")
    ]


def test_describe_data_path_translates_known_paths() -> None:
    assert hr.describe_data_path("$.text") == "chữ hiển thị"
    assert hr.describe_data_path("$.data-x") == "thuộc tính data-x"
    assert hr.describe_data_path("$.a[0].b") == "$.a[0].b"


# ------------------------------------------------------------------ P40: staging, vị trí theo tệp, cấu hình quét

SCAN_INFO = {
    "config": {
        "url": "http://127.0.0.1:8000/", "unlimited": True, "max_pages": 5000, "max_depth": 8, "max_downloads": 5000,
        "max_urls": 50000, "max_requests": 20000, "max_total_bytes": 2_000_000_000, "delay_seconds": 1.0,
        "robots_obeyed": True,
    },
    "result": {
        "urls_discovered": 50, "internal_urls": 48, "pages_fetched": 23, "succeeded": 38, "selected_files": 41,
        "disallowed_but_accessible": 2, "request_budget_exhausted": False, "url_budget_exhausted": False,
        "stopped_discovery": False, "stopped_preview": False, "stopped_collection": False,
    },
}


def test_service_labeled_subdomain_is_exposure_even_in_page_text() -> None:
    staging = res("domain_subdomain.service_labeled_subdomain", [ev("staging.congty.vn")], category="domain_subdomain")
    assert tier_of(staging) == [("exposure", "category_exposure")]
    # tên miền khu vực công vẫn là thông tin công khai
    public = res("domain_subdomain.fqdn_vn_public_sector", [ev("a.x.gov.vn")], category="domain_subdomain")
    assert tier_of(public) == [("public_info", "visible_page_text")]


def test_report_shows_scan_config_and_target(tmp_path: Path) -> None:
    loaded = fnd.load_run(write_run(tmp_path, [res(EMAIL, [ev("an@x.vn")])]))
    doc = fnd.build_document(loaded, fnd.build_findings(loaded.results), clock=lambda: FIXED, scan_info=SCAN_INFO)
    assert doc["scan"]["config"]["max_pages"] == 5000 and doc["scan"]["result"]["urls_discovered"] == 50
    page = hr.render_html(doc, nonce=NONCE)
    assert "Cấu hình và kết quả quét" in page and "Không giới hạn (vẫn có trần an toàn)" in page
    # P60: chế độ không giới hạn không liệt kê từng trần như tham số; gom thành một dòng "Trần an toàn"
    assert "Số trang tối đa" not in page and "Tổng dung lượng tải tối đa" not in page
    assert "Trần an toàn" in page and "5.000" in page and "2.0 GB" in page and "Chưa chạm trần nào" in page
    assert "URL bị robots.txt cấm nhưng vẫn truy cập được" in page
    assert "<span>Đối tượng rà soát</span><strong>http://127.0.0.1:8000/</strong>" in page
    assert "(chế độ nội bộ, không có domain)" not in page


def test_report_without_scan_info_has_no_scan_section(tmp_path: Path) -> None:
    doc = doc_for(res(EMAIL, [ev("an@x.vn")]), tmp_path=tmp_path)
    assert "scan" not in doc
    page = hr.render_html(doc, nonce=NONCE)
    assert "Cấu hình và kết quả quét" not in page


def test_report_limited_mode_lists_user_limits_and_stop_notes(tmp_path: Path) -> None:
    info = {
        "config": {"url": "http://s.test/", "unlimited": False, "max_pages": 40, "max_depth": 2, "max_downloads": 40,
                   "delay_seconds": 1.5, "robots_obeyed": True},
        "result": {**SCAN_INFO["result"], "stopped_discovery": True, "stopped_collection": True,
                   "request_budget_exhausted": True},
    }
    loaded = fnd.load_run(write_run(tmp_path, [res(EMAIL, [ev("an@x.vn")])]))
    doc = fnd.build_document(loaded, fnd.build_findings(loaded.results), clock=lambda: FIXED, scan_info=info)
    page = hr.render_html(doc, nonce=NONCE)
    assert "Giới hạn thận trọng" in page and "Số URL tối đa" not in page and "1.5" in page
    assert "dừng bước khám phá" in page and "dừng bước tải" in page and "chạm trần số yêu cầu" in page


def test_html_location_is_file_and_path_without_block_numbers(tmp_path: Path) -> None:
    json_hit = res(
        "credentials_secrets.aws_access_key_id", [ev("AKIA**", location={"unit_index": 1, "data_path": "$.value.access_key_id"})],
        category="credentials_secrets", sensitive=True, resource_id="rj", url="http://s/tc12/docs/config.json", file_type="json",
    )
    csv_hit = res(
        "phone_number.mobile_vn", [ev("09**", location={"unit_index": 3, "record_index": 2, "column_index": 3})],
        category="phone_number", resource_id="rc", url="http://s/tc12/docs/contacts.csv", file_type="csv",
    )
    meta_hit = res(
        "personal_information.document_author_metadata",
        [ev("Ng**", origin="metadata", target="document.docx.core_properties.author", location={})],
        category="personal_information", resource_id="rm", url="http://s/tc12/docs/employee.docx", file_type="docx",
    )
    page = html_for(tmp_path, json_hit, csv_hit, meta_hit)
    assert "Tìm thấy ở (1 tệp)" in page and "khối" not in page and "Cách đọc" not in page and "Vị trí" not in page
    assert 'http://s/tc12/docs/config.json<div class="where">→ đường dẫn $.access_key_id</div>' in page
    assert 'http://s/tc12/docs/contacts.csv<div class="where">→ hàng 2, cột 3</div>' in page
    assert "metadata (document.docx.core_properties.author)" in page


def test_html_location_lists_each_file_with_its_own_position(tmp_path: Path) -> None:
    a = res(
        "credentials_secrets.generic_assignment", [ev("ab**ef", location={"unit_index": 0, "record_index": 1})],
        category="credentials_secrets", sensitive=True, resource_id="r1", url="http://s/one.csv", content_hash="sha256:aa", file_type="csv",
    )
    b = res(
        "credentials_secrets.generic_assignment", [ev("ab**ef", location={"unit_index": 0, "record_index": 7})],
        category="credentials_secrets", sensitive=True, resource_id="r2", url="http://s/two.csv", content_hash="sha256:aa", file_type="csv",
    )
    page = html_for(tmp_path, a, b)
    assert "Tìm thấy ở (2 tệp)" in page
    assert 'http://s/one.csv<div class="where">→ hàng 1</div>' in page
    assert 'http://s/two.csv<div class="where">→ hàng 7</div>' in page


def test_html_where_escapes_untrusted_paths(tmp_path: Path) -> None:
    evil = res(
        "credentials_secrets.generic_assignment",
        [ev("ab**ef", location={"unit_index": 0, "data_path": "$.value.<img src=x onerror=1>"})],
        category="credentials_secrets", sensitive=True, resource_id="rj", url="http://s/a.json", file_type="json",
    )
    page = html_for(tmp_path, evil)
    assert "<img src=x onerror=1>" not in page and "&lt;img src=x onerror=1&gt;" in page


# ------------------------------------------------------------------ P41: chỉ che khoá/mật khẩu; robots-cấm-nhưng-truy-cập-được chỉ là thông tin


def test_report_notice_says_only_credentials_are_masked(tmp_path: Path) -> None:
    page = html_for(tmp_path, res(EMAIL, [ev("an@x.vn")]))
    assert "Chỉ khoá, mật khẩu, token" in page and "hiện nguyên văn" in page
    assert "Giá trị nhạy cảm được che một phần" not in page


def test_robots_accessible_urls_are_information_not_findings(tmp_path: Path) -> None:
    info = {**SCAN_INFO, "result": {**SCAN_INFO["result"], "disallowed_but_accessible": 3,
                                    "robots_accessible_urls": ["http://h/admin/x", "http://h/p?id=7"]}}
    loaded = fnd.load_run(write_run(tmp_path, []))
    doc = fnd.build_document(loaded, fnd.build_findings(loaded.results), clock=lambda: FIXED, scan_info=info)
    assert doc["stats"]["findings"] == 0  # không sinh phát hiện
    page = hr.render_html(doc, nonce=NONCE)
    assert "Thông tin bổ sung (không phải phát hiện bảo mật)" in page
    assert "3 URL bị robots.txt cấm nhưng vẫn truy cập được" in page and "http://h/p?id=7" in page
    assert "… và 1 URL khác" in page and "bình thường" in page
    quiet = {**SCAN_INFO, "result": {**SCAN_INFO["result"], "disallowed_but_accessible": 0}}
    doc2 = fnd.build_document(loaded, fnd.build_findings(loaded.results), clock=lambda: FIXED, scan_info=quiet)
    assert "Thông tin bổ sung" not in hr.render_html(doc2, nonce=NONCE)


def test_where_metadata_without_field_name() -> None:
    assert hr.describe_where({"origin": "metadata", "target": "metadata"}) == "metadata của tệp"
    assert hr.describe_where({"origin": "metadata"}) == "metadata của tệp"


def test_resource_url_is_shown_in_full_in_where_block(tmp_path: Path) -> None:
    hit = res(EMAIL, [ev("an@x.vn")], url="https://s.edu.vn/News/Detail?NewsId=123")
    page = html_for(tmp_path, hit)
    assert "https://s.edu.vn/News/Detail?NewsId=123" in page and "NewsId=***" not in page


# ------------------------------------------------------------------ P42: mức nghiêm trọng tách khỏi độ chắc chắn


def sev_of(rule_id: str, category: str, hint: str = "medium", value: str = "v1") -> dict[str, str]:
    finding = build(res(rule_id, [ev(value)], category=category, hint=hint)).findings[0]
    return {"severity": finding["severity"], "confidence": finding["confidence"]}


def test_severity_table_by_category() -> None:
    cases = [
        ("credentials_secrets.generic_assignment", "credentials_secrets", "low", "high"),
        ("credentials_secrets.jwt", "credentials_secrets", "medium", "high"),
        ("private_key_file.known_key_name", "private_key_file", "medium", "high"),
        ("national_id.cccd_cmnd_labeled", "national_id", "medium", "high"),
        ("personal_information.bank_account_labeled", "personal_information", "medium", "high"),
        ("personal_information.payment_card_number", "personal_information", "medium", "high"),
        ("network_infrastructure.cidr_subnet", "network_infrastructure", "medium", "medium"),
        ("hostname.internal_suffix_fqdn", "hostname", "medium", "medium"),
        ("internal_path.fs_windows_drive", "internal_path", "medium", "medium"),
        ("ip_address.ipv4", "ip_address", "medium", "medium"),
        ("personal_information.labeled_field", "personal_information", "low", "low"),
        ("personal_information.document_author_metadata", "personal_information", "low", "low"),
        ("email_address.address_standard", "email_address", "high", "low"),
        ("phone_number.mobile_vn", "phone_number", "medium", "low"),
        ("national_id.tax_id_labeled", "national_id", "medium", "low"),
        ("domain_subdomain.fqdn_vn_public_sector", "domain_subdomain", "medium", "low"),
    ]
    for rule_id, category, hint, expected in cases:
        got = sev_of(rule_id, category, hint)
        assert got == {"severity": expected, "confidence": hint}, rule_id


def test_severity_is_independent_from_confidence() -> None:
    assert sev_of("email_address.address_standard", "email_address", "high")["severity"] == "low"
    assert sev_of("credentials_secrets.generic_assignment", "credentials_secrets", "low")["severity"] == "high"


def test_finding_severity_is_max_over_matched_rules() -> None:
    found = build(res("credentials_secrets.uri_with_password", [ev("http://u:p@x.vn")], category="credentials_secrets"))
    assert found.findings[0]["severity"] == "high"
    assert found.stats["by_severity"] == {"high": 1, "medium": 0, "low": 0}


def test_exposure_sorted_by_severity_then_confidence() -> None:
    found = build(
        res("email_address.address_standard", [ev("a@b.vn")], hint="high", resource_id="r1", file_type="pdf", url="http://s.test/a.pdf"),
        res("credentials_secrets.generic_assignment", [ev("pw=abc123")], category="credentials_secrets", hint="low", resource_id="r2", url="http://s.test/b"),
        res("ip_address.ipv4", [ev("10.0.0.5")], category="ip_address", hint="high", resource_id="r3", url="http://s.test/c"),
    )
    assert [f["severity"] for f in found.findings] == ["high", "medium", "low"]


def test_html_shows_severity_badge_and_confidence_label(tmp_path: Path) -> None:
    page = html_for(
        tmp_path,
        res("credentials_secrets.generic_assignment", [ev("pw=abc123")], category="credentials_secrets", hint="low"),
    )
    assert 'data-sev="high"' in page and 'class="status s-high">Cao' in page
    assert "Độ chắc chắn của mẫu:</b> Thấp" in page
    assert 'id="f-sev"' in page and "Phân bố theo mức nghiêm trọng" in page


# ------------------------------------------------------------------ P45: dashboard tổng quan


def dash_page(tmp_path: Path) -> str:
    return html_for(
        tmp_path,
        res("credentials_secrets.generic_assignment", [ev("pw=abc123")], category="credentials_secrets", hint="low", resource_id="r1", url="http://s/a.txt"),
        res("ip_address.ipv4", [ev("10.0.0.5")], category="ip_address", hint="high", resource_id="r2", url="http://s/b.pdf", file_type="pdf"),
        res("personal_information.labeled_field", [ev("Nguyễn Văn An")], category="personal_information", hint="low", resource_id="r3", url="http://s/c.pdf", file_type="pdf"),
        res(EMAIL, [ev("an@x.vn")], hint="high", resource_id="r4", url="http://s/"),
    )


def test_dashboard_has_nav_kpis_bars_and_category_bars(tmp_path: Path) -> None:
    page = dash_page(tmp_path)
    for anchor in ("tong-quan", "pham-vi", "chi-tiet", "gioi-han", "quy-uoc"):
        assert f'id="{anchor}"' in page and f'href="#{anchor}"' in page
    assert 'class="nav"' in page
    assert page.index('id="tong-quan"') < page.index('id="pham-vi"') < page.index('id="chi-tiet"') < page.index('id="gioi-han"')
    for sev in ("high", "medium", "low"):
        assert f'class="barrow" data-fsev="{sev}"' in page
    assert "Thông tin công khai (tham khảo)" in page
    assert 'data-fcat="credentials_secrets"' in page and 'data-fcat="ip_address"' in page
    assert 'id="f-clear"' in page and "Nên xem trước" in page and "Tệp có nhiều phát hiện nhất" in page
    assert "Mức bao phủ" in page and "Tóm tắt kết quả" in page


def test_dashboard_counts_follow_severity_and_exclude_public(tmp_path: Path) -> None:
    page = dash_page(tmp_path)
    assert '<div class="kpi-label">Nghi lộ lọt (xem trước)</div><div class="kpi-value">3</div>' in page
    assert "1 cao · 1 trung bình · 1 thấp" in page
    assert '<span class="bnum">1</span></button>' in page
    assert "Công cụ ghi nhận 3 phát hiện nghi lộ lọt" in page and "1 mục thông tin công khai" in page


def test_dashboard_top_list_puts_highest_severity_first_and_links_to_details(tmp_path: Path) -> None:
    page = dash_page(tmp_path)
    top = page.split('<ol class="top">')[1].split("</ol>")[0]
    assert top.index("F001") < top.index("F002") < top.index("F003")
    assert 'href="#F001"' in top and 'id="F001"' in page


def test_dashboard_empty_and_escapes_values(tmp_path: Path) -> None:
    page = html_for(tmp_path, res(EMAIL, [ev("an@x.vn")]))
    assert "var(--track)" in page and "Chưa có mục nào cần xem trước" in page
    evil = "<img src=x onerror=1>"
    (tmp_path / "second").mkdir()
    page = html_for(tmp_path / "second", res("ip_address.ipv4", [ev(evil)], category="ip_address"))
    top = page.split('<ol class="top">')[1].split("</ol>")[0]
    assert evil not in top and "&lt;img src=x onerror=1&gt;" in top


def test_dashboard_uses_no_external_resources_and_keeps_csp(tmp_path: Path) -> None:
    page = dash_page(tmp_path)
    head = page.split("<body>")[0]
    assert "http://" not in head and "https://" not in head and "<link" not in page and "<img" not in page
    assert f"script-src &#x27;nonce-{NONCE}&#x27;" in page and "data-fsev" in page.split("<script")[0]
