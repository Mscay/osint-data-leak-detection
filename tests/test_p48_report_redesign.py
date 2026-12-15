"""P48 – báo cáo giao diện mới: không có bước xác minh/khuyến nghị, mục giới hạn có lý do theo tài nguyên."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from test_p31_report import EMAIL, FIXED, NONCE, ev, html_for, res, write_run

from osint.detection.detection_result import DetectionResult
from osint.report import findings as fnd
from osint.report import html_report as hr


def page_with_findings(tmp_path: Path) -> str:
    return html_for(
        tmp_path,
        res("credentials_secrets.generic_assignment", [ev("pw=abc123")], category="credentials_secrets", hint="low", resource_id="r1", url="http://s/a.txt"),
        res(EMAIL, [ev("an@x.vn")], hint="high", resource_id="r4", url="http://s/"),
    )


def test_report_has_no_verification_or_recommendation(tmp_path: Path) -> None:
    page = page_with_findings(tmp_path)
    for word in ("Verification", "Unverified", "Validated", "False Positive", "Khuyến nghị", "Kế hoạch xử lý", "Ưu tiên đề xuất", "SAMPLE"):
        assert word not in page
    assert "Chưa có bước xác minh" in page


def test_report_layout_sections_and_print_button(tmp_path: Path) -> None:
    page = page_with_findings(tmp_path)
    for heading in ("01. Tổng quan", "02. Phương pháp và phạm vi", "03. Danh sách phát hiện", "04. Giới hạn và độ bao phủ", "05. Quy ước phân loại"):
        assert f"<h2>{heading}</h2>" in page
    assert 'id="f-print"' in page and "onclick" not in page  # nút in dùng script có nonce, không dùng thuộc tính sự kiện
    assert 'class="hero"' in page and 'class="hero-meta"' in page and "<tbody" in page and "Chi tiết và nơi tìm thấy" in page


def test_report_method_steps_use_real_numbers() -> None:
    doc = {
        "run": {"rules_total": 42, "run_id": "r"},
        "coverage": {"collection": {"eligible": 15, "url_only": 9}, "results_total": 1008, "run_blockers": []},
        "stats": {"evidence_total": 112, "findings": 68, "resources_with_findings": 18},
        "scan": {"config": {"url": "http://s/"}, "result": {"urls_discovered": 24, "pages_fetched": 24, "succeeded": 15, "reused_from_store": 4}},
        "findings": [],
    }
    page = hr.render_html(doc, nonce=NONCE)
    assert "24 URL · 24 trang đã đọc" in page and "15 tệp tải thành công · 4 lấy từ kho" in page
    assert "42 Rule · 1.008 lượt đánh giá · 112 bằng chứng → 68 phát hiện" in page


@pytest.mark.parametrize(
    ("status", "error", "code", "detail"),
    [
        ("skipped", "unsupported content type: application/zip", "unsupported_content_type", "application/zip"),
        ("skipped", "unsupported content type: <script>", "unsupported_content_type", "unknown"),
        ("skipped", "URL is outside configured scope", "out_of_scope", None),
        ("skipped", "URL is blocked by robots.txt and skip_robots_disallowed is true", "robots_blocked", None),
        ("skipped", "robots status is unknown and allow_unknown_robots is false", "robots_unknown", None),
        ("skipped", "Collection download limit reached", "download_limit", None),
        ("failed", "HTTP 404 Not Found", "http_error", "404"),
        ("too_large", "Content-Length exceeds max_file_size_bytes", "too_large", None),
        ("failed", "request error: HTTPConnectionPool(host='10.1.2.3')", "request_error", None),
        ("failed", "storage error: C:\\secret\\path", "storage_error", None),
        ("failed", "mystery", "other", None),
    ],
)
def test_classify_collection_error_returns_fixed_codes(status: str, error: str, code: str, detail: Any) -> None:
    why = fnd.classify_collection_error(status, error)
    assert why is not None and why["code"] == code and why.get("detail") == detail
    assert "10.1.2.3" not in json.dumps(why) and "secret" not in json.dumps(why)


def test_classify_collection_error_success_is_none() -> None:
    assert fnd.classify_collection_error("success", None) is None
    assert fnd.classify_collection_error(None, None) is None


def not_scanned(resource_id: str, url: str, reasons: list[str], status: str = "incomplete") -> DetectionResult:
    base = res("backup_file.suffix", [], category="backup_file", resource_id=resource_id, url=url, status="not_matched").to_dict()
    base["status"] = status
    base["scan"].update({"coverage": "not_scanned", "coverage_reasons": reasons})
    return DetectionResult.from_dict(base)


def run_with_collection(tmp_path: Path, results: list[DetectionResult], records: list[dict[str, Any]], **summary_extra: Any) -> Path:
    run_dir = write_run(tmp_path, results, summary_extra=summary_extra or None)
    collection = tmp_path / "collection_results.json"
    raw = json.dumps({"resources": records}).encode("utf-8")
    collection.write_bytes(raw)
    info = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    info["input"] = {"path": str(collection), "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
    (run_dir / "run.json").write_text(json.dumps(info), encoding="utf-8")
    return run_dir


def document(run_dir: Path) -> dict[str, Any]:
    loaded = fnd.load_run(run_dir)
    return fnd.build_document(loaded, fnd.build_findings(loaded.results), clock=lambda: FIXED)


def test_resource_issues_carry_collection_reason(tmp_path: Path) -> None:
    results = [
        not_scanned("z1", "http://s/a.zip", ["content_not_collected"]),
        not_scanned("z2", "http://s/b.zip", ["content_not_collected"]),
        not_scanned("k1", "http://s/id_key", ["content_not_collected"]),
    ]
    records = [
        {"source_url": "http://s/a.zip", "collection_status": "skipped", "error": "unsupported content type: application/zip"},
        {"source_url": "http://s/b.zip", "collection_status": "skipped", "error": "unsupported content type: application/zip"},
        {"source_url": "http://s/id_key", "collection_status": "skipped", "error": "Collection download limit reached"},
        {"source_url": "http://s/ok.html", "collection_status": "success", "error": None},
    ]
    doc = document(run_with_collection(tmp_path, results, records))
    cov = doc["coverage"]
    assert cov["resource_issues_total"] == 3 and cov["incomplete_by_reason"] == {"content_not_collected": 3}
    codes = sorted(i["collection"]["code"] for i in cov["resource_issues"])
    assert codes == ["download_limit", "unsupported_content_type", "unsupported_content_type"]
    page = hr.render_html(doc, nonce=NONCE)
    assert "Lý do theo tài nguyên" in page and "application/zip" in page and "(2 tài nguyên)" in page
    assert "Đã đạt giới hạn số tệp tải" in page and "http://s/a.zip" in page and "http://s/id_key" in page


def test_resource_issues_ignore_tampered_collection_file(tmp_path: Path) -> None:
    results = [not_scanned("z1", "http://s/a.zip", ["content_not_collected"])]
    records = [{"source_url": "http://s/a.zip", "collection_status": "skipped", "error": "unsupported content type: application/zip"}]
    run_dir = run_with_collection(tmp_path, results, records)
    (tmp_path / "collection_results.json").write_text(json.dumps({"resources": []}), encoding="utf-8")
    (issue,) = document(run_dir)["coverage"]["resource_issues"]
    assert "collection" not in issue and issue["reasons"] == ["content_not_collected"]
    assert "Nội dung chưa được tải." in hr.render_html(document(run_dir), nonce=NONCE)


def test_resource_issues_without_collection_file_still_work(tmp_path: Path) -> None:
    doc = document(write_run(tmp_path, [not_scanned("z1", "http://s/a.zip", ["no_content_units"])]))
    (issue,) = doc["coverage"]["resource_issues"]
    assert issue["kind"] == "not_scanned" and issue["reasons"] == ["no_content_units"]
    assert "Không trích xuất được văn bản" in hr.render_html(doc, nonce=NONCE)


def test_resource_issues_from_not_attempted_and_processing(tmp_path: Path) -> None:
    extra = {
        "collection": {"records": 3, "eligible": 1, "url_only": 0, "not_attempted": [{"index": 1, "source_url": "http://s/n.pdf", "reasons": ["collection_status:skipped"]}]},
        "processing": {"processed": 1, "non_success": [{"resource_id": "r1", "processing": "failed", "extraction": "failed", "error_codes": ["pdf_encrypted"]}]},
        "run_fully_scanned": False,
        "run_blockers": ["collection_not_attempted:1", "processing_not_success:1"],
    }
    doc = document(write_run(tmp_path, [res(EMAIL, [ev("an@x.vn")], resource_id="r1", url="http://s/p.pdf")], summary_extra=extra))
    kinds = sorted(i["kind"] for i in doc["coverage"]["resource_issues"])
    assert kinds == ["not_attempted", "processing"]
    page = hr.render_html(doc, nonce=NONCE)
    assert "Bước Thu thập ghi trạng thái “skipped”." in page and "Mã lỗi: pdf_encrypted." in page
    assert "http://s/n.pdf" in page and "http://s/p.pdf" in page
    assert "Vì sao:" in page and "(1 tệp)" in page and "(1 tài nguyên)" in page


def test_resource_issues_are_capped_and_escaped(tmp_path: Path) -> None:
    results = [not_scanned(f"r{i}", f"http://s/<b>{i}", ["content_not_collected"]) for i in range(fnd.MAX_RESOURCE_ISSUES + 5)]
    doc = document(write_run(tmp_path, results))
    assert len(doc["coverage"]["resource_issues"]) == fnd.MAX_RESOURCE_ISSUES
    assert doc["coverage"]["resource_issues_total"] == fnd.MAX_RESOURCE_ISSUES + 5
    page = hr.render_html(doc, nonce=NONCE)
    assert "http://s/<b>" not in page and "và 288 tài nguyên khác" in page and "Danh sách rút gọn" in page


def test_blocker_reasons_present_for_known_codes_only(tmp_path: Path) -> None:
    page = html_for(
        tmp_path,
        summary_extra={"run_fully_scanned": False, "run_blockers": ["content_not_collected:9", "engine:coverage_not_scanned:9", "mystery_code:3"]},
    )
    assert page.count("Vì sao:") == 2 and "mystery_code" in page


def test_insights_do_not_recommend(tmp_path: Path) -> None:
    page = page_with_findings(tmp_path)
    block = page.split("Tóm tắt kết quả")[1].split("Phân bố theo mức nghiêm trọng")[0].lower()
    for word in ("nên ", "khuyến nghị", "cần xác minh", "thu hồi"):
        assert word not in block


def test_hero_matches_sample_and_time_is_gmt7(tmp_path: Path) -> None:
    page = page_with_findings(tmp_path)
    for text in ("Báo cáo OSINT · Rà soát thông tin lộ lọt", "Báo cáo rà soát nguy cơ lộ lọt thông tin",
                 "Lưu ý về diễn giải kết quả.", "Thông tin công khai · quét thụ động"):
        assert text in page
    for text in ("OSINT SECURITY ASSESSMENT", "External attack surface", "Draft", "CONFIDENTIAL", "Executive", "brandmark", "Tổng quan điều hành"):
        assert text not in page
    assert "Thời gian thực hiện" in page and "(GMT+7)" in page and "+00:00" not in page.split("</header>")[0]


def test_format_run_time_and_report_code() -> None:
    assert hr.format_run_time("2026-11-20T14:38:38+00:00", "2026-11-20T14:42:10+00:00") == "20/11/2026 · 21:38–21:42 (GMT+7)"
    assert hr.format_run_time("2026-11-20T14:38:38+00:00", "2026-11-20T14:38:39+00:00") == "20/11/2026 · 21:38 (GMT+7)"
    assert hr.format_run_time("2026-11-20T18:00:00Z", "2026-11-20T18:30:00Z") == "21/11/2026 · 01:00–01:30 (GMT+7)"
    assert hr.format_run_time(None, None) == "—" and hr.format_run_time("bad", None) == "—"
    assert hr.report_code({"run_id": "20261120T143838Z-766a2f8a", "started_at": "2026-11-20T14:38:38+00:00"}) == "OSINT-20261120-766A2F8A"
