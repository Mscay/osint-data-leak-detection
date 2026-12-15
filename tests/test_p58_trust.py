"""P58 – quét bị cắt giữa chừng (dừng, hết giờ, chạm trần) thì báo cáo KHÔNG được ghi "đã quét đầy đủ"."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from osint import pipeline as pl
from osint.report import findings as fnd
from osint.report import html_report as hr
from osint.report.findings import SCAN_BLOCKER_FLAGS, scan_blockers
from tests.test_p31_report import FIXED, NONCE, ev, res, write_run


def document(tmp_path: Path, scan_info: dict[str, Any] | None, **kwargs: Any) -> dict[str, Any]:
    loaded = fnd.load_run(write_run(tmp_path, [res("email_address.address_standard", [ev("an@x.vn")])], **kwargs))
    return fnd.build_document(loaded, fnd.build_findings(loaded.results), clock=lambda: FIXED, scan_info=scan_info)


def info(**result: Any) -> dict[str, Any]:
    return {"config": {"url": "http://h/"}, "result": dict(result)}


# --------------------------------------------------------------------------- mã chặn do cách quét


def test_scan_blockers_only_for_true_flags() -> None:
    assert scan_blockers(None) == [] and scan_blockers({}) == []
    assert scan_blockers({"stopped_discovery": False, "size_limit_reached": None, "stopped_preview": 1}) == []
    for key, code in SCAN_BLOCKER_FLAGS:
        assert scan_blockers({key: True}) == [code]
    assert len(scan_blockers({key: True for key, _ in SCAN_BLOCKER_FLAGS})) == len(SCAN_BLOCKER_FLAGS)


def test_every_scan_code_has_gloss() -> None:
    for _, code in SCAN_BLOCKER_FLAGS:
        assert code in hr.BLOCKER_GLOSS and hr.gloss_blocker(code) == (hr.BLOCKER_GLOSS[code], "")


# --------------------------------------------------------------------------- findings.json


@pytest.mark.parametrize("key,code", SCAN_BLOCKER_FLAGS)
def test_cut_scan_is_not_fully_scanned(tmp_path: Path, key: str, code: str) -> None:
    doc = document(tmp_path, info(**{key: True}))
    cov = doc["coverage"]
    assert cov["run_fully_scanned"] is False
    assert cov["engine_fully_scanned"] is True  # engine đã quét hết dữ liệu có; vẫn ghi để minh bạch
    assert code in cov["run_blockers"]


def test_engine_blockers_kept_and_no_duplicates(tmp_path: Path) -> None:
    doc = document(
        tmp_path,
        info(stopped_discovery=True, stopped_preview=True),
        summary_extra={"run_fully_scanned": False, "run_blockers": ["content_not_collected:9", "scan:stopped_discovery"]},
    )
    blockers = doc["coverage"]["run_blockers"]
    assert blockers == ["content_not_collected:9", "scan:stopped_discovery", "scan:stopped_preview"]
    assert doc["coverage"]["engine_fully_scanned"] is False


def test_complete_scan_unchanged(tmp_path: Path) -> None:
    for scan_info in (None, info(), info(stopped_discovery=False, size_limit_reached=False)):
        doc = document(tmp_path / str(id(scan_info)), scan_info)
        assert doc["coverage"]["run_fully_scanned"] is True and doc["coverage"]["run_blockers"] == []
        assert "engine_fully_scanned" not in doc["coverage"]


# --------------------------------------------------------------------------- báo cáo HTML


def test_html_overview_no_longer_claims_complete(tmp_path: Path) -> None:
    page = hr.render_html(document(tmp_path, info(stopped_discovery=True, stopped_preview=True)), nonce=NONCE)
    assert "đã quét đầy đủ theo các điều kiện" not in page
    assert "chưa đầy đủ" in page
    assert page.count("Người dùng dừng bước khám phá") == 1  # chỉ hiện một lần (mã chặn), không lặp với ghi chú
    assert page.count("Người dùng dừng bước ước lượng dung lượng") == 1


def test_html_complete_scan_still_says_complete(tmp_path: Path) -> None:
    page = hr.render_html(document(tmp_path, info()), nonce=NONCE)
    assert "đã quét đầy đủ theo các điều kiện" in page


def test_old_document_without_scan_blockers_still_shows_note(tmp_path: Path) -> None:
    doc = document(tmp_path, info(size_limit_reached=True))
    doc["coverage"]["run_blockers"] = []  # báo cáo dựng trước P58: cờ nằm trong scan.result nhưng không có mã chặn
    page = hr.render_html(doc, nonce=NONCE)
    assert page.count("Đã chạm trần tổng dung lượng tải") == 1


def test_scan_limit_notes_order_and_text() -> None:
    notes = hr.scan_limit_notes({"result": {"stopped_collection": True, "stopped_discovery": True, "discovery_time_limit_reached": True}})
    assert [n.split(":")[0] for n in notes] == [
        "Người dùng dừng bước khám phá", "Đã hết thời gian khám phá tối đa", "Người dùng dừng bước tải",
    ]


def test_robots_wording_and_removed_row(tmp_path: Path) -> None:
    page = hr.render_html(document(tmp_path, info(robots_disallowed_urls=4, disallowed_but_accessible=3)), nonce=NONCE)
    assert "Trong đó vẫn truy cập được" not in page
    assert "chỉ khi cần mới gửi" not in page
    assert "không được tải về hay lưu" in page and "tối đa một yêu cầu kiểm tra" in page
    assert "URL bị robots.txt cấm" in page  # dòng số URL bị cấm vẫn còn


# --------------------------------------------------------------------------- pipeline / GUI


def test_pipeline_merges_blockers() -> None:
    merged = pl._all_blockers(["content_not_collected:9"], {"result": {"stopped_discovery": True, "size_limit_reached": True}})
    assert merged == ("content_not_collected:9", "scan:stopped_discovery", "scan:size_limit")
    assert pl._all_blockers((), {"result": {}}) == ()
    assert pl._all_blockers(["scan:size_limit"], {"result": {"size_limit_reached": True}}) == ("scan:size_limit",)


def test_summary_shows_readable_scan_blockers() -> None:
    result = pl.PipelineResult(
        job_dir=Path("j"), run_dir=Path("r"), report_dir=Path("p"), report_html=Path("p/report.html"),
        findings_json=Path("p/findings.json"), stats={"findings": 0}, run_fully_scanned=False,
        blockers=("content_not_collected:9", "scan:stopped_discovery"), scan={},
    )
    text = pl.summarize(result)
    assert "KHÔNG" in text and "content_not_collected:9" in text
    assert "Người dùng dừng bước khám phá" in text and "scan:stopped_discovery" not in text
