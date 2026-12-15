"""P60: chữ và bố cục báo cáo (đầu trang, tổng quan, cấu hình/kết quả quét, nền trắng, đường dẫn tìm nhờ dò chủ động)."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from test_p31_report import EMAIL, FIXED, NONCE, SCAN_INFO, ev, res, write_run
from test_p59_probe import make_server

from osint import pipeline as pl
from osint.discovery import DiscoveryConfig, WebDiscovery
from osint.report import findings as fnd, html_report as hr


def page_for(tmp_path: Path, scan_info: dict[str, Any] | None = SCAN_INFO, blockers: list[str] | None = None) -> str:
    loaded = fnd.load_run(write_run(tmp_path, [res(EMAIL, [ev("an@x.vn")])]))
    doc = fnd.build_document(loaded, fnd.build_findings(loaded.results), clock=lambda: FIXED, scan_info=copy.deepcopy(scan_info))
    if blockers is not None:
        doc["coverage"]["run_blockers"] = blockers
    return hr.render_html(doc, nonce=NONCE)


def info(**result: Any) -> dict[str, Any]:
    base = copy.deepcopy(SCAN_INFO)
    base["result"].update(result)
    return base


def test_header_has_no_overstated_wording(tmp_path: Path) -> None:
    page = page_for(tmp_path)
    for text in ("OSINT SECURITY ASSESSMENT", "External attack surface", "CONFIDENTIAL", "Draft", "Executive", "brandmark",
                 "Tổng quan điều hành", "Nhận định chính", "Public-facing", "ứng viên"):
        assert text not in page, text
    for text in ("Báo cáo OSINT · Rà soát thông tin lộ lọt", "Nội bộ · Có chứa dữ liệu nhạy cảm", "<h2>01. Tổng quan</h2>",
                 "Tóm tắt kết quả", "Thông tin công khai · quét thụ động"):
        assert text in page, text
    assert "Phiên bản</span>" not in page and "Mã báo cáo" in page


def test_report_background_is_white_and_hero_is_light() -> None:
    css = hr._CSS
    light = css.split("@media (prefers-color-scheme:dark)")[0]
    assert "--bg:#fff;" in light and "--hero1:#f4f7fb" in light
    assert "color:var(--hero-ink)" in css and "color:#fff;border-radius:18px" not in css
    dark = css.split("@media (prefers-color-scheme:dark)")[1].split("*{box-sizing")[0]
    assert "--hero-ink:#fff" in dark  # chế độ tối giữ chữ sáng trên nền tối


def test_kpi_captions_and_unprocessed_line(tmp_path: Path) -> None:
    page = page_for(tmp_path, blockers=["collection_not_attempted:629", "content_not_collected:9"])
    assert "Mới biết địa chỉ" in page and "Đã tải và đọc bên trong" in page and "không tải nội dung" in page
    assert "Chưa xử lý: 629 URL" in page
    quiet = page_for(tmp_path / "q", blockers=["content_not_collected:9"])
    assert "Chưa xử lý:" not in quiet


def test_blocker_count_helper() -> None:
    assert hr._blocker_count(["a:1", "collection_not_attempted:12"], "collection_not_attempted") == 12
    assert hr._blocker_count(["collection_not_attempted_x:1"], "collection_not_attempted") is None
    assert hr._blocker_count(None, "x") is None and hr._blocker_count(["x:abc"], "x") is None


def test_unlimited_mode_shows_actuals_and_one_ceiling_row(tmp_path: Path) -> None:
    rows = dict(hr.scan_rows(info(max_depth_reached=7, requests_sent=4321, discovery_seconds=3725)))
    assert rows["Độ sâu thực tế đạt được"] == 7 and rows["Số yêu cầu khi khám phá"] == "4.321"
    assert rows["Thời gian khám phá"] == "1 giờ 02 phút 05 giây"
    assert rows["Trần an toàn"].startswith("Chưa chạm trần nào · tối đa 5.000 trang")
    for gone in ("Số trang tối đa", "Độ sâu tối đa", "Số tệp tải tối đa", "Số URL tối đa", "Số yêu cầu tối đa", "Tổng dung lượng tải tối đa"):
        assert gone not in rows
    hit = dict(hr.scan_rows(info(size_limit_reached=True, request_budget_exhausted=True)))
    assert hit["Trần an toàn"].startswith("ĐÃ CHẠM trần số yêu cầu, tổng dung lượng tải · ")


def test_limited_mode_keeps_configured_values_next_to_actuals() -> None:
    scan = copy.deepcopy(SCAN_INFO)
    scan["config"].update(unlimited=False, max_pages=20, max_depth=2, max_downloads=30)
    scan["result"].update(max_depth_reached=2, requests_sent=55)
    rows = dict(hr.scan_rows(scan))
    assert rows["Số trang tối đa"] == "20" and rows["Độ sâu tối đa"] == 2 and rows["Số tệp tải tối đa"] == "30"
    assert rows["Độ sâu thực tế đạt được"] == 2 and "Trần an toàn" not in rows
    assert "Thời gian khám phá" not in rows  # không có dữ liệu thì không hiện dòng rỗng


def test_probe_hits_block_lists_urls_only_when_hits(tmp_path: Path) -> None:
    probe = {"paths_in_list": 72, "paths_tried": 72, "hits": 3, "skipped_robots": 0, "soft_404_groups": 0, "requests": 96,
             "aborted": None, "hit_urls": ["http://s/.env", "http://s/backup.zip"]}
    scan = info(common_path_probe=probe)
    scan["config"]["probe_common_paths"] = True
    page = page_for(tmp_path, scan)
    assert "3 đường dẫn nhạy cảm tìm thấy nhờ dò chủ động" in page and "http://s/.env" in page and "… và 1 URL khác" in page
    assert "Không trang nào liên kết tới các URL này" in page and "quét passive" not in page
    assert "có dò đường dẫn chủ động" in page
    probe["hits"], probe["hit_urls"] = 0, []
    none = page_for(tmp_path / "n", scan)
    assert "tìm thấy nhờ dò chủ động" not in none


def test_discovery_records_max_depth_reached() -> None:
    server, _ = make_server("normal")
    try:
        port = server.server_address[1]
        d = WebDiscovery(DiscoveryConfig(default_url=f"http://127.0.0.1:{port}/", allowed_hosts=["127.0.0.1"], allowed_ports=[port],
                                         request_delay_seconds=0, allow_unknown_robots=True, probe_disallowed_paths=[]))
        summary = d.run(f"http://127.0.0.1:{port}/")["summary"]
    finally:
        server.shutdown()
        server.server_close()
    assert summary["max_depth_reached"] == 1 and "common_path_probe" not in summary


def test_build_scan_info_carries_actuals_and_probe_urls(tmp_path: Path) -> None:
    job = tmp_path / "job"
    job.mkdir()
    items = [
        {"url": "http://127.0.0.1:8000/.env", "discovery_method": "common_path_probe"},
        {"url": "http://127.0.0.1:8000/a", "discovery_method": "html_link"},
    ]
    (job / "discovery_results.json").write_text(json.dumps({"discovered_urls": items}), encoding="utf-8")
    urls = pl.probe_hit_urls(job)
    assert len(urls) == 1 and urls[0].endswith("/.env")
    assert pl.probe_hit_urls(tmp_path / "missing") == []
    summary = {"robots": {"status": "success"}, "collection": {}, "discovery": {
        "requests_sent": 88, "elapsed_seconds": 12.5, "max_depth_reached": 3, "common_path_probe": {"hits": 1, "paths_tried": 72}}}
    out = pl.build_scan_info("https://x.gov.vn/", summary, unlimited=True, max_pages=1, max_depth=1, delay=1.0, max_downloads=1,
                             probe_common_paths=True, probe_hit_urls=urls)
    assert out["result"]["requests_sent"] == 88 and out["result"]["max_depth_reached"] == 3 and out["result"]["discovery_seconds"] == 12.5
    assert out["result"]["common_path_probe"]["hit_urls"] == urls
    plain = pl.build_scan_info("https://x.gov.vn/", summary, unlimited=True, max_pages=1, max_depth=1, delay=1.0, max_downloads=1)
    assert "common_path_probe" not in plain["result"]
