"""P61: bước dò dừng khi bị giới hạn/chặn và báo khi bị bỏ qua; hộp thoại phạm vi rõ chữ hơn; lỗi ước lượng theo loại."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import requests

from osint import pipeline as pl, site_scan as ss
from osint.discovery import DiscoveryConfig, WebDiscovery
from osint.progress import StageTracker
from osint.report import html_report as hr
from test_p31_report import SCAN_INFO
from test_p39_scope_preview import ORIGIN, Resp, entry, make_collector


def deny_server(status: int):
    log: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            log.append(path)
            body = b"<html><a href='/p2.html'>x</a></html>" if path in ("/", "/p2.html") else b"x"
            code = 200 if path in ("/", "/p2.html", "/robots.txt") and path != "/robots.txt" else (404 if path == "/robots.txt" else status)
            self.send_response(code)
            self.send_header("Content-Type", "text/html" if code == 200 else "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, log


def run(server: Any, **kw: Any) -> tuple[dict[str, Any], WebDiscovery]:
    port = server.server_address[1]
    values = dict(default_url=f"http://127.0.0.1:{port}/", allowed_hosts=["127.0.0.1"], allowed_ports=[port], request_delay_seconds=0,
                  allow_unknown_robots=True, probe_disallowed_paths=[], probe_common_paths=True)
    values.update(kw)
    d = WebDiscovery(DiscoveryConfig(**values))
    return d.run(f"http://127.0.0.1:{port}/"), d


def test_probe_stops_immediately_on_429() -> None:
    server, log = deny_server(429)
    try:
        result, _ = run(server)
    finally:
        server.shutdown(); server.server_close()
    probe = result["summary"]["common_path_probe"]
    assert probe["aborted"] == "rate_limited" and probe["hits"] == 0 and probe["paths_tried"] <= 1
    assert sum(1 for p in log if p.startswith("/osint-probe") or p.startswith("/.") or p.endswith(".zip")) <= 2


def test_probe_stops_after_eight_consecutive_denials() -> None:
    server, _ = deny_server(403)
    try:
        result, _ = run(server)
    finally:
        server.shutdown(); server.server_close()
    probe = result["summary"]["common_path_probe"]
    assert probe["aborted"] == "blocked" and probe["paths_tried"] == 8 and probe["hits"] == 0


def test_isolated_denials_do_not_stop_the_probe() -> None:
    d = WebDiscovery(DiscoveryConfig(request_delay_seconds=0, probe_common_paths=True, probe_disallowed_paths=[]))
    d.robot_state, d.robots_url, d.probe_info = "missing", None, {}
    cycle = iter([404, 403] * 200)
    d._probe_get = lambda url: {"status": next(cycle), "content_type": "text/plain", "content_length": "1", "head": b"x"}  # type: ignore[assignment]
    d._probe_common_paths("http://127.0.0.1:8000/")
    assert d.probe_info["aborted"] is None and d.probe_info["paths_tried"] == d.probe_info["paths_in_list"]


def test_probe_skipped_is_recorded_for_stop_and_time_limit(tmp_path: Path) -> None:
    server, log = deny_server(404)
    try:
        port = server.server_address[1]
        result, _ = run(server, max_seconds=1e-9)
        assert result["summary"]["common_path_probe"] == {"enabled": True, "skipped": "time_limit"}
    finally:
        server.shutdown(); server.server_close()
    assert not any("osint-probe" in p for p in log)


def test_pipeline_says_probe_was_skipped_and_report_row(tmp_path: Path) -> None:
    messages: list[str] = []
    from test_p39_scope_preview import fake_steps

    log: list[str] = []
    steps = fake_steps(log)

    def discover(url: str, out: Path, **kw: Any) -> dict[str, Any]:
        out.mkdir(parents=True)
        return {"robots": {"status": "success"}, "summary": {"urls_discovered": 5, "internal_urls": 5,
                "common_path_probe": {"enabled": True, "skipped": "stopped"}}}

    steps["discover"] = discover
    with pytest.raises(pl.PipelineCancelled):
        pl.run_pipeline("https://www.x.gov.vn/vi", tmp_path, decide=lambda p: None, progress=messages.append, probe_common_paths=True, **steps)
    assert any("BỎ QUA vì khám phá đã bị dừng" in m for m in messages)
    scan = {"config": {**SCAN_INFO["config"], "probe_common_paths": True},
            "result": {**SCAN_INFO["result"], "common_path_probe": {"skipped": "stopped"}}}
    assert "BỊ BỎ QUA vì khám phá đã bị dừng" in dict(hr.scan_rows(scan))["Dò đường dẫn nhạy cảm phổ biến"]


def test_report_row_explains_why_probe_aborted() -> None:
    for code, words in (("rate_limited", "429"), ("blocked", "403/503"), ("connection_failures", "lỗi kết nối")):
        scan = {"config": {**SCAN_INFO["config"], "probe_common_paths": True},
                "result": {**SCAN_INFO["result"], "common_path_probe": {"paths_tried": 3, "hits": 0, "aborted": code}}}
        text = dict(hr.scan_rows(scan))["Dò đường dẫn nhạy cảm phổ biến"]
        assert "dò dừng sớm" in text and words in text, code


def test_preview_separates_robots_blocked_from_unknown_and_counts_error_kinds() -> None:
    table = {
        ORIGIN + "/missing.pdf": Resp(404),
        ORIGIN + "/ok.pdf": Resp(200, {"Content-Type": "application/pdf", "Content-Length": "10"}),
    }
    collector, session = make_collector(table, skip_robots_disallowed=True)
    blocked = entry(ORIGIN + "/private.pdf", robots_status="blocked", robots_disallowed=True)
    unknown = entry(ORIGIN + "/x.pdf", robots_status="unknown")
    items = [blocked, unknown, entry(ORIGIN + "/missing.pdf"), entry(ORIGIN + "/ok.pdf")]
    result = collector.preview({"target_url": ORIGIN + "/", "robots": {"status": "success"}, "pages": [], "discovered_urls": items})
    assert result["robots_blocked"] == 1 and result["robots_unknown"] == 1
    assert result["probe_failed"] == 1 and result["probe_error_kinds"] == {"HTTP 404": 1}
    text = ss.format_preview(result)
    assert "1 bị robots.txt chặn (không tải)" in text and "1 chưa rõ trạng thái robots.txt (không tải)" in text
    assert "1 không kiểm tra được (1× HTTP 404)" in text


def test_preview_error_kind_for_timeout_and_connection() -> None:
    class Boom:
        def __init__(self, exc: Exception) -> None:
            self.exc = exc

        def __call__(self, *a: Any, **k: Any) -> Any:
            raise self.exc

    collector, session = make_collector({})
    def get(url: str, **_k: Any) -> Any:
        raise requests.Timeout("t") if url.endswith("/a.pdf") else requests.ConnectionError("c")

    session.get = get  # type: ignore[method-assign]
    items = [entry(ORIGIN + f"/{n}.pdf") for n in "abc"]
    result = collector.preview({"target_url": ORIGIN + "/", "robots": {"status": "success"}, "pages": [], "discovered_urls": items})
    assert result["probe_error_kinds"] == {"hết thời gian chờ": 1, "lỗi kết nối": 2}


def test_progress_panel_shows_preview_error_kinds() -> None:
    tracker = StageTracker()
    tracker.update({"stage": "preview", "state": "progress", "done": 3, "total": 10, "probes": 3, "errors": 3,
                    "error_kinds": {"HTTP 404": 2, "hết thời gian chờ": 1}})
    detail = tracker.view("preview").detail
    assert "3 lỗi" in detail and "2× HTTP 404" in detail and "1× hết thời gian chờ" in detail


def test_format_preview_wording_does_not_blame_server() -> None:
    all_unknown = ss.format_preview({"candidates": 13, "eligible": 13, "known_bytes": 0, "unknown_size": 13,
                                     "by_type": {"html": {"count": 11, "known_bytes": 0, "unknown_size": 11}}})
    assert "máy chủ không báo" not in all_unknown and "dung lượng đã biết: 0 B" not in all_unknown
    assert "chưa ước lượng được dung lượng" in all_unknown and "tải sẽ kiểm tra thật" in all_unknown
    some = ss.format_preview({"eligible": 5, "known_bytes": 7_000_000, "unknown_size": 1})
    assert "đã biết dung lượng của 4 tệp" in some and "1 tệp chưa ước lượng được" in some
    none_unknown = ss.format_preview({"eligible": 2, "known_bytes": 2_000, "unknown_size": 0})
    assert "dung lượng 2.0 KB" in none_unknown


def test_scope_dialog_suggests_cap_when_size_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    root.withdraw()
    try:
        from osint import gui

        app = gui.App(root, tmp_path)
        captured: list[Any] = []
        orig = gui.tk.DoubleVar

        class Spy(orig):  # type: ignore[misc, valid-type]
            def __init__(self, *a: Any, **k: Any) -> None:
                super().__init__(*a, **k)
                captured.append(k.get("value"))

        monkeypatch.setattr(gui.tk, "DoubleVar", Spy)
        base = {"candidates": 2, "eligible": 2, "known_bytes": 0, "by_type": {"html": {"count": 2, "known_bytes": 0, "unknown_size": 2}}, "items": []}
        app.decision_event = threading.Event()
        app.show_preview({**base, "unknown_size": 2})
        app.show_preview({**base, "unknown_size": 0})
        assert captured[-2:] == [1000.0, 0.0]
        for child in root.winfo_children():
            child.destroy()
    finally:
        root.destroy()
