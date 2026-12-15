"""P55 – tiến độ theo từng bước, giới hạn thăm dò ở bước ước lượng, và quét tên cho URL không được chọn tải."""

from __future__ import annotations

import json
import tempfile
import threading
from functools import partial
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from osint import pipeline as pl
from osint import site_scan as ss
from osint.collection import CollectionConfig, DataCollector
from osint.progress import (
    IDLE_WARNING_SECONDS,
    STAGES,
    ProgressEmitter,
    StageTracker,
    emitter_for,
    format_duration,
)

ORIGIN = "http://127.0.0.1:8000"


# ---------------------------------------------------------------- bộ phát sự kiện


def test_emitter_throttles_but_forces_state_changes() -> None:
    now = [0.0]
    seen: list[dict[str, Any]] = []
    emitter = ProgressEmitter(seen.append, min_interval=1.0, clock=lambda: now[0])
    emitter.emit("preview", done=1)
    now[0] = 0.5
    emitter.emit("preview", done=2)  # bị bỏ: chưa đủ khoảng giữa hai sự kiện
    emitter.emit("download", done=1)  # bước khác có đồng hồ riêng
    emitter.emit("preview", done=3, force=True)
    now[0] = 2.0
    emitter.emit("preview", done=4)
    assert [(e["stage"], e["done"]) for e in seen] == [("preview", 1), ("download", 1), ("preview", 3), ("preview", 4)]


def test_emitter_swallows_callback_errors_and_none_callback() -> None:
    def broken(_event: dict[str, Any]) -> None:
        raise RuntimeError("giao diện lỗi")

    ProgressEmitter(broken).emit("detect", done=1)  # không ném lỗi
    assert emitter_for(None) is None


# ---------------------------------------------------------------- bảng tiến độ


def test_tracker_running_stage_has_fraction_eta_and_detail() -> None:
    tracker = StageTracker()
    tracker.update({"stage": "preview", "time": 100.0, "state": "start", "done": 0, "total": 200})
    tracker.update({"stage": "preview", "time": 110.0, "done": 20, "total": 200, "probes": 18, "errors": 2})
    view = tracker.view("preview", now=110.0)
    assert view.state == "running" and view.fraction == pytest.approx(0.1)
    assert "20/200" in view.detail and "18 yêu cầu thăm dò" in view.detail and "2 lỗi" in view.detail
    assert view.elapsed == "00:10" and view.eta == "còn khoảng 01:30"  # 10 s / 20 mục * 180 mục còn lại
    assert view.warning == ""


def test_tracker_discovery_is_indeterminate_and_warns_when_idle() -> None:
    tracker = StageTracker()
    tracker.update({"stage": "discovery", "time": 0.0, "state": "start", "pages": 0, "found": 0})
    tracker.update({"stage": "discovery", "time": 5.0, "pages": 140, "found": 2213, "queued": 30, "errors": 1})
    view = tracker.view("discovery", now=5.0)
    assert view.fraction is None and "140 trang đã đọc" in view.detail and "2213 URL tìm thấy" in view.detail
    late = tracker.view("discovery", now=5.0 + IDLE_WARNING_SECONDS + 1)
    assert late.idle_seconds > IDLE_WARNING_SECONDS and "Không có hoạt động" in late.warning


def test_tracker_done_skipped_waiting_and_close() -> None:
    tracker = StageTracker()
    assert tracker.view("download").state == "waiting"
    tracker.update({"stage": "preview", "state": "skipped"})
    assert tracker.view("preview").state == "skipped"
    tracker.update({"stage": "download", "time": 0.0, "state": "start", "done": 0, "total": 10, "bytes": 0})
    tracker.update({"stage": "download", "time": 4.0, "state": "end", "done": 10, "total": 10, "bytes": 2_500_000})
    done = tracker.view("download", now=99.0)
    assert done.state == "done" and done.fraction == 1.0 and "2.5 MB" in done.detail and done.elapsed == "00:04"
    tracker.update({"stage": "detect", "time": 5.0, "done": 3, "total": 10})
    assert tracker.active_stage() == "detect"
    tracker.close()  # lỗi/huỷ: bước còn chạy không được chạy mãi
    stopped = tracker.view("detect", now=500.0)
    assert stopped.state == "stopped" and stopped.fraction == pytest.approx(0.3) and "đã dừng" in stopped.detail
    assert tracker.active_stage() is None


def test_tracker_ignores_unknown_stage_and_reset() -> None:
    tracker = StageTracker()
    tracker.update({"stage": "khong-co", "done": 1})
    tracker.update({"stage": "report", "time": 1.0, "state": "start"})
    tracker.reset()
    assert all(tracker.view(name).state == "waiting" for name in STAGES)
    assert format_duration(3725) == "1:02:05" and format_duration(65) == "01:05"


# ---------------------------------------------------------------- ước lượng có giới hạn thăm dò


class Resp:
    def __init__(self, status: int = 200, headers: dict[str, str] | None = None) -> None:
        self.status_code = status
        self.headers = headers or {}
        self.reason = "OK"

    def iter_content(self, *_a: Any, **_k: Any) -> Any:
        yield b"x"

    def iter_lines(self, *_a: Any, **_k: Any) -> Any:
        yield from ()

    def close(self) -> None:
        pass


class Session:
    def __init__(self, table: dict[str, Resp]) -> None:
        self.table = table
        self.headers: dict[str, str] = {}
        self.calls: list[str] = []

    def get(self, url: str, **_k: Any) -> Resp:
        self.calls.append(url)
        if url not in self.table:
            raise AssertionError(f"unexpected request {url}")
        return self.table[url]


def make_collector(table: dict[str, Resp], **overrides: Any) -> tuple[DataCollector, Session]:
    base = Path(tempfile.mkdtemp())
    values: dict[str, Any] = {
        "input_file": str(base / "d.json"),
        "output_file": str(base / "c.json"),
        "storage_dir": str(base / "s"),
        "allowed_hosts": ["127.0.0.1"],
        "allowed_ports": [8000],
        "allowed_schemes": ["http"],
        "request_delay_seconds": 0,
        "max_retries": 0,
    }
    values.update(overrides)
    session = Session(table)
    return DataCollector(CollectionConfig(**values), session=session), session


def entry(url: str, **extra: Any) -> dict[str, Any]:
    base = {"url": url, "source_url": ORIGIN + "/", "discovery_method": "html_link", "scope_status": "internal",
            "robots_status": "allowed", "crawl_status": "discovered", "depth": 1}
    base.update(extra)
    return base


def discovery(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {"target_url": ORIGIN + "/", "robots": {"status": "success"}, "pages": [], "discovered_urls": entries}


def pdf(size: int) -> Resp:
    return Resp(headers={"Content-Type": "application/pdf", "Content-Length": str(size)})


def test_preview_probe_limit_caps_requests_and_estimates_size() -> None:
    urls = [f"{ORIGIN}/d{i}.pdf" for i in range(12)]
    table = {u: pdf(1_000) for u in urls}
    collector, session = make_collector(table, preview_probe_limit=6)
    result = collector.preview(discovery([entry(u) for u in urls]))
    assert len(session.calls) == 6 and result["requests_sent"] == 6  # chỉ thăm dò tới mức giới hạn
    assert result["eligible"] == 12 and result["by_type"]["pdf"]["count"] == 12  # phần còn lại xếp loại theo đuôi .pdf
    assert result["known_bytes"] == 6_000 and result["unknown_size"] == 6 and result["sampled"] == 6
    assert result["estimated_bytes"] == 12_000  # suy ra từ mẫu: 6 tệp biết kích thước, trung bình 1000 byte
    text = ss.format_preview(result)
    assert "Ước tính tổng dung lượng" in text and "12.0 KB" in text


def test_preview_extensionless_beyond_limit_is_unknown_and_unsupported_extension_needs_no_request() -> None:
    probed = f"{ORIGIN}/documents/d/a"
    table = {probed: pdf(10)}
    collector, session = make_collector(table, preview_probe_limit=1, preview_skip_by_extension=True)
    result = collector.preview(
        discovery([entry(probed), entry(f"{ORIGIN}/documents/d/b"), entry(f"{ORIGIN}/site.zip"), entry(f"{ORIGIN}/db.sql")])
    )
    assert session.calls == [probed]  # .zip/.sql không cần yêu cầu; URL không đuôi thứ hai vượt giới hạn
    assert result["unsupported"] == 2 and result["by_type"]["unknown"]["count"] == 1
    assert result["by_type"]["pdf"]["count"] == 1 and result["estimated_bytes"] is None  # mẫu < 5


def test_preview_default_config_still_probes_every_url() -> None:
    table = {f"{ORIGIN}/a.zip": Resp(headers={"Content-Type": "application/zip"}), f"{ORIGIN}/b": pdf(5)}
    collector, session = make_collector(table)
    result = collector.preview(discovery([entry(u) for u in table]))
    assert len(session.calls) == 2 and result["unsupported"] == 1 and result["estimated_bytes"] is None


def test_preview_and_collect_emit_progress_events() -> None:
    table = {f"{ORIGIN}/a.pdf": pdf(10), f"{ORIGIN}/b.pdf": pdf(10)}
    collector, _ = make_collector(table)
    events: list[dict[str, Any]] = []
    collector.progress = ProgressEmitter(events.append, min_interval=0)
    collector.preview(discovery([entry(u) for u in table]))
    collector.collect(discovery([entry(u) for u in table]))
    preview = [e for e in events if e["stage"] == "preview"]
    download = [e for e in events if e["stage"] == "download"]
    assert preview[0]["state"] == "start" and preview[-1]["state"] == "end" and preview[-1]["done"] == 2
    assert download[0]["state"] == "start" and download[0]["total"] == 2
    assert download[-1]["state"] == "end" and download[-1]["done"] == 2
    assert any(e.get("url", "").endswith("a.pdf") for e in preview)  # sự kiện có URL đang xử lý (để biết có bị kẹt không)


# ---------------------------------------------------------------- quét tên cho URL không được chọn tải


def test_collect_name_scan_rest_records_unselected_without_requests() -> None:
    chosen, other = f"{ORIGIN}/a.pdf", f"{ORIGIN}/db_backup.sql"
    collector, session = make_collector({chosen: pdf(10)})
    result = collector.collect(discovery([entry(chosen), entry(other)]), only_urls={chosen}, name_scan_rest=True)
    assert session.calls == [chosen]  # URL còn lại không bị gửi yêu cầu
    statuses = {r["source_url"].rsplit("/", 1)[-1]: r["collection_status"] for r in result["resources"]}
    assert statuses == {"a.pdf": "success", "db_backup.sql": "skipped"}
    assert result["summary"]["name_only_urls"] == 1 and result["summary"]["candidates"] == 1


def test_collect_without_name_scan_rest_keeps_old_behaviour() -> None:
    chosen = f"{ORIGIN}/a.pdf"
    collector, _ = make_collector({chosen: pdf(10)})
    result = collector.collect(discovery([entry(chosen), entry(f"{ORIGIN}/other.sql")]), only_urls={chosen})
    assert [r["source_url"] for r in result["resources"]] == [chosen] and result["summary"]["name_only_urls"] == 0


# ---------------------------------------------------------------- luồng đầy đủ trên máy chủ cục bộ

SITE = {
    "/": b'<html><body><a href="/a.txt">a</a> <a href="/db_backup.sql">d</a> <a href="/site.zip">z</a> '
         b'<a href="/old.bak">b</a></body></html>',
    "/a.txt": b"hello",
    "/robots.txt": b"User-agent: *\nDisallow:\n",
    "/db_backup.sql": b"INSERT",
    "/site.zip": b"PK",
    "/old.bak": b"x",
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = SITE.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        kind = "text/plain" if self.path.endswith(".txt") else (
            "text/html; charset=utf-8" if self.path == "/" else "application/octet-stream"
        )
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass


def _serve() -> HTTPServer:
    server = HTTPServer(("127.0.0.1", 0), partial(Handler))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_unlimited_mode_reports_progress_for_every_stage_and_scans_unsupported_names(tmp_path: Path) -> None:
    server = _serve()
    events: list[dict[str, Any]] = []
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        result = pl.run_pipeline(
            url, tmp_path, unlimited=True, delay=0.5, decide=lambda preview: ss.make_decision(preview),
            on_progress=events.append,
        )
    finally:
        server.shutdown()
        server.server_close()
    by_stage: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        by_stage.setdefault(event["stage"], []).append(event)
    assert set(by_stage) == set(STAGES)
    for name in STAGES:
        states = [e.get("state") for e in by_stage[name]]
        assert states[0] == "start" and states[-1] == "end", name  # mỗi bước có đủ sự kiện bắt đầu và kết thúc
    assert by_stage["discovery"][-1]["found"] >= 4 and by_stage["download"][-1]["total"] >= 1
    assert by_stage["detect"][-1]["total"] == by_stage["detect"][-1]["done"] >= 1
    # Lỗi cũ: URL loại chưa hỗ trợ bị bỏ ở bước ước lượng nên không bao giờ được quét theo tên tệp.
    rules = {f["rule_id"] for f in json.loads(result.findings_json.read_text(encoding="utf-8"))["findings"]}
    assert {"database_dump.suffix", "backup_file.suffix"} <= rules


def test_limited_mode_marks_preview_skipped(tmp_path: Path) -> None:
    server = _serve()
    events: list[dict[str, Any]] = []
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        pl.run_pipeline(url, tmp_path, delay=0.5, on_progress=events.append)
    finally:
        server.shutdown()
        server.server_close()
    assert any(e["stage"] == "preview" and e.get("state") == "skipped" for e in events)
    assert any(e["stage"] == "discovery" and e.get("state") == "end" for e in events)
    assert any(e["stage"] == "download" and e.get("state") == "end" for e in events)


def test_pipeline_without_progress_callback_is_unchanged(tmp_path: Path) -> None:
    server = _serve()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        result = pl.run_pipeline(url, tmp_path, delay=0.5)
    finally:
        server.shutdown()
        server.server_close()
    assert result.stats["findings"] >= 1
