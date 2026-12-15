"""P56 – trần dung lượng không làm bước tải chạy mãi, hạn thời gian mỗi tệp, dừng trong lúc tải, ghi báo cáo an toàn,
thông báo lỗi thật và bỏ chữ "ứng viên"."""

from __future__ import annotations

import errno
import threading
from pathlib import Path
from typing import Any

import pytest

from osint import collection as collection_module
from osint import pipeline as pl
from osint.progress import StageTracker
from osint.report import report_runner
from tests.test_p39_scope_preview import ORIGIN, Resp, discovery, entry, make_collector  # noqa: F401


def pdf(size: int) -> Resp:
    return Resp(headers={"Content-Type": "application/pdf", "Content-Length": str(size)}, body=b"x" * size)


# --------------------------------------------------------------------------- trần dung lượng


def test_size_limit_stops_requests_and_marks_rest_as_skipped() -> None:
    urls = [f"{ORIGIN}/{i}.pdf" for i in range(8)]
    table = {u: pdf(400) for u in urls}
    collector, session = make_collector(table, max_total_size_bytes=1000)
    result = collector.collect(discovery([entry(u) for u in urls]))
    summary = result["summary"]
    # 2 tệp (800 B) tải được; tệp thứ 3 vượt phần còn lại (too_large) ... sau 3 lần liên tiếp thì dừng gửi yêu cầu
    assert summary["succeeded"] == 2
    assert summary["size_limit_reached"] is True
    assert len(session.calls) == 2 + collection_module.TOTAL_LIMIT_CONSECUTIVE_HITS
    skipped = [r for r in result["resources"] if r["collection_status"] == "skipped"]
    assert len(skipped) == summary["limit_skipped"] == 8 - 2 - collection_module.TOTAL_LIMIT_CONSECUTIVE_HITS
    assert all("Total download size limit reached" in r["error"] for r in skipped)
    assert len(result["resources"]) == 8  # không URL nào bị bỏ sót


def test_size_limit_exactly_reached_sends_no_more_requests() -> None:
    urls = [f"{ORIGIN}/{i}.pdf" for i in range(5)]
    table = {u: pdf(500) for u in urls}
    collector, session = make_collector(table, max_total_size_bytes=1000)
    result = collector.collect(discovery([entry(u) for u in urls]))
    assert result["summary"]["succeeded"] == 2 and len(session.calls) == 2
    assert result["summary"]["size_limit_reached"] is True and result["summary"]["limit_skipped"] == 3


def test_size_limit_not_reached_is_unchanged() -> None:
    urls = [f"{ORIGIN}/{i}.pdf" for i in range(3)]
    collector, session = make_collector({u: pdf(10) for u in urls}, max_total_size_bytes=10_000)
    result = collector.collect(discovery([entry(u) for u in urls]))
    assert result["summary"]["succeeded"] == 3 and result["summary"]["size_limit_reached"] is False
    assert result["summary"]["limit_skipped"] == 0 and result["summary"]["stopped_name_only"] == 0


def test_one_oversized_file_does_not_end_collection() -> None:
    # Một tệp lớn (Content-Length vượt phần còn lại) rồi tệp nhỏ vẫn tải được: không coi là chạm trần.
    table = {
        f"{ORIGIN}/big.pdf": pdf(5000),
        f"{ORIGIN}/a.pdf": pdf(100),
        f"{ORIGIN}/b.pdf": pdf(100),
    }
    collector, _ = make_collector(table, max_total_size_bytes=1000)
    result = collector.collect(discovery([entry(u) for u in table]))
    assert result["summary"]["succeeded"] == 2 and result["summary"]["size_limit_reached"] is False
    assert result["summary"]["too_large"] == 1


def test_size_limit_still_reuses_store_versions_without_requests() -> None:
    class Reuse:
        include = True

    urls = [f"{ORIGIN}/{i}.pdf" for i in range(4)]
    collector, session = make_collector({u: pdf(500) for u in urls}, max_total_size_bytes=500)
    stored = {urls[3]}

    collector.store_reuse = Reuse()
    collector._stored_version = lambda c: {"v": 1} if c["source_url"] in stored else None  # type: ignore[method-assign]
    collector._reused_record = lambda c, v: collector._candidate_record(c, collection_status="success")  # type: ignore[method-assign]
    result = collector.collect(discovery([entry(u) for u in urls]))
    by_url = {r["source_url"]: r["collection_status"] for r in result["resources"]}
    assert by_url[urls[3]] == "success"  # lấy từ kho dù đã chạm trần
    assert len(session.calls) == 1  # chỉ tệp đầu được tải; tệp 1-2 bị loại không gửi yêu cầu


# --------------------------------------------------------------------------- dừng và hạn thời gian


class SlowResp(Resp):
    """Phần thân nhả từng khối; ``on_chunk`` chạy sau mỗi khối (để mô phỏng thời gian trôi hoặc bấm Dừng)."""

    def __init__(self, chunks: int, on_chunk: Any, **kw: Any) -> None:
        super().__init__(**kw)
        self.chunks = chunks
        self.on_chunk = on_chunk

    def iter_content(self, *_a: Any, **_k: Any) -> Any:
        self.read = True
        for i in range(self.chunks):
            yield b"x" * 10
            self.on_chunk(i)


def test_max_file_seconds_aborts_slow_download(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1000.0]
    monkeypatch.setattr(collection_module.time, "monotonic", lambda: now[0])

    def tick(_i: int) -> None:
        now[0] += 30.0

    url = f"{ORIGIN}/slow.pdf"
    table = {url: SlowResp(50, tick, headers={"Content-Type": "application/pdf"})}
    collector, _ = make_collector(table, max_file_seconds=60.0)
    result = collector.collect(discovery([entry(url)]))
    record = result["resources"][0]
    assert record["collection_status"] == "failed" and "max_file_seconds" in record["error"]
    assert not list(Path(collector.config.storage_dir).rglob("*.part"))  # không để tệp dở dang


def test_max_file_seconds_default_none_keeps_behaviour() -> None:
    url = f"{ORIGIN}/a.pdf"
    collector, _ = make_collector({url: pdf(10)})
    assert collector.config.max_file_seconds is None
    assert collector.collect(discovery([entry(url)]))["summary"]["succeeded"] == 1


@pytest.mark.parametrize("bad", [0, -1, True, float("inf"), "5"])
def test_max_file_seconds_validation(bad: Any) -> None:
    with pytest.raises(ValueError):
        collection_module.CollectionConfig(max_file_seconds=bad)


def test_stop_during_slow_file_is_honoured_after_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [0.0]
    monkeypatch.setattr(collection_module.time, "monotonic", lambda: now[0])
    stop = threading.Event()

    def tick(i: int) -> None:
        now[0] += 3.0
        if i == 1:
            stop.set()

    urls = [f"{ORIGIN}/a.pdf", f"{ORIGIN}/b.pdf"]
    table = {urls[0]: SlowResp(100, tick, headers={"Content-Type": "application/pdf"}), urls[1]: pdf(10)}
    collector, session = make_collector(table)
    collector.should_stop = stop.is_set
    result = collector.collect(discovery([entry(u) for u in urls]), name_scan_rest=True)
    statuses = {r["source_url"]: (r["collection_status"], r.get("error")) for r in result["resources"]}
    assert statuses[urls[0]][0] == "skipped" and "Stopped by user" in statuses[urls[0]][1]
    assert statuses[urls[1]][0] == "skipped" and "Stopped by user" in statuses[urls[1]][1]
    assert session.calls == [urls[0]]  # tệp sau không bị gửi yêu cầu
    assert result["summary"]["stopped_by_user"] is True and result["summary"]["stopped_name_only"] == 1


def test_stop_with_fast_file_finishes_current_then_name_scans_rest() -> None:
    stop = threading.Event()

    def on_chunk(_i: int) -> None:
        stop.set()

    urls = [f"{ORIGIN}/a.pdf", f"{ORIGIN}/b.pdf", f"{ORIGIN}/c.pdf"]
    table = {urls[0]: SlowResp(2, on_chunk, headers={"Content-Type": "application/pdf"}), urls[1]: pdf(10), urls[2]: pdf(10)}
    collector, session = make_collector(table)
    collector.should_stop = stop.is_set
    result = collector.collect(discovery([entry(u) for u in urls]), name_scan_rest=True)
    assert session.calls == [urls[0]] and result["summary"]["succeeded"] == 1
    assert len(result["resources"]) == 3 and result["summary"]["stopped_name_only"] == 2


def test_stop_without_name_scan_rest_keeps_old_behaviour() -> None:
    stop = threading.Event()
    urls = [f"{ORIGIN}/a.pdf", f"{ORIGIN}/b.pdf"]
    table = {urls[0]: SlowResp(1, lambda _i: stop.set(), headers={"Content-Type": "application/pdf"}), urls[1]: pdf(10)}
    collector, _ = make_collector(table)
    collector.should_stop = stop.is_set
    result = collector.collect(discovery([entry(u) for u in urls]))
    assert len(result["resources"]) == 1 and result["summary"]["stopped_name_only"] == 0


# --------------------------------------------------------------------------- tiến độ


def test_tracker_shows_limit_and_reuse() -> None:
    tracker = StageTracker()
    tracker.update({"stage": "download", "state": "start", "time": 0.0, "done": 0, "total": 10, "bytes": 0})
    tracker.update({"stage": "download", "time": 1.0, "done": 6, "total": 10, "bytes": 2_000_000, "reused": 2, "limit_reached": True})
    detail = tracker.view("download", now=2.0).detail
    assert "2 lấy từ kho" in detail and "đã chạm trần dung lượng" in detail


def test_progress_events_carry_limit_flag() -> None:
    urls = [f"{ORIGIN}/{i}.pdf" for i in range(4)]
    collector, _ = make_collector({u: pdf(500) for u in urls}, max_total_size_bytes=500)
    events: list[dict[str, Any]] = []

    class Emitter:
        def emit(self, stage: str, *, force: bool = False, **fields: Any) -> None:
            events.append({"stage": stage, **fields})

    collector.progress = Emitter()
    collector.collect(discovery([entry(u) for u in urls]))
    end = [e for e in events if e["stage"] == "download" and e.get("state") == "end"][0]
    assert end["limit_reached"] is True


# --------------------------------------------------------------------------- ghi báo cáo


def test_write_new_chunks_large_text(tmp_path: Path) -> None:
    text = ("é" * 1000 + "\n") * 5000
    target = tmp_path / "f.json"
    report_runner._write_new(target, text)
    assert target.read_text(encoding="utf-8") == text
    assert not (tmp_path / "f.json.part").exists()


def test_write_new_never_overwrites(tmp_path: Path) -> None:
    target = tmp_path / "f.json"
    target.write_text("old", encoding="utf-8")
    with pytest.raises(FileExistsError):
        report_runner._write_new(target, "new")
    assert target.read_text(encoding="utf-8") == "old"


def test_write_new_retries_transient_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_replace = report_runner.os.replace
    attempts = {"n": 0}

    def flaky(src: Any, dst: Any) -> None:
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise PermissionError(errno.EACCES, "file is locked", str(dst))
        real_replace(src, dst)

    sleeps: list[float] = []
    monkeypatch.setattr(report_runner.os, "replace", flaky)
    monkeypatch.setattr(report_runner, "_sleep", sleeps.append)
    target = tmp_path / "f.json"
    report_runner._write_new(target, "data")
    assert target.read_text(encoding="utf-8") == "data" and attempts["n"] == 3 and sleeps == [0.5, 1.0]


def test_write_new_gives_up_and_cleans_temp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def always_fail(src: Any, dst: Any) -> None:
        raise OSError(errno.ENOSPC, "No space left on device", str(dst))

    monkeypatch.setattr(report_runner.os, "replace", always_fail)
    monkeypatch.setattr(report_runner, "_sleep", lambda _s: None)
    target = tmp_path / "f.json"
    with pytest.raises(OSError):
        report_runner._write_new(target, "data")
    assert not target.exists() and not (tmp_path / "f.json.part").exists()


def test_generate_report_leaves_no_partial_dir_on_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class Loaded:
        results: list[Any] = []

    monkeypatch.setattr(report_runner, "load_run", lambda _p: Loaded())
    monkeypatch.setattr(report_runner, "build_findings", lambda _r: object())
    monkeypatch.setattr(report_runner, "build_document", lambda *_a, **_k: {"coverage": {"run_fully_scanned": True}})
    monkeypatch.setattr(report_runner, "render_html", lambda *_a, **_k: "<html></html>")
    monkeypatch.setattr(report_runner, "_sleep", lambda _s: None)

    def boom(_src: Any, dst: Any) -> None:
        raise OSError(errno.EIO, "I/O error", str(dst))

    monkeypatch.setattr(report_runner.os, "replace", boom)
    out = tmp_path / "report"
    with pytest.raises(OSError):
        report_runner.generate_report(tmp_path, out)
    assert not out.exists()


# --------------------------------------------------------------------------- thông báo lỗi và cảnh báo


def test_failure_message_for_oserror_has_reason_and_log(tmp_path: Path) -> None:
    exc = PermissionError(errno.EACCES, "Permission denied", r"C:\x\y\findings.json.part")
    text = pl._failure_message("Tạo báo cáo thất bại", exc, tmp_path)
    assert "PermissionError" in text and "Permission denied" in text and "findings.json.part" in text
    assert "C:\\x\\y" not in text  # không lộ đường dẫn đầy đủ
    log = (tmp_path / "error.log").read_text(encoding="utf-8")
    assert "Tạo báo cáo thất bại" in log and "Permission denied" in log


def test_failure_message_for_other_errors_hides_message(tmp_path: Path) -> None:
    secret = "AKIA-SECRET-VALUE-123"
    try:
        raise ValueError(secret)
    except ValueError as exc:
        text = pl._failure_message("Phát hiện thất bại", exc, tmp_path)
    assert "ValueError" in text and secret not in text
    assert secret not in (tmp_path / "error.log").read_text(encoding="utf-8")


def test_failure_message_without_log_dir() -> None:
    assert pl._failure_message("X", RuntimeError("m"), None) == "X (RuntimeError)."


def test_storage_warnings_onedrive_and_low_disk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert not any("OneDrive" in w for w in pl.storage_warnings(Path("/data/work")))
    onedrive = tmp_path / "OneDrive" / "Desktop"
    warnings = pl.storage_warnings(onedrive)
    assert any("OneDrive" in w for w in warnings)

    class Usage:
        free = 1_000_000_000

    monkeypatch.setattr(pl.shutil, "disk_usage", lambda _p: Usage())
    assert any("còn trống" in w for w in pl.storage_warnings(Path("/data/work")))


def test_storage_warnings_never_raise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_p: Any) -> None:
        raise OSError("x")

    monkeypatch.setattr(pl.shutil, "disk_usage", boom)
    assert isinstance(pl.storage_warnings(tmp_path), list)


# --------------------------------------------------------------------------- lý do trong báo cáo, chữ "ứng viên"


def test_classify_new_collection_reasons() -> None:
    from osint.report.findings import classify_collection_error as classify

    assert classify("skipped", collection_module.LIMIT_SKIP_MESSAGE)["code"] == "size_limit"
    assert classify("skipped", collection_module.STOP_SKIP_MESSAGE)["code"] == "stopped_by_user"
    assert classify("skipped", "Not selected for download; scanned by URL and file name only")["code"] == "not_selected"
    assert classify("failed", "Download exceeded max_file_seconds (60s)")["code"] == "file_timeout"


def test_scan_limit_notes_mentions_size_limit() -> None:
    from osint.report.html_report import scan_limit_notes

    notes = scan_limit_notes({"result": {"size_limit_reached": True}})
    assert any("trần tổng dung lượng" in n for n in notes)


def test_no_candidate_wording_in_user_visible_strings() -> None:
    from osint import gui

    assert "ứng viên" not in gui.NOTICE_TEXT


# --------------------------------------------------------------------------- luồng đầy đủ trên máy chủ cục bộ


def test_pipeline_size_limit_end_to_end(tmp_path: Path) -> None:
    import json
    import threading
    from functools import partial
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from osint import site_scan as ss

    pages = "".join(f'<a href="/doc{i}.txt">d</a> ' for i in range(8)) + '<a href="/old_backup.sql">b</a>'
    site = {"/": f"<html><body>{pages}</body></html>".encode(), "/robots.txt": b"User-agent: *\nDisallow:\n",
            "/old_backup.sql": b"INSERT"}
    for i in range(8):
        site[f"/doc{i}.txt"] = b"hello world " * 25  # 300 byte

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = site.get(self.path)
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8" if self.path == "/" else "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

    server = HTTPServer(("127.0.0.1", 0), partial(Handler))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    messages: list[str] = []
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        result = pl.run_pipeline(
            url, tmp_path, unlimited=True, delay=0.5, progress=messages.append,
            decide=lambda preview: ss.make_decision(preview, max_mb=0.0005),  # trần 500 byte
        )
    finally:
        server.shutdown()
        server.server_close()
    collection = json.loads((result.job_dir / "collection_results.json").read_text(encoding="utf-8"))
    summary = collection["summary"]
    assert summary["size_limit_reached"] is True and summary["limit_skipped"] >= 1
    assert any("chạm trần dung lượng" in m for m in messages)
    document = json.loads(result.findings_json.read_text(encoding="utf-8"))
    assert document["coverage"]["run_fully_scanned"] is False
    page = (result.job_dir / "report" / "report.html").read_text(encoding="utf-8")
    assert "trần tổng dung lượng" in page
    rules = {f["rule_id"] for f in document["findings"]}
    assert "database_dump.suffix" in rules  # tệp chưa tải vẫn được quét theo tên
