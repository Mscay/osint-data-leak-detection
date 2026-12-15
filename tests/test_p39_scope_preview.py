"""P39 – bước xem trước giữa Khám phá và Tải: ước lượng số tệp/dung lượng, chọn phạm vi, tải theo phạm vi."""

from __future__ import annotations

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from osint import pipeline as pl
from osint import site_scan as ss
from osint.collection import CollectionConfig, DataCollector

ORIGIN = "http://127.0.0.1:8000"
URL = "https://www.example.gov.vn/vi"


class Resp:
    def __init__(self, status: int = 200, headers: dict[str, str] | None = None, body: bytes = b"x") -> None:
        self.status_code = status
        self.headers = headers or {}
        self.reason = "OK"
        self.body = body
        self.closed = False
        self.read = False

    def iter_content(self, *_a: Any, **_k: Any) -> Any:
        self.read = True
        yield self.body

    def iter_lines(self, *_a: Any, **_k: Any) -> Any:
        yield from ()

    def close(self) -> None:
        self.closed = True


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


def discovery(entries: list[dict[str, Any]], pages: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"target_url": ORIGIN + "/", "robots": {"status": "success"}, "pages": pages or [], "discovered_urls": entries}


def test_preview_reads_only_headers_and_reports_sizes() -> None:
    pdf = Resp(headers={"Content-Type": "application/pdf", "Content-Length": "2000000"})
    xlsx = Resp(headers={"Content-Type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"})
    png = Resp(headers={"Content-Type": "image/png", "Content-Length": "500"})
    zipf = Resp(headers={"Content-Type": "application/zip", "Content-Length": "9"})
    gone = Resp(status=404)
    huge = Resp(headers={"Content-Type": "application/pdf", "Content-Length": str(50_000_000)})
    table = {ORIGIN + "/a.pdf": pdf, ORIGIN + "/b.xlsx": xlsx, ORIGIN + "/c.png": png, ORIGIN + "/d.zip": zipf,
             ORIGIN + "/gone": gone, ORIGIN + "/huge.pdf": huge}
    collector, session = make_collector(table)
    result = collector.preview(discovery([entry(u) for u in table]))
    assert session.calls == list(table)  # đúng một yêu cầu mỗi URL
    assert all(r.closed for r in table.values()) and not any(r.read for r in table.values())  # không đọc nội dung
    assert result["eligible"] == 3 and result["unsupported"] == 1 and result["probe_failed"] == 1 and result["too_large"] == 1
    assert result["by_type"]["pdf"] == {"count": 1, "known_bytes": 2_000_000, "unknown_size": 0}
    assert result["by_type"]["xlsx"]["unknown_size"] == 1 and result["by_type"]["image"]["known_bytes"] == 500
    assert result["known_bytes"] == 2_000_500 and result["unknown_size"] == 1
    assert {i["url"] for i in result["items"]} == {ORIGIN + "/a.pdf", ORIGIN + "/b.xlsx", ORIGIN + "/c.png"}


def test_preview_does_not_probe_robots_blocked_or_outside_scope() -> None:
    collector, session = make_collector({}, skip_robots_disallowed=True)
    blocked = entry(ORIGIN + "/private.pdf", robots_status="blocked", robots_disallowed=True)
    unknown = entry(ORIGIN + "/x.pdf", robots_status="unknown")
    result = collector.preview(discovery([blocked, unknown, entry("http://elsewhere.test/a.pdf")]))
    assert session.calls == [] and result["robots_blocked"] == 1 and result["robots_unknown"] == 1 and result["eligible"] == 0


def test_preview_uses_page_headers_without_new_request() -> None:
    collector, session = make_collector({})
    page = {"url": ORIGIN + "/p", "final_url": ORIGIN + "/p", "status_code": 200, "content_type": "text/html; charset=utf-8",
            "fetch_status": "success", "http_headers": {"Content-Length": "1234"}}
    result = collector.preview(discovery([entry(ORIGIN + "/p")], pages=[page]))
    assert session.calls == [] and result["by_type"]["html"] == {"count": 1, "known_bytes": 1234, "unknown_size": 0}


def test_collect_only_urls_limits_candidates() -> None:
    collector, _ = make_collector({ORIGIN + "/a.pdf": Resp(headers={"Content-Type": "application/pdf"})})
    result = collector.collect(discovery([entry(ORIGIN + "/a.pdf"), entry(ORIGIN + "/b.pdf")]), only_urls={ORIGIN + "/a.pdf"})
    assert result["summary"]["candidates"] == 1 and result["resources"][0]["source_url"] == ORIGIN + "/a.pdf"


PREVIEW = {
    "candidates": 10, "eligible": 5, "known_bytes": 7_000_000, "unknown_size": 1,
    "by_type": {"pdf": {"count": 2, "known_bytes": 5_000_000, "unknown_size": 0}, "html": {"count": 3, "known_bytes": 2_000_000, "unknown_size": 1}},
    "robots_blocked": 2, "unsupported": 1, "too_large": 0, "probe_failed": 0,
    "items": [
        {"url": "u/h1", "resource_type": "html", "size": 1},
        {"url": "u/p1", "resource_type": "pdf", "size": 2},
        {"url": "u/h2", "resource_type": "html", "size": None},
        {"url": "u/p2", "resource_type": "pdf", "size": 3},
        {"url": "u/h3", "resource_type": "html", "size": 4},
    ],
}


def test_make_decision_all_types_puts_documents_first() -> None:
    d = ss.make_decision(PREVIEW)
    assert d["only_urls"] == ["u/p1", "u/p2", "u/h1", "u/h2", "u/h3"] and d["max_downloads"] == 5
    assert d["max_total_bytes"] == ss.UNLIMITED_TOTAL_BYTES


def test_make_decision_filters_and_limits() -> None:
    assert ss.make_decision(PREVIEW, types=["pdf"])["only_urls"] == ["u/p1", "u/p2"]
    d = ss.make_decision(PREVIEW, max_files=3, max_mb=2.5)
    assert d["only_urls"] == ["u/p1", "u/p2", "u/h1"] and d["max_downloads"] == 3 and d["max_total_bytes"] == 2_500_000
    assert ss.make_decision(PREVIEW, max_files=0, max_mb=0)["max_downloads"] == 5  # 0 = không đặt giới hạn thêm


@pytest.mark.parametrize("kwargs", [{"types": []}, {"types": ["docx"]}, {"max_mb": -1}, {"max_files": -2}])
def test_make_decision_rejects_empty_or_bad(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        ss.make_decision(PREVIEW, **kwargs)


def test_format_preview_has_counts_sizes_and_skips() -> None:
    text = ss.format_preview(PREVIEW)
    assert "10" in text and "7.0 MB" in text and "pdf: 2 tệp, 5.0 MB" in text and "1 tệp chưa ước lượng được" in text and "2 bị robots.txt chặn (không tải)" in text
    assert "2 bị robots.txt chặn" in text and "1 loại nội dung chưa hỗ trợ" in text


class FakeDiscoveryFactory:
    def __init__(self, config: Any) -> None:
        self.config = config

    def run(self, url: str) -> dict[str, Any]:
        return {"target_url": url, "robots": {"status": "success"}, "summary": {"discovered_urls": 2}, "pages": [],
                "discovered_urls": [entry("https://www.example.gov.vn/a.pdf")]}


def test_run_discovery_preview_collection_chain(tmp_path: Path) -> None:
    out = tmp_path / "job"
    result = ss.run_discovery(URL, out, unlimited=True, discovery_factory=FakeDiscoveryFactory)
    assert (out / "discovery_results.json").is_file() and result["summary"]["discovered_urls"] == 2
    with pytest.raises(FileExistsError):
        ss.run_discovery(URL, out, discovery_factory=FakeDiscoveryFactory)
    seen: dict[str, Any] = {}

    class FakePreviewCollector:
        def __init__(self, config: CollectionConfig) -> None:
            seen["preview_config"] = config

        def preview(self, data: dict[str, Any]) -> dict[str, Any]:
            return {"items": [{"url": "https://www.example.gov.vn/a.pdf", "resource_type": "pdf", "size": 10}]}

    preview = ss.run_preview(URL, out, unlimited=True, collector_factory=FakePreviewCollector)
    assert json.loads((out / "preview.json").read_text(encoding="utf-8")) == preview
    assert seen["preview_config"].max_requests == ss.PREVIEW_MAX_REQUESTS
    assert seen["preview_config"].preview_probe_limit == ss.PREVIEW_PROBE_LIMIT  # P55
    assert seen["preview_config"].preview_skip_by_extension is True
    assert seen["preview_config"].timeout_seconds <= ss.PREVIEW_TIMEOUT_SECONDS

    class FakeCollector:
        def __init__(self, config: CollectionConfig) -> None:
            seen["collect_config"] = config

        def run(
            self, src: Path, dst: Path, *, only_urls: set[str] | None = None, name_scan_rest: bool = False
        ) -> dict[str, Any]:
            seen["only_urls"] = only_urls
            seen["name_scan_rest"] = name_scan_rest
            return {"summary": {"succeeded": 1}}

    decision = ss.make_decision(preview, max_mb=3)
    ss.run_collection(URL, out, decision=decision, unlimited=True, collector_factory=FakeCollector)
    cfg = seen["collect_config"]
    assert cfg.max_downloads == 1 and cfg.max_total_size_bytes == 3_000_000 and cfg.skip_robots_disallowed is True
    assert seen["only_urls"] == {"https://www.example.gov.vn/a.pdf"}
    assert seen["name_scan_rest"] is True  # P55: URL không được chọn tải vẫn được quét theo URL/tên tệp


@pytest.mark.parametrize("decision", [{}, {"only_urls": [], "max_downloads": 1, "max_total_bytes": 1},
                                      {"only_urls": ["u"], "max_downloads": 0, "max_total_bytes": 1},
                                      {"only_urls": ["u"], "max_downloads": 1, "max_total_bytes": True}])
def test_run_collection_rejects_bad_decision(decision: Any, tmp_path: Path) -> None:
    with pytest.raises(ss.ScanInputError):
        ss.run_collection(URL, tmp_path / "x", decision=decision)


# ---------------------------------------------------------------- pipeline hai pha


def fake_steps(log: list[str], *, robots: str = "success") -> dict[str, Any]:
    def discover(url: str, out: Path, **kw: Any) -> dict[str, Any]:
        log.append("discover")
        out.mkdir(parents=True)
        return {"robots": {"status": robots}, "summary": {"discovered_urls": 9}}

    def preview(url: str, out: Path, **kw: Any) -> dict[str, Any]:
        log.append("preview")
        return dict(PREVIEW)

    def collect(url: str, out: Path, *, decision: dict[str, Any], **kw: Any) -> dict[str, Any]:
        log.append("collect")
        return {"summary": {"succeeded": len(decision["only_urls"])}}

    return {"discover": discover, "preview": preview, "collect": collect}


def fake_detect_report() -> dict[str, Any]:
    def detect(collection: Path, **kw: Any) -> Any:
        return SimpleNamespace(run_dir=kw["output_root"] / "detection" / "r1", summary={"run_blockers": []})

    def report(run_dir: Path, out_dir: Path, **kw: Any) -> Any:
        return SimpleNamespace(out_dir=out_dir, stats={"findings": 0, "by_confidence": {}}, run_fully_scanned=True)

    return {"detect": detect, "report": report}


def test_pipeline_stops_for_decision_then_collects_selected(tmp_path: Path) -> None:
    log: list[str] = []
    shown: list[Any] = []

    def decide(preview: dict[str, Any]) -> dict[str, Any]:
        shown.append(preview)
        return ss.make_decision(preview, types=["pdf"])

    result = pl.run_pipeline(
        "https://www.x.gov.vn/vi", tmp_path, unlimited=True, decide=decide,
        clock=lambda: datetime(2026, 11, 17, 1, 2, 3, tzinfo=timezone.utc), **fake_detect_report(), **fake_steps(log),
    )
    assert log == ["discover", "preview", "collect"] and shown and result.scan["collection"] == {"succeeded": 2}


def test_pipeline_cancel_after_preview_collects_nothing(tmp_path: Path) -> None:
    log: list[str] = []
    with pytest.raises(pl.PipelineCancelled) as info:
        pl.run_pipeline("https://www.x.gov.vn/vi", tmp_path, decide=lambda _p: None, **fake_steps(log))
    assert log == ["discover", "preview"] and "huỷ" in str(info.value)


def test_pipeline_unreadable_robots_continues_to_preview(tmp_path: Path) -> None:
    log: list[str] = []
    messages: list[str] = []
    pl.run_pipeline("https://www.x.gov.vn/vi", tmp_path, decide=lambda p: ss.make_decision(p), progress=messages.append, **fake_detect_report(), **fake_steps(log, robots="failed"))
    assert log == ["discover", "preview", "collect"]
    assert any("Không đọc được robots.txt" in m for m in messages)


# ---------------------------------------------------------------- chạy thật trên máy chủ HTTP cục bộ

import threading  # noqa: E402
from functools import partial  # noqa: E402
from http.server import BaseHTTPRequestHandler, HTTPServer  # noqa: E402

KEY_PAGE = "AKIAZ7Q3M5N2P4R6T8VX"
KEY_TXT = "AKIAQ2W4E6R8T0Y1U3IO"
SITE = {
    "/": b'<html><body><a href="/a.html">a</a> <a href="/notes.txt">n</a> mail an.nguyen@example.gov.vn</body></html>',
    "/a.html": f"<html><body><p>aws_access_key_id = {KEY_PAGE}</p></body></html>".encode(),
    "/notes.txt": f"aws_access_key_id = {KEY_TXT}\n".encode(),
    "/robots.txt": b"User-agent: *\nDisallow:\n",
}


class SiteHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = SITE.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        kind = "text/plain" if self.path.endswith((".txt",)) else "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass


def test_end_to_end_scope_selection_downloads_only_chosen_type(tmp_path: Path) -> None:
    server = HTTPServer(("127.0.0.1", 0), partial(SiteHandler))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    seen: list[dict[str, Any]] = []

    def decide(preview: dict[str, Any]) -> dict[str, Any]:
        seen.append(preview)
        return ss.make_decision(preview, types=["txt"])

    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        result = pl.run_pipeline(url, tmp_path, unlimited=True, delay=0.5, decide=decide)
    finally:
        server.shutdown()
        server.server_close()
    preview = seen[0]
    assert preview["by_type"]["txt"]["count"] == 1 and preview["by_type"]["html"]["count"] == 2
    assert (result.job_dir / "preview.json").is_file()
    collection = json.loads((result.job_dir / "collection_results.json").read_text(encoding="utf-8"))
    downloaded = [r for r in collection["resources"] if r["collection_status"] == "success"]
    assert [r["source_url"].rsplit("/", 1)[-1] for r in downloaded] == ["notes.txt"]
    # P55: URL không được chọn tải (hai trang html) vẫn được ghi nhận, không gửi yêu cầu, để quét theo URL/tên tệp.
    name_only = [r for r in collection["resources"] if r["collection_status"] == "skipped"]
    assert len(name_only) == 2 and collection["summary"]["name_only_urls"] == 2
    doc = json.loads(result.findings_json.read_text(encoding="utf-8"))
    assert result.stats["resources_with_findings"] == 1
    assert any(f["rule_id"].startswith("credentials_secrets.") for f in doc["findings"])
    assert KEY_TXT not in result.findings_json.read_text(encoding="utf-8")


def test_format_preview_uses_readable_units_and_per_type_unknowns() -> None:
    small = {"candidates": 3, "eligible": 3, "known_bytes": 2_500, "unknown_size": 2,
             "by_type": {"txt": {"count": 3, "known_bytes": 2_500, "unknown_size": 2}}}
    text = ss.format_preview(small)
    assert "2.5 KB" in text and "0.0 MB" not in text and "txt: 3 tệp, ≥ 2.5 KB (2 chưa ước lượng được)" in text
    assert "512 B" in ss.format_preview({"known_bytes": 512, "by_type": {}})


def test_pipeline_reports_discovered_count_and_accessible_disallowed(tmp_path: Path) -> None:
    log: list[str] = []
    steps = fake_steps(log)

    def discover(url: str, out: Path, **kw: Any) -> dict[str, Any]:
        out.mkdir(parents=True)
        return {"robots": {"status": "success"},
                "summary": {"urls_discovered": 50, "internal_urls": 48, "disallowed_but_accessible": 2}}

    steps["discover"] = discover
    messages: list[str] = []
    with pytest.raises(pl.PipelineCancelled):
        pl.run_pipeline("https://www.x.gov.vn/vi", tmp_path, decide=lambda p: None, progress=messages.append, **steps)
    joined = "\n".join(messages)
    assert "Đã khám phá 50 URL (48 trong phạm vi)" in joined and "2 URL bị robots.txt cấm nhưng vẫn truy cập được" in joined


def test_format_preview_all_unknown_type_does_not_show_zero() -> None:
    text = ss.format_preview({"by_type": {"pdf": {"count": 6, "known_bytes": 0, "unknown_size": 6}}})
    assert "pdf: 6 tệp, chưa ước lượng được dung lượng" in text and "máy chủ không báo" not in text and "pdf: 6 tệp, 0 B" not in text


# ---------------------------------------------------------------- P40: nút dừng quét, đồng hồ

class StopResp(Resp):
    """Phản hồi mà khi nội dung được đọc thì bật cờ dừng (mô phỏng người dùng bấm Dừng giữa lúc tải)."""

    def __init__(self, stop: threading.Event, **kw: Any) -> None:
        super().__init__(**kw)
        self.stop = stop

    def iter_content(self, *_a: Any, **_k: Any) -> Any:
        self.stop.set()
        yield from super().iter_content()


def test_format_elapsed() -> None:
    assert pl.format_elapsed(0) == "00:00" and pl.format_elapsed(75.9) == "01:15"
    assert pl.format_elapsed(3600) == "1:00:00" and pl.format_elapsed(3725) == "1:02:05" and pl.format_elapsed(-5) == "00:00"


def test_collect_stops_after_current_file_and_keeps_collected() -> None:
    stop = threading.Event()
    table = {
        ORIGIN + "/a.pdf": StopResp(stop, headers={"Content-Type": "application/pdf"}),
        ORIGIN + "/b.pdf": Resp(headers={"Content-Type": "application/pdf"}),
        ORIGIN + "/c.pdf": Resp(headers={"Content-Type": "application/pdf"}),
    }
    collector, session = make_collector(table)
    collector.should_stop = stop.is_set
    result = collector.collect(discovery([entry(u) for u in table]))
    assert session.calls == [ORIGIN + "/a.pdf"] and result["summary"]["stopped_by_user"] is True
    assert result["summary"]["candidates"] == 3 and len(result["resources"]) == 1 and result["summary"]["succeeded"] == 1


def test_collect_without_stop_signal_is_unchanged() -> None:
    table = {ORIGIN + "/a.pdf": Resp(headers={"Content-Type": "application/pdf"})}
    collector, _ = make_collector(table)
    result = collector.collect(discovery([entry(u) for u in table]))
    assert result["summary"]["stopped_by_user"] is False and result["summary"]["succeeded"] == 1


def test_preview_stops_and_reports_partial() -> None:
    stop = threading.Event()
    table = {ORIGIN + "/a.pdf": Resp(headers={"Content-Type": "application/pdf", "Content-Length": "10"}),
             ORIGIN + "/b.pdf": Resp(headers={"Content-Type": "application/pdf", "Content-Length": "10"})}
    collector, session = make_collector(table)
    collector.should_stop = stop.is_set
    stop.set()
    result = collector.preview(discovery([entry(u) for u in table]))
    assert result["stopped_by_user"] is True and result["items"] == [] and session.calls == []


def _stop_server(site: dict[str, bytes], on_path: dict[str, threading.Event]) -> HTTPServer:
    fired: set[str] = set()  # bật cờ dừng chỉ ở lần yêu cầu đầu tiên (lúc khám phá), không phải lúc tải lại trang

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = site.get(self.path)
            if self.path in on_path and self.path not in fired:
                fired.add(self.path)
                on_path[self.path].set()
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            kind = "text/plain" if self.path.endswith(".txt") else "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


CHAIN = {f"/p{i}.html": f'<html><body><a href="/p{i + 1}.html">next</a></body></html>'.encode() for i in range(8)}
CHAIN["/"] = b'<html><body><a href="/p0.html">start</a> <a href="/n.txt">n</a></body></html>'
CHAIN["/n.txt"] = f"aws_access_key_id = {KEY_TXT}\n".encode()
CHAIN["/robots.txt"] = b"User-agent: *\nDisallow:\n"


def test_stop_during_discovery_keeps_partial_result_and_still_collects(tmp_path: Path) -> None:
    stop = threading.Event()
    server = _stop_server(CHAIN, {"/p1.html": stop})
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        summary = ss.run_scan(url, tmp_path / "job", delay=0.5, max_pages=20, max_depth=8, stop=stop)
    finally:
        server.shutdown()
        server.server_close()
    discovery_summary, collection_summary = summary["discovery"], summary["collection"]
    assert discovery_summary["stopped_by_user"] is True and discovery_summary["pages_fetched"] < len(CHAIN) - 2
    assert collection_summary["stopped_by_user"] is False and collection_summary["succeeded"] >= 1  # cờ được xoá giữa hai bước
    assert not stop.is_set()


def test_pipeline_clears_stop_between_phases_and_passes_scan_info(tmp_path: Path) -> None:
    stop = threading.Event()
    log: list[str] = []
    messages: list[str] = []
    seen_kw: dict[str, Any] = {}

    def discover(url: str, out: Path, **kw: Any) -> dict[str, Any]:
        log.append("discover")
        assert kw["stop"] is stop
        out.mkdir(parents=True)
        stop.set()  # người dùng bấm Dừng khi đang khám phá
        return {"robots": {"status": "success"}, "summary": {"urls_discovered": 9, "internal_urls": 8, "pages_fetched": 3,
                                                          "stopped_by_user": True, "disallowed_but_accessible": 1}}

    def preview(url: str, out: Path, **kw: Any) -> dict[str, Any]:
        log.append("preview")
        assert not stop.is_set()  # dừng khám phá không được dừng luôn bước ước lượng
        return dict(PREVIEW)

    def collect(url: str, out: Path, *, decision: dict[str, Any], **kw: Any) -> dict[str, Any]:
        log.append("collect")
        assert not stop.is_set()
        stop.set()  # bấm Dừng lần nữa khi đang tải
        return {"summary": {"succeeded": 1, "downloads_attempted": 1, "stopped_by_user": True}}

    def report(run_dir: Path, out_dir: Path, **kw: Any) -> Any:
        seen_kw.update(kw)
        return SimpleNamespace(out_dir=out_dir, stats={"findings": 0, "by_confidence": {}}, run_fully_scanned=False)

    steps = {"discover": discover, "preview": preview, "collect": collect}
    detect = fake_detect_report()["detect"]
    pl.run_pipeline(
        "https://www.x.gov.vn/vi", tmp_path, unlimited=True, delay=2.0, stop=stop, progress=messages.append,
        decide=lambda p: ss.make_decision(p, types=["pdf"]),
        clock=lambda: datetime(2026, 11, 17, 1, 2, 3, tzinfo=timezone.utc), detect=detect, report=report, **steps,
    )
    assert log == ["discover", "preview", "collect"]
    assert any("Đã dừng khám phá theo yêu cầu" in m for m in messages) and any("Đã dừng tải theo yêu cầu" in m for m in messages)
    info = seen_kw["scan_info"]
    assert info["config"]["unlimited"] is True and info["config"]["max_pages"] == ss.UNLIMITED_MAX_PAGES
    assert info["config"]["delay_seconds"] == 2.0 and info["config"]["url"] == "https://www.x.gov.vn/vi"
    assert info["result"]["stopped_discovery"] is True and info["result"]["stopped_collection"] is True
    assert info["result"]["stopped_preview"] is False and info["result"]["disallowed_but_accessible"] == 1
    assert info["result"]["selected_files"] == 2 and info["result"]["urls_discovered"] == 9


def test_scan_info_for_limited_mode_uses_user_settings() -> None:
    info = pl.build_scan_info(
        "http://h/", {"discovery": {}, "collection": {}}, unlimited=False, max_pages=12, max_depth=3, delay=1.5, max_downloads=7
    )
    assert info["config"] == {"url": "http://h/", "unlimited": False, "delay_seconds": 1.5, "robots_obeyed": True,
                              "max_pages": 12, "max_depth": 3, "max_downloads": 7}
    assert info["result"]["stopped_discovery"] is False and info["result"]["urls_discovered"] is None


def test_robots_accessible_urls_reads_discovery_file(tmp_path: Path) -> None:
    items = [
        {"url": ORIGIN + "/a?id=5", "robots_disallowed": True, "http_accessible": True},
        {"url": ORIGIN + "/b", "robots_disallowed": True, "http_accessible": False},
        {"url": ORIGIN + "/c", "robots_disallowed": False, "http_accessible": True},
        {"url": ORIGIN + "/d?token=x", "robots_disallowed": True, "http_accessible": True},
    ]
    (tmp_path / "discovery_results.json").write_text(json.dumps({"discovered_urls": items}), encoding="utf-8")
    assert pl.robots_accessible_urls(tmp_path) == [ORIGIN + "/a?id=5", ORIGIN + "/d?token=***"]
    assert pl.robots_accessible_urls(tmp_path / "none") == []
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "discovery_results.json").write_text("{", encoding="utf-8")
    assert pl.robots_accessible_urls(tmp_path / "bad") == []


def test_scan_info_carries_robots_information() -> None:
    info = pl.build_scan_info(
        "http://h/", {"discovery": {"robots_disallowed_urls": 5, "disallowed_but_accessible": 2}, "collection": {}},
        unlimited=False, max_pages=1, max_depth=1, delay=1.0, max_downloads=1, robots_accessible_urls=["http://h/x"],
    )
    assert info["result"]["robots_disallowed_urls"] == 5 and info["result"]["disallowed_but_accessible"] == 2
    assert info["result"]["robots_accessible_urls"] == ["http://h/x"]
