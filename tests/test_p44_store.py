"""P44 – Kho dữ liệu theo URL: lần quét sau chỉ tải URL chưa có; chế độ phân tích; làm mới; lượt 2 trên toàn kho."""

from __future__ import annotations

import json
import tempfile
import threading
from datetime import datetime, timezone
from functools import partial
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from osint import pipeline as pl
from osint import site_scan as ss
from osint.collection import CollectionConfig, DataCollector
from osint.store import UrlStore, origin_key

ORIGIN = "http://127.0.0.1:8000"
SITE_URL = ORIGIN + "/"
T1 = datetime(2026, 11, 20, 1, 0, 1, tzinfo=timezone.utc)
T2 = datetime(2026, 11, 20, 1, 0, 2, tzinfo=timezone.utc)
T3 = datetime(2026, 11, 20, 1, 0, 3, tzinfo=timezone.utc)


class Resp:
    def __init__(self, body: bytes = b"hello", ctype: str = "text/plain") -> None:
        self.status_code = 200
        self.headers = {"Content-Type": ctype, "Content-Length": str(len(body))}
        self.reason = "OK"
        self.body = body

    def iter_content(self, *_a: Any, **_k: Any) -> Any:
        yield self.body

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


def collector(table: dict[str, Resp], **overrides: Any) -> tuple[DataCollector, Session]:
    base = Path(tempfile.mkdtemp())
    values: dict[str, Any] = {
        "input_file": str(base / "d.json"), "output_file": str(base / "c.json"), "storage_dir": str(base / "s"),
        "allowed_hosts": ["127.0.0.1"], "allowed_ports": [8000], "allowed_schemes": ["http"],
        "request_delay_seconds": 0, "max_retries": 0,
    }
    values.update(overrides)
    session = Session(table)
    return DataCollector(CollectionConfig(**values), session=session), session


def entry(path: str, **extra: Any) -> dict[str, Any]:
    base = {"url": ORIGIN + path, "source_url": SITE_URL, "discovery_method": "html_link", "scope_status": "internal",
            "robots_status": "allowed", "crawl_status": "discovered", "depth": 1}
    base.update(extra)
    return base


def discovery(*paths: str, **extra: Any) -> dict[str, Any]:
    return {"target_url": SITE_URL, "robots": {"status": "success"}, "pages": [],
            "discovered_urls": [entry(p, **extra) for p in paths]}


def table(**bodies: bytes) -> dict[str, Resp]:
    return {ORIGIN + "/" + name + ".txt": Resp(body) for name, body in bodies.items()}


def seeded_store(tmp_path: Path, **kw: Any) -> UrlStore:
    """Kho đã có a.txt và b.txt."""
    first, _ = collector(table(a=b"AAA", b=b"BBB"))
    result = first.collect(discovery("/a.txt", "/b.txt"))
    seed = UrlStore(tmp_path / "store", SITE_URL)
    assert seed.update_from(result, "job1") == {"new_urls": 2, "new_versions": 0, "unchanged": 0}
    return UrlStore(tmp_path / "store", SITE_URL, **kw)


# ------------------------------------------------------------------ kho
def test_origin_key_and_bad_mode(tmp_path: Path) -> None:
    assert origin_key("https://WWW.Example.gov.vn/vi") == "https_www.example.gov.vn_443"
    assert origin_key("http://127.0.0.1:8000/x") == "http_127.0.0.1_8000"
    with pytest.raises(ValueError):
        UrlStore(tmp_path, SITE_URL, mode="zzz")


def test_store_persists_and_reports_stats(tmp_path: Path) -> None:
    store = seeded_store(tmp_path)
    assert store.stats() == {"urls": 2, "versions": 2}
    assert (tmp_path / "store" / origin_key(SITE_URL) / "index.json").is_file()
    assert store.lookup(ORIGIN + "/a.txt")["sha256"]
    assert store.lookup(ORIGIN + "/zzz.txt") is None


def test_changed_content_keeps_both_versions_and_unchanged_does_not(tmp_path: Path) -> None:
    store = seeded_store(tmp_path)
    again, _ = collector(table(a=b"AAA", b=b"B2"))
    out = UrlStore(tmp_path / "store", SITE_URL, refresh=True).update_from(again.collect(discovery("/a.txt", "/b.txt")), "job2")
    assert out == {"new_urls": 0, "new_versions": 1, "unchanged": 1}
    fresh = UrlStore(tmp_path / "store", SITE_URL)
    assert [len(v) for _, v in sorted(fresh.entries.items())] == [1, 2]
    assert fresh.lookup(ORIGIN + "/b.txt")["sha256"] != store.lookup(ORIGIN + "/b.txt")["sha256"]


def test_lookup_ignores_missing_file_and_corrupt_index(tmp_path: Path) -> None:
    store = seeded_store(tmp_path)
    version = store.lookup(ORIGIN + "/a.txt")
    store._file(version["sha256"]).unlink()
    assert store.lookup(ORIGIN + "/a.txt") is None
    store.index_path.write_text("{not json", encoding="utf-8")
    assert UrlStore(tmp_path / "store", SITE_URL).entries == {}


# ------------------------------------------------------------------ Collector dùng kho
def test_second_run_downloads_only_new_urls_and_includes_stored_ones(tmp_path: Path) -> None:
    store = seeded_store(tmp_path, mode="all")
    second, session = collector(table(a=b"AAA", b=b"BBB", c=b"CCC"))
    second.store_reuse = store
    result = second.collect(discovery("/a.txt", "/b.txt", "/c.txt"))
    assert session.calls == [ORIGIN + "/c.txt"]
    summary = result["summary"]
    assert (summary["reused_from_store"], summary["succeeded"], summary["downloads_attempted"]) == (2, 1, 1)
    by_name = {r["source_url"].rsplit("/", 1)[-1]: r for r in result["resources"]}
    assert by_name["a.txt"]["reused_from_store"] and "reused_from_store" not in by_name["c.txt"]
    assert Path(by_name["a.txt"]["storage_path"]).read_bytes() == b"AAA"
    assert Path(by_name["a.txt"]["storage_path"]).parent.parent == Path(second.config.storage_dir)


def test_mode_new_skips_stored_urls(tmp_path: Path) -> None:
    store = seeded_store(tmp_path, mode="new")
    second, session = collector(table(c=b"CCC"))
    second.store_reuse = store
    result = second.collect(discovery("/a.txt", "/b.txt", "/c.txt"))
    assert [r["source_url"].rsplit("/", 1)[-1] for r in result["resources"]] == ["c.txt"]
    assert result["summary"]["skipped_in_store"] == 2 and session.calls == [ORIGIN + "/c.txt"]


def test_refresh_downloads_everything_again(tmp_path: Path) -> None:
    store = seeded_store(tmp_path, refresh=True)
    second, session = collector(table(a=b"AAA", b=b"BBB"))
    second.store_reuse = store
    result = second.collect(discovery("/a.txt", "/b.txt"))
    assert len(session.calls) == 2 and result["summary"]["reused_from_store"] == 0


def test_stored_urls_do_not_count_against_download_limit(tmp_path: Path) -> None:
    store = seeded_store(tmp_path)
    second, session = collector(table(c=b"CCC", d=b"DDD"), max_downloads=1)
    second.store_reuse = store
    result = second.collect(discovery("/a.txt", "/b.txt", "/c.txt", "/d.txt"))
    statuses = {r["source_url"].rsplit("/", 1)[-1]: r["collection_status"] for r in result["resources"]}
    assert statuses == {"a.txt": "success", "b.txt": "success", "c.txt": "success", "d.txt": "skipped"}
    assert session.calls == [ORIGIN + "/c.txt"]


@pytest.mark.parametrize(("mode", "expected"), [("all", ["a.txt", "b.txt", "c.txt"]), ("new", ["c.txt"])])
def test_only_urls_still_includes_stored_in_mode_all(tmp_path: Path, mode: str, expected: list[str]) -> None:
    store = seeded_store(tmp_path, mode=mode)
    second, _ = collector(table(c=b"CCC"))
    second.store_reuse = store
    result = second.collect(discovery("/a.txt", "/b.txt", "/c.txt"), only_urls={ORIGIN + "/c.txt"})
    assert sorted(r["source_url"].rsplit("/", 1)[-1] for r in result["resources"]) == expected


def test_stored_url_that_is_now_robots_blocked_is_not_reused(tmp_path: Path) -> None:
    store = seeded_store(tmp_path)
    second, session = collector({}, skip_robots_disallowed=True)
    second.store_reuse = store
    result = second.collect(discovery("/a.txt", robots_status="blocked", robots_disallowed=True))
    assert result["resources"][0]["collection_status"] == "skipped" and not session.calls


def test_preview_counts_stored_urls_without_requests(tmp_path: Path) -> None:
    store = seeded_store(tmp_path)
    second, session = collector(table(c=b"CCC"))
    second.store_reuse = store
    preview = second.preview(discovery("/a.txt", "/b.txt", "/c.txt"))
    assert preview["in_store"] == 2 and preview["eligible"] == 1 and session.calls == [ORIGIN + "/c.txt"]
    assert "kho dữ liệu" in ss.format_preview(preview)


def test_without_store_nothing_changes() -> None:
    plain, session = collector(table(a=b"AAA"))
    result = plain.collect(discovery("/a.txt"))
    assert result["summary"]["reused_from_store"] == 0 and session.calls == [ORIGIN + "/a.txt"]
    assert "reused_from_store" not in result["resources"][0]


# ------------------------------------------------------------------ pipeline
def fake_scan(seen: list[dict[str, Any]]) -> Any:
    def scan(url: str, out: Path, **kw: Any) -> dict[str, Any]:
        seen.append(kw)
        out.mkdir(parents=True)
        return {"robots": {"status": "success"}, "discovery": {}, "collection": {"succeeded": 1, "reused_from_store": 4, "skipped_in_store": 0}}

    return scan


def fake_dr() -> dict[str, Any]:
    def detect(collection: Path, **kw: Any) -> Any:
        return SimpleNamespace(run_dir=kw["output_root"] / "r1", summary={"run_blockers": []})

    def report(run_dir: Path, out_dir: Path, **kw: Any) -> Any:
        report.info = kw["scan_info"]  # type: ignore[attr-defined]
        return SimpleNamespace(out_dir=out_dir, stats={"findings": 0}, run_fully_scanned=True)

    return {"detect": detect, "report": report}


def test_pipeline_passes_store_only_when_requested(tmp_path: Path) -> None:
    seen: list[dict[str, Any]] = []
    steps = fake_dr()
    pl.run_pipeline("https://www.example.gov.vn/vi", tmp_path, scan=fake_scan(seen), clock=lambda: T1, **steps)
    assert "store" not in seen[0]
    pl.run_pipeline(
        "https://www.example.gov.vn/vi", tmp_path, scan=fake_scan(seen), store_mode="new", refresh=False, clock=lambda: T2, **steps
    )
    store = seen[1]["store"]
    assert isinstance(store, UrlStore) and store.mode == "new" and store.dir.parent == tmp_path / "_store"
    info = steps["report"].info
    assert info["config"]["store_mode"] == "new" and info["result"]["reused_from_store"] == 4


def test_pipeline_rejects_bad_store_mode(tmp_path: Path) -> None:
    with pytest.raises(pl.PipelineError, match="kho dữ liệu"):
        pl.run_pipeline("https://www.example.gov.vn/vi", tmp_path, scan=fake_scan([]), store_mode="x", clock=lambda: T1, **fake_dr())


# ------------------------------------------------------------------ end-to-end (máy chủ cục bộ)
PAGES = {f"/p{i}.txt": f"Tài liệu số {i}: aws_access_key_id = AKIAQ2W4E6R8T0Y1U{i}IO\n".encode() for i in range(1, 5)}
SITE = {
    "/": ("<html><body>" + " ".join(f'<a href="{p}">{p}</a>' for p in PAGES) + "</body></html>").encode(),
    "/robots.txt": b"User-agent: *\nDisallow:\n",
    **PAGES,
}
HITS: list[str] = []


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        HITS.append(self.path)
        body = SITE.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain" if self.path.endswith(".txt") else "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass


def test_end_to_end_rescan_downloads_only_what_is_new(tmp_path: Path) -> None:
    HITS.clear()
    server = HTTPServer(("127.0.0.1", 0), partial(Handler))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        first = pl.run_pipeline(url, tmp_path, delay=0.5, max_downloads=2, store_mode="all", clock=lambda: T1)
        mark = len(HITS)
        second = pl.run_pipeline(url, tmp_path, delay=0.5, max_downloads=4, store_mode="all", clock=lambda: T2)
        second_hits = HITS[mark:]
        control = pl.run_pipeline(url, tmp_path, delay=0.5, max_downloads=4, clock=lambda: T3)
    finally:
        server.shutdown()
        server.server_close()
    first_summary = first.scan["collection"]
    second_summary = second.scan["collection"]
    assert first_summary["reused_from_store"] == 0
    reused = second_summary["reused_from_store"]
    assert reused > 0 and second_summary["downloads_attempted"] == second_summary["succeeded"]
    records = json.loads((second.job_dir / "collection_results.json").read_text(encoding="utf-8"))["resources"]
    reused_paths = ["/" + r["source_url"].split("/", 3)[3] for r in records if r.get("reused_from_store")]
    assert len(reused_paths) == reused and all(second_hits.count(p) == 1 for p in reused_paths)  # chỉ khám phá chạm tới; Collection không tải lại
    # Không có kho: giới hạn 4 lần tải chỉ lấy được 4 tệp; có kho: 2 tệp cũ + phần còn lại của trang.
    assert reused + second_summary["succeeded"] > control.scan["collection"]["succeeded"]
    doc = json.loads(second.findings_json.read_text(encoding="utf-8"))
    assert doc["scan"]["config"]["store_mode"] == "all" and doc["scan"]["result"]["reused_from_store"] > 0
    assert "Tệp lấy từ kho" in second.report_html.read_text(encoding="utf-8")
    assert second.stats["findings"] >= control.stats["findings"]  # dữ liệu cũ vẫn được phân tích


# ------------------------------------------------------------------ lượt 2 trên toàn kho (phát hiện thật)
def test_second_pass_over_whole_store_uses_real_detection(tmp_path: Path) -> None:
    site = "https://www.example.gov.vn/"
    files = tmp_path / "src"
    files.mkdir()
    records = []
    for index, text in enumerate(["Cán bộ: Nguyễn Văn Lộc\n", "Không có gì ở đây\n"]):
        path = files / f"d{index}.txt"
        path.write_text(text, encoding="utf-8")
        records.append({"collection_status": "success", "source_url": f"{site}d{index}.txt", "storage_path": str(path),
                        "file_name": path.name, "content_type": "text/plain", "resource_type": "txt", "file_size": path.stat().st_size,
                        "collected_at": "2026-11-20T00:00:00+00:00", "depth": 1})
    UrlStore(tmp_path / "work" / "_store", site).update_from({"resources": records}, "old_job")
    job = tmp_path / "work" / "site_20261120T000000Z"
    (job / "collected").mkdir(parents=True)
    (job / "collection_results.json").write_text("{}", encoding="utf-8")
    (job / "discovery_results.json").write_text(json.dumps({"target_url": site}), encoding="utf-8")
    result = pl.run_second_pass(job, ["name: Nguyễn Văn Lộc"], use_store=True)
    doc = json.loads(result.findings_json.read_text(encoding="utf-8"))
    assert any(".focus_name_" in f["rule_id"] for f in doc["findings"])
    assert doc["scan"]["second_pass"]["from_store"] is True
    assert "toàn bộ kho dữ liệu" in result.report_html.read_text(encoding="utf-8")


def test_second_pass_over_empty_store_is_an_error(tmp_path: Path) -> None:
    job = tmp_path / "w" / "site_20261120T000000Z"
    (job / "collected").mkdir(parents=True)
    (job / "collection_results.json").write_text("{}", encoding="utf-8")
    (job / "discovery_results.json").write_text(json.dumps({"target_url": "https://www.example.gov.vn/"}), encoding="utf-8")
    with pytest.raises(pl.PipelineError, match="Kho dữ liệu"):
        pl.run_second_pass(job, ["name: Nguyễn Văn Lộc"], use_store=True, detect=lambda *a, **k: None)


def test_end_to_end_unlimited_mode_with_scope_preview_and_store(tmp_path: Path) -> None:
    """Chế độ không giới hạn (khám phá → xem trước → chọn phạm vi → tải) + kho: lỗi TypeError ở run_discovery (P44)."""
    HITS.clear()
    server = HTTPServer(("127.0.0.1", 0), partial(Handler))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        previews: list[dict[str, Any]] = []

        def decide(preview: dict[str, Any]) -> dict[str, Any]:
            previews.append(preview)
            return ss.make_decision(preview)

        first = pl.run_pipeline(url, tmp_path, delay=0.5, unlimited=True, store_mode="all", decide=decide, clock=lambda: T1)
        second = pl.run_pipeline(url, tmp_path, delay=0.5, unlimited=True, store_mode="all", decide=decide, clock=lambda: T2)
    finally:
        server.shutdown()
        server.server_close()
    assert not previews[0].get("in_store") and previews[1]["in_store"] > 0  # lần 2 xem trước thấy URL đã có trong kho
    assert first.scan["collection"]["reused_from_store"] == 0
    assert second.scan["collection"]["reused_from_store"] > 0 and second.scan["collection"]["succeeded"] == 0


def test_make_decision_with_everything_already_in_store_downloads_nothing_new() -> None:
    decision = ss.make_decision({"items": [], "in_store": 3})
    assert decision["only_urls"] == [] and decision["max_downloads"] >= 1
    with pytest.raises(ValueError):
        ss.make_decision({"items": []})
    with pytest.raises(ValueError):
        ss.make_decision({"items": [{"url": "u/a", "resource_type": "txt"}]}, types=["pdf"])
