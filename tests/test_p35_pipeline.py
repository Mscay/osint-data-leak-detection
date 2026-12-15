"""P35 – osint.pipeline: điều phối Quét → Phát hiện → Báo cáo (logic, lỗi an toàn, chạy thật trên máy chủ cục bộ)."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from functools import partial
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from osint import pipeline as pl

FIXED = datetime(2026, 11, 17, 1, 2, 3, tzinfo=timezone.utc)


def clock() -> datetime:
    return FIXED


def test_job_name_is_safe_and_timestamped() -> None:
    assert pl.job_name("https://www.Example.gov.vn/vi", clock) == "www.example.gov.vn_20261117T010203Z"
    with pytest.raises(pl.ScanInputError):
        pl.job_name("ftp://x", clock)


class Calls:
    def __init__(self) -> None:
        self.log: list[str] = []
        self.args: dict[str, Any] = {}


def fakes(calls: Calls, *, robots: Any = "success", fail: str | None = None) -> dict[str, Any]:
    def scan(url: str, out: Path, **kw: Any) -> dict[str, Any]:
        calls.log.append("scan")
        calls.args["scan"] = (url, out, kw)
        if fail == "scan":
            raise RuntimeError("boom secret-value")
        out.mkdir(parents=True)
        return {"robots": {"status": robots}, "discovery": {}, "collection": {"succeeded": 3}}

    def detect(collection: Path, **kw: Any) -> Any:
        calls.log.append("detect")
        calls.args["detect"] = (collection, kw)
        if fail == "detect":
            raise RuntimeError("boom secret-value")
        return SimpleNamespace(run_dir=kw["output_root"] / "detection" / "r1", summary={"run_blockers": ["x:1"]})

    def report(run_dir: Path, out_dir: Path, **kw: Any) -> Any:
        calls.log.append("report")
        calls.args["report"] = (run_dir, out_dir)
        calls.args["report_kw"] = kw
        if fail == "report":
            raise RuntimeError("boom secret-value")
        return SimpleNamespace(
            out_dir=out_dir,
            stats={"findings": 4, "by_confidence": {"high": 1, "medium": 2, "low": 1}, "resources_with_findings": 2},
            run_fully_scanned=False,
        )

    return {"scan": scan, "detect": detect, "report": report}


def test_runs_three_steps_with_new_directories(tmp_path: Path) -> None:
    calls, messages = Calls(), []
    result = pl.run_pipeline(
        "https://www.x.gov.vn/vi", tmp_path, progress=messages.append, clock=clock, delay=2.0, **fakes(calls)
    )
    assert calls.log == ["scan", "detect", "report"]
    job = tmp_path.resolve() / "www.x.gov.vn_20261117T010203Z"
    assert result.job_dir == job and result.report_dir == job / "report"
    assert result.report_html == job / "report" / "report.html" and result.findings_json == job / "report" / "findings.json"
    url, out, kw = calls.args["scan"]
    assert out == job and kw["delay"] == 2.0
    collection, dkw = calls.args["detect"]
    assert collection == job / "collection_results.json" and dkw["base_dir"] == job and dkw["target"] == url
    assert dkw["storage_dir"] == job / "collected" and dkw["output_root"] == job / "detection"
    assert result.blockers == ("x:1",) and result.run_fully_scanned is False and len(messages) == 5


def test_ip_host_uses_internal_mode(tmp_path: Path) -> None:
    calls = Calls()
    pl.run_pipeline("http://127.0.0.1:8080/", tmp_path, clock=clock, **fakes(calls))
    _collection, dkw = calls.args["detect"]
    assert dkw["internal"] is True and "target" not in dkw
    calls = Calls()
    pl.run_pipeline("http://[::1]:8080/", tmp_path / "v6", clock=clock, **fakes(calls))
    assert calls.args["detect"][1]["internal"] is True


def test_summarize_has_counts_and_disclaimer(tmp_path: Path) -> None:
    result = pl.run_pipeline("https://www.x.gov.vn/", tmp_path, clock=clock, **fakes(Calls()))
    text = pl.summarize(result)
    assert "Phát hiện: 4 (cao 1, trung bình 2, thấp 1)" in text and "KHÔNG" in text and "x:1" in text
    assert "ứng viên" not in text and "chưa được xác minh" in text


def test_invalid_url_runs_nothing(tmp_path: Path) -> None:
    calls = Calls()
    with pytest.raises(pl.PipelineError):
        pl.run_pipeline("ftp://x", tmp_path, **fakes(calls))
    assert calls.log == [] and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("status", ["failed", "error", "missing"])
def test_robots_not_readable_still_scans_and_is_recorded(tmp_path: Path, status: str) -> None:
    calls, messages = Calls(), []
    pl.run_pipeline("https://www.x.gov.vn/", tmp_path, clock=clock, progress=messages.append, **fakes(calls, robots=status))
    assert calls.log == ["scan", "detect", "report"]
    assert any("robots.txt" in m for m in messages)
    cfg = calls.args["report_kw"]["scan_info"]["config"]
    assert cfg["robots_status"] == ("missing" if status == "missing" else "unreadable")


def test_robots_readable_adds_no_note_or_status(tmp_path: Path) -> None:
    calls, messages = Calls(), []
    pl.run_pipeline("https://www.x.gov.vn/", tmp_path, clock=clock, progress=messages.append, **fakes(calls))
    assert not any("robots.txt (" in m or "Không đọc được robots" in m for m in messages)
    assert "robots_status" not in calls.args["report_kw"]["scan_info"]["config"]


@pytest.mark.parametrize("step", ["scan", "detect", "report"])
def test_errors_are_safe_messages(tmp_path: Path, step: str) -> None:
    with pytest.raises(pl.PipelineError) as info:
        pl.run_pipeline("https://www.x.gov.vn/", tmp_path, clock=clock, **fakes(Calls(), fail=step))
    assert "RuntimeError" in str(info.value) and "secret-value" not in str(info.value)


def test_existing_job_directory_is_a_safe_error(tmp_path: Path) -> None:
    def scan(url: str, out: Path, **kw: Any) -> dict[str, Any]:
        raise FileExistsError("x")

    with pytest.raises(pl.PipelineError, match="đã tồn tại"):
        pl.run_pipeline("https://www.x.gov.vn/", tmp_path, clock=clock, **{**fakes(Calls()), "scan": scan})


# ------------------------------------------------------------------ chạy thật trên máy chủ HTTP cục bộ

SECRET = "AKIAZ7Q3M5N2P4R6T8VX"
PAGES = {
    "/": b'<html><body><h1>Home</h1><a href="/a.html">a</a><p>Lien he: an.nguyen@example.gov.vn</p></body></html>',
    "/a.html": f"<html><body><p>aws_access_key_id = {SECRET}</p></body></html>".encode(),
    "/robots.txt": b"User-agent: *\nDisallow:\n",
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = PAGES.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        kind = "text/plain" if self.path == "/robots.txt" else "text/html; charset=utf-8"
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - im lặng
        pass


def test_end_to_end_on_local_server(tmp_path: Path) -> None:
    server = HTTPServer(("127.0.0.1", 0), partial(Handler))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        result = pl.run_pipeline(url, tmp_path, max_pages=5, max_depth=1, delay=0.5, max_downloads=5)
    finally:
        server.shutdown()
        server.server_close()
    assert result.report_html.is_file() and result.findings_json.is_file()
    doc = json.loads(result.findings_json.read_text(encoding="utf-8"))
    rules = {f["rule_id"] for f in doc["findings"]}
    assert "email_address.address_standard" in rules and any(r.startswith("credentials_secrets.") for r in rules)
    for name in ("findings.json", "report.html"):
        assert SECRET not in (result.report_dir / name).read_text(encoding="utf-8")
    assert result.stats["findings"] == len(doc["findings"]) >= 2


def test_unlimited_flag_is_forwarded_only_when_set(tmp_path: Path) -> None:
    calls = Calls()
    pl.run_pipeline("https://www.x.gov.vn/vi", tmp_path, clock=clock, **fakes(calls))
    assert "unlimited" not in calls.args["scan"][2]
    calls = Calls()
    messages: list[str] = []
    pl.run_pipeline("https://www.x.gov.vn/vi", tmp_path / "b", clock=clock, unlimited=True, progress=messages.append, **fakes(calls))
    assert calls.args["scan"][2]["unlimited"] is True
    assert any("KHÔNG GIỚI HẠN" in m for m in messages)
