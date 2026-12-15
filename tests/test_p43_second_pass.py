"""P43 – Lượt 2: tìm thêm theo yêu cầu riêng trên dữ liệu đã thu thập, không tải lại từ web."""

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

FIXED = datetime(2026, 11, 20, 1, 2, 3, tzinfo=timezone.utc)


def make_job(root: Path, name: str = "site_20261120T000000Z", *, target: str | None = "https://www.example.gov.vn/") -> Path:
    job = root / name
    (job / "collected").mkdir(parents=True)
    (job / "collection_results.json").write_text("{}", encoding="utf-8")
    if target:
        (job / "discovery_results.json").write_text(json.dumps({"target_url": target}), encoding="utf-8")
    return job


def fakes(calls: list[dict[str, Any]]) -> dict[str, Any]:
    def detect(collection: Path, **kw: Any) -> Any:
        calls.append({"collection": collection, **kw})
        return SimpleNamespace(run_dir=kw["output_root"] / "run1", summary={"run_blockers": ["x"]})

    def report(run_dir: Path, out_dir: Path, **kw: Any) -> Any:
        calls.append({"report_info": kw.get("scan_info")})
        return SimpleNamespace(out_dir=out_dir, stats={"findings": 2}, run_fully_scanned=True)

    return {"detect": detect, "report": report, "clock": lambda: FIXED}


def test_list_jobs_only_dirs_with_collected_data_newest_first(tmp_path: Path) -> None:
    make_job(tmp_path, "a_20261101T000000Z")
    make_job(tmp_path, "b_20261119T000000Z")
    (tmp_path / "empty").mkdir()
    (tmp_path / "half").mkdir()
    (tmp_path / "half" / "collection_results.json").write_text("{}", encoding="utf-8")
    assert [p.name for p in pl.list_jobs(tmp_path)] == ["b_20261119T000000Z", "a_20261101T000000Z"]
    assert pl.list_jobs(tmp_path / "missing") == []


def test_parse_focus_lines_skips_blank() -> None:
    assert pl.parse_focus_lines("name: An\n\n  extension: .bak \n") == ["name: An", "extension: .bak"]
    assert pl.parse_focus_lines("") == []


def test_second_pass_runs_detection_on_existing_data_into_new_dir(tmp_path: Path) -> None:
    job = make_job(tmp_path)
    calls: list[dict[str, Any]] = []
    msgs: list[str] = []
    result = pl.run_second_pass(job, ["name: Nguyễn Văn An", "  "], progress=msgs.append, **fakes(calls))
    det = calls[0]
    assert det["collection"] == job.resolve() / "collection_results.json"
    assert det["storage_dir"] == job.resolve() / "collected" and det["target"] == "https://www.example.gov.vn/"
    assert det["focus_lines"] == ["name: Nguyễn Văn An"]
    assert result.job_dir == job.resolve() / "pass2_20261120T010203Z" and result.job_dir.is_dir()
    assert det["output_root"] == result.job_dir / "detection" and result.report_dir == result.job_dir / "report"
    info = calls[1]["report_info"]
    assert info["second_pass"] == {"focus_lines": ["name: Nguyễn Văn An"], "source_job": job.name, "from_store": False}
    assert result.blockers == ("x",) and result.stats == {"findings": 2}
    assert any("không tải lại" in m for m in msgs)


def test_second_pass_reuses_previous_scan_config(tmp_path: Path) -> None:
    job = make_job(tmp_path)
    (job / "report").mkdir()
    prev = {"scan": {"config": {"url": "https://www.example.gov.vn/", "max_pages": 40}, "result": {"pages_fetched": 7}}}
    (job / "report" / "findings.json").write_text(json.dumps(prev), encoding="utf-8")
    calls: list[dict[str, Any]] = []
    pl.run_second_pass(job, ["extension: .bak"], **fakes(calls))
    info = calls[1]["report_info"]
    assert info["config"]["max_pages"] == 40 and info["result"]["pages_fetched"] == 7


def test_second_pass_target_falls_back_to_previous_report(tmp_path: Path) -> None:
    job = make_job(tmp_path, target=None)
    (job / "report").mkdir()
    (job / "report" / "findings.json").write_text(
        json.dumps({"scan": {"config": {"url": "https://x.gov.vn/"}}}), encoding="utf-8"
    )
    calls: list[dict[str, Any]] = []
    pl.run_second_pass(job, ["name: An Binh"], **fakes(calls))
    assert calls[0]["target"] == "https://x.gov.vn/"


@pytest.mark.parametrize(
    ("lines", "setup", "message"),
    [
        ([], {}, "Chưa nhập"),
        (["name: a"] * 21, {}, "Quá nhiều"),
        (["name: a"], {"target": None}, "Không xác định"),
        (["name: a"], {"target": "http://127.0.0.1:8000/"}, "địa chỉ IP"),
    ],
)
def test_second_pass_input_errors(tmp_path: Path, lines: list[str], setup: dict[str, Any], message: str) -> None:
    job = make_job(tmp_path, **setup)
    with pytest.raises(pl.PipelineError, match=message):
        pl.run_second_pass(job, lines, **fakes([]))
    assert not list(job.glob("pass2_*"))


def test_second_pass_requires_collected_data(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(pl.PipelineError, match="dữ liệu thu thập"):
        pl.run_second_pass(tmp_path / "empty", ["name: a"], **fakes([]))


def test_second_pass_invalid_focus_is_a_safe_error(tmp_path: Path) -> None:
    job = make_job(tmp_path)

    def detect(collection: Path, **kw: Any) -> Any:
        raise ValueError("unknown focus kind 'foo'")

    with pytest.raises(pl.PipelineError, match="Yêu cầu riêng không hợp lệ"):
        pl.run_second_pass(job, ["foo: bar"], detect=detect, clock=lambda: FIXED)


def test_second_pass_unexpected_errors_do_not_leak_details(tmp_path: Path) -> None:
    job = make_job(tmp_path)

    def detect(collection: Path, **kw: Any) -> Any:
        raise RuntimeError("secret detail")

    with pytest.raises(pl.PipelineError) as err:
        pl.run_second_pass(job, ["name: An Binh"], detect=detect, clock=lambda: FIXED)
    assert "secret detail" not in str(err.value) and "RuntimeError" in str(err.value)


# ---------------------------------------------------------------- end-to-end với máy chủ cục bộ

NAME = "Nguyễn Văn Lộc"
SITE = {
    "/": b'<html><body><a href="/a.html">a</a> <a href="/notes.txt">n</a></body></html>',
    "/a.html": f"<html><body><p>Cán bộ phụ trách: {NAME}</p></body></html>".encode(),
    "/notes.txt": f"Người nhận hồ sơ: {NAME}\n".encode(),
    "/robots.txt": b"User-agent: *\nDisallow:\n",
}
HITS: list[str] = []


class SiteHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        HITS.append(self.path)
        body = SITE.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        kind = "text/plain; charset=utf-8" if self.path.endswith(".txt") else "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass


def test_end_to_end_second_pass_finds_name_without_new_requests(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    HITS.clear()
    server = HTTPServer(("127.0.0.1", 0), partial(SiteHandler))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        first = pl.run_pipeline(url, tmp_path, delay=0.5)
        hits_after_first = len(HITS)
        assert hits_after_first > 0
        first_bytes = first.findings_json.read_bytes()
        before = json.loads(first_bytes.decode("utf-8"))
        assert not any(".focus_" in f["rule_id"] for f in before["findings"])
        # Trang dùng IP nên chế độ lượt 2 chỉ chạy với tên miền; giả lập tên miền cho dữ liệu đã thu thập.
        monkeypatch.setattr(pl, "_job_target", lambda job: "https://www.example.gov.vn/")
        second = pl.run_second_pass(first.job_dir, [f"name: {NAME}"])
    finally:
        server.shutdown()
        server.server_close()
    assert len(HITS) == hits_after_first  # lượt 2 không gửi thêm yêu cầu nào
    doc = json.loads(second.findings_json.read_text(encoding="utf-8"))
    focus = [f for f in doc["findings"] if ".focus_name_" in f["rule_id"]]
    assert focus and focus[0]["resources"]
    assert doc["scan"]["second_pass"]["focus_lines"] == [f"name: {NAME}"]
    page = second.report_html.read_text(encoding="utf-8")
    assert "Lượt 2" in page and "Yêu cầu riêng" in page and NAME in page
    assert second.job_dir.parent == first.job_dir and second.job_dir.name.startswith("pass2_")
    assert first.findings_json.read_bytes() == first_bytes  # lần quét cũ không bị sửa
