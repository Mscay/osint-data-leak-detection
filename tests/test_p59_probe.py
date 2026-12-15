"""P59: dò đường dẫn nhạy cảm phổ biến (mặc định tắt, tuân thủ robots, chống soft-404, không theo chuyển hướng)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from osint import pipeline as pl, site_scan as ss
from osint.common_paths import STATIC_PATHS, build_probe_list, host_named_paths
from osint.discovery import DiscoveryConfig, WebDiscovery
from osint.report import html_report as hr

REAL = {
    "/.env": ("text/plain", b"DB_PASSWORD=fake-value\nAPP_KEY=fake\n"),
    "/.git/config": ("text/plain", b"[core]\n\trepositoryformatversion = 0\n"),
    "/backup.zip": ("application/zip", b"PK\x03\x04" + b"\x00" * 200000),
    "/phpinfo.php": ("text/html", b"<html><body><h1>phpinfo()</h1></body></html>"),
    "/backups/": ("text/html", b"<html><title>Index of /backups</title></html>"),
}
INDEX = b"<html><body><a href='/page2.html'>p2</a></body></html>"


def make_server(mode: str = "normal", robots: str | None = None, extra: dict | None = None):
    real = dict(REAL)
    real.update(extra or {})
    log: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def _send(self, status: int, ctype: str, body: bytes, headers: dict | None = None) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionError):
                pass

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            log.append(path)
            if path == "/robots.txt":
                if robots is None:
                    return self._send(404, "text/plain", b"no")
                return self._send(200, "text/plain", robots.encode())
            if path in ("/", "/index.html"):
                return self._send(200, "text/html", INDEX)
            if path == "/page2.html":
                return self._send(200, "text/html", b"<html>p2</html>")
            if mode == "redirect":
                return self._send(302, "text/html", b"", {"Location": "/login"})
            if path in real and mode != "none":
                ctype, body = real[path]
                return self._send(200, ctype, body)
            if mode == "soft404_html":
                return self._send(200, "text/html", b"<html><body>Trang khong ton tai</body></html>")
            if mode == "soft404_text":
                return self._send(200, "text/plain", b"Not found page")
            return self._send(404, "text/plain", b"nf")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, log


def run_discovery(server: Any, **kw: Any) -> tuple[dict[str, Any], WebDiscovery]:
    port = server.server_address[1]
    values = dict(
        default_url=f"http://127.0.0.1:{port}/", allowed_hosts=["127.0.0.1"], allowed_ports=[port],
        max_requests=1000, max_urls=1000, request_delay_seconds=0, allow_unknown_robots=True,
        probe_disallowed_paths=[], probe_common_paths=True,
    )
    values.update(kw)
    discovery = WebDiscovery(DiscoveryConfig(**values))
    return discovery.run(f"http://127.0.0.1:{port}/"), discovery


@pytest.fixture()
def serve():
    servers: list[Any] = []

    def start(*args: Any, **kwargs: Any):
        server, log = make_server(*args, **kwargs)
        servers.append(server)
        return server, log

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def probe_hits(result: dict[str, Any]) -> set[str]:
    return {
        item["url"].split("127.0.0.1:", 1)[1].split("/", 1)[1].join(["/", ""])
        for item in result["discovered_urls"]
        if item["discovery_method"] == "common_path_probe"
    }


def test_probe_finds_unlinked_files(serve) -> None:
    server, log = serve("normal")
    result, _ = run_discovery(server)
    assert probe_hits(result) == {"/.env", "/.git/config", "/backup.zip", "/phpinfo.php", "/backups/"}
    summary = result["summary"]["common_path_probe"]
    assert summary["hits"] == 5 and summary["paths_tried"] > 60 and summary["soft_404_groups"] == 0
    hit = next(i for i in result["discovered_urls"] if i["url"].endswith("/.env"))
    assert hit["scope_status"] == "internal" and hit["crawl_status"] == "discovered" and hit["http_status_code"] == 200


def test_probe_is_off_by_default(serve) -> None:
    server, log = serve("normal")
    result, _ = run_discovery(server, probe_common_paths=False)
    assert "/.env" not in log and "/backup.zip" not in log and not any("osint-probe" in p for p in log)
    assert "common_path_probe" not in result["summary"]
    assert not probe_hits(result)
    assert DiscoveryConfig().probe_common_paths is False


def test_soft_404_html_is_not_reported(serve) -> None:
    server, _ = serve("soft404_html", extra={})
    result, _ = run_discovery(server)
    # máy chủ trả 200 HTML cho mọi đường dẫn lạ: chỉ các mục có chữ ký đúng (file thật) mới được tính
    assert probe_hits(result) <= {"/.env", "/.git/config", "/backup.zip", "/phpinfo.php", "/backups/"}
    server2, _ = serve("soft404_html", extra={})
    # nếu không có tệp thật nào: không có kết quả nào
    s = make_server("none")[0]
    try:
        result2, _ = run_discovery(s)
    finally:
        s.shutdown()
        s.server_close()
    assert result2["summary"]["common_path_probe"]["hits"] == 0


def test_soft_404_text_matches_baseline(serve) -> None:
    server, _ = serve("soft404_text", extra={"/.env": ("text/plain", b"DB_PASSWORD=x\n")})
    result, _ = run_discovery(server)
    hits = probe_hits(result)
    assert "/.env" in hits
    summary = result["summary"]["common_path_probe"]
    assert summary["soft_404_groups"] >= 1
    assert summary["rejected"].get("soft_404", 0) > 20
    assert "/error.log" not in hits and "/db.sql" not in hits


def test_redirects_are_not_followed_or_reported(serve) -> None:
    server, log = serve("redirect")
    result, _ = run_discovery(server)
    assert result["summary"]["common_path_probe"]["hits"] == 0
    assert "/login" not in log


def test_robots_disallowed_paths_are_not_requested(serve) -> None:
    server, log = serve("normal", robots="User-agent: *\nDisallow: /.env\nDisallow: /.git/\n")
    result, _ = run_discovery(server)
    assert "/.env" not in log and "/.git/config" not in log
    summary = result["summary"]["common_path_probe"]
    assert summary["skipped_robots"] >= 2
    assert probe_hits(result) == {"/backup.zip", "/phpinfo.php", "/backups/"}


def test_already_discovered_url_is_not_reprobed(serve) -> None:
    server, log = serve("normal")
    port = server.server_address[1]
    d = WebDiscovery(DiscoveryConfig(
        default_url=f"http://127.0.0.1:{port}/", allowed_hosts=["127.0.0.1"], allowed_ports=[port], request_delay_seconds=0,
        allow_unknown_robots=True, probe_disallowed_paths=[], probe_common_paths=True,
    ))
    orig = d.fetch_url

    def with_link(url: str):
        page = orig(url)
        if url.rstrip("/").endswith(str(port)):
            page["links_found"] = list(page.get("links_found", [])) + [f"http://127.0.0.1:{port}/backup.zip"]
        return page

    d.fetch_url = with_link  # type: ignore[assignment]
    result = d.run(f"http://127.0.0.1:{port}/")
    methods = {i["url"].rsplit("/", 1)[-1]: i["discovery_method"] for i in result["discovered_urls"] if i["url"].endswith("backup.zip")}
    assert methods == {"backup.zip": "html_link"}
    assert result["summary"]["common_path_probe"]["hits"] == 4  # 5 tệp thật - backup.zip đã có


def test_stop_before_probe_sends_no_probe_requests(serve) -> None:
    server, log = serve("normal")
    port = server.server_address[1]
    d = WebDiscovery(DiscoveryConfig(
        default_url=f"http://127.0.0.1:{port}/", allowed_hosts=["127.0.0.1"], allowed_ports=[port], request_delay_seconds=0,
        allow_unknown_robots=True, probe_disallowed_paths=[], probe_common_paths=True,
    ))
    d.should_stop = lambda: True
    result = d.run(f"http://127.0.0.1:{port}/")
    assert not any("osint-probe" in p or p == "/.env" for p in log)
    assert result["summary"]["common_path_probe"] == {"enabled": True, "skipped": "stopped"}


def test_only_first_4kb_of_a_large_file_is_read(serve) -> None:
    server, _ = serve("normal")
    port = server.server_address[1]
    d = WebDiscovery(DiscoveryConfig(
        default_url=f"http://127.0.0.1:{port}/", allowed_hosts=["127.0.0.1"], allowed_ports=[port], request_delay_seconds=0,
        allow_unknown_robots=True, probe_disallowed_paths=[], probe_common_paths=True,
    ))
    reply = d._probe_get(f"http://127.0.0.1:{port}/backup.zip")
    assert reply is not None and reply["status"] == 200 and len(reply["head"]) <= 4096 and reply["head"].startswith(b"PK")
    assert reply["content_length"] == str(200004)


def test_connection_failures_abort_probe() -> None:
    d = WebDiscovery(DiscoveryConfig(request_delay_seconds=0, probe_common_paths=True, probe_disallowed_paths=[]))
    d._probe_get = lambda url: None  # type: ignore[assignment]
    d.robots_url = None
    d.robot_state = "missing"
    d.probe_info = {}
    d._probe_common_paths("http://127.0.0.1:8000/")
    assert d.probe_info["aborted"] == "connection_failures" and d.probe_info["paths_tried"] <= 9 and d.probe_info["hits"] == 0


@pytest.mark.parametrize(
    "kind,sig,status,ctype,head,expected",
    [
        ("text", b"=", 200, "text/plain", b"A=1\n", (True, "ok")),
        ("text", b"=", 404, "text/plain", b"A=1\n", (False, "status")),
        ("text", b"=", 200, "text/html", b"<html>nf</html>", (False, "html_for_non_html")),
        ("text", None, 200, "text/plain", b"<!DOCTYPE html><html>", (False, "html_for_non_html")),
        ("text", b"=", 200, "text/plain", b"no equals here", (False, "signature")),
        ("text", None, 200, "text/plain", b"", (False, "empty")),
        ("binary", b"PK", 200, "application/zip", b"PK\x03\x04", (True, "ok")),
        ("binary", b"PK", 200, "application/octet-stream", b"<?xml", (False, "signature")),
        ("html", b"Index of", 200, "text/html", b"<title>Index of /x</title>", (True, "ok")),
        ("html", b"Index of", 200, "text/html", b"<html>home</html>", (False, "signature")),
    ],
)
def test_judge_probe_table(kind, sig, status, ctype, head, expected) -> None:
    reply = {"status": status, "content_type": ctype, "head": head, "content_length": str(len(head))}
    assert WebDiscovery.judge_probe(kind, sig, reply, None) == expected


def test_judge_probe_rejects_baseline_copy() -> None:
    reply = {"status": 200, "content_type": "text/plain", "head": b"Not found page", "content_length": "14"}
    assert WebDiscovery.judge_probe("text", None, reply, dict(reply)) == (False, "soft_404")
    other = dict(reply, head=b"Real content!!", content_length="14")
    assert WebDiscovery.judge_probe("text", None, other, dict(reply)) == (True, "ok")  # cùng độ dài nhưng nội dung khác hẳn
    template = b"<p>Khong tim thay trang: %s</p>" + b"x" * 400
    echo_a = dict(reply, head=template % b"/osint-probe-abc123", content_type="text/plain")
    echo_b = dict(reply, head=template % b"/db.sql", content_type="text/plain")
    assert WebDiscovery.judge_probe("text", None, echo_b, echo_a) == (False, "soft_404")  # chỉ khác đường dẫn được in lại
    different = dict(reply, head=b"Real content here, longer", content_length="26")
    assert WebDiscovery.judge_probe("text", None, different, dict(reply)) == (True, "ok")


def test_probe_list_contents() -> None:
    paths = [p for p, _, _ in build_probe_list("www.tinhb.gov.vn")]
    assert len(paths) == len(set(paths)) and 60 <= len(paths) <= 100
    for needed in ("/.env", "/.git/config", "/backup.zip", "/tinhb.gov.vn.zip", "/tinhb.zip", "/backups/"):
        assert needed in paths
    assert host_named_paths("127.0.0.1") == [] and host_named_paths("") == [] and host_named_paths("::1") == []
    assert all(p.startswith("/") and kind in {"text", "binary", "html"} for p, kind, _ in STATIC_PATHS)


def test_config_validation_and_site_scan_flag(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        DiscoveryConfig(probe_common_paths="yes")  # type: ignore[arg-type]
    d, _ = ss.build_configs("https://www.example.gov.vn/vi", tmp_path / "o")
    assert d.probe_common_paths is False
    d, _ = ss.build_configs("https://www.example.gov.vn/vi", tmp_path / "o", probe_common_paths=True)
    assert d.probe_common_paths is True
    d, _ = ss.build_configs("https://www.example.gov.vn/vi", tmp_path / "o", unlimited=True, probe_common_paths=True)
    assert d.probe_common_paths is True and d.extract_resources is True
    with pytest.raises(ss.ScanInputError):
        ss.build_configs("https://www.example.gov.vn/vi", tmp_path / "o", probe_common_paths=1)  # type: ignore[arg-type]


def test_scan_info_and_report_rows() -> None:
    summary = {
        "robots": {"status": "success"},
        "discovery": {"urls_discovered": 10, "internal_urls": 10, "common_path_probe": {
            "enabled": True, "paths_in_list": 80, "paths_tried": 78, "hits": 2, "skipped_robots": 2,
            "soft_404_groups": 1, "requests": 85, "aborted": None, "rejected": {"signature": 3}}},
        "collection": {},
    }
    on = pl.build_scan_info("https://x.gov.vn/", summary, unlimited=False, max_pages=10, max_depth=2, delay=1.0, max_downloads=5, probe_common_paths=True)
    assert on["config"]["probe_common_paths"] is True and on["result"]["common_path_probe"]["hits"] == 2
    assert "rejected" not in on["result"]["common_path_probe"]
    rows = dict(hr.scan_rows(on))
    text = rows["Dò đường dẫn nhạy cảm phổ biến"]
    assert "78" in text and "2 truy cập được" in text and "robots.txt" in text
    off = pl.build_scan_info("https://x.gov.vn/", summary, unlimited=False, max_pages=10, max_depth=2, delay=1.0, max_downloads=5)
    assert "probe_common_paths" not in off["config"] and "common_path_probe" not in off["result"]
    assert "Dò đường dẫn nhạy cảm phổ biến" not in dict(hr.scan_rows(off))


def test_run_pipeline_passes_flag_only_when_enabled(tmp_path: Path) -> None:
    seen: list[dict[str, Any]] = []

    def fake_scan(url: str, out: Path, **kw: Any) -> dict[str, Any]:
        seen.append(kw)
        raise pl.PipelineError("stop here")

    for flag in (False, True):
        with pytest.raises(pl.PipelineError):
            pl.run_pipeline("https://www.example.gov.vn/vi", tmp_path / str(flag), scan=fake_scan, probe_common_paths=flag)
    assert "probe_common_paths" not in seen[0] and seen[1]["probe_common_paths"] is True


def test_gui_has_probe_checkbox_default_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    root.withdraw()
    try:
        from osint import gui

        started: list[Any] = []

        class FakeThread:
            def __init__(self, *a: Any, **k: Any) -> None:
                started.append(k.get("args"))

            def start(self) -> None:
                pass

        monkeypatch.setattr(gui.threading, "Thread", FakeThread)
        asked: list[Any] = []
        monkeypatch.setattr(gui.messagebox, "askyesno", lambda *a, **k: (asked.append(a), True)[1])
        app = gui.App(root, tmp_path)
        app.url.set("https://www.example.gov.vn/vi")
        assert app.probe_paths.get() is False
        app.on_start()
        assert "probe_common_paths" not in started[0][1] and not asked
        app.busy = False
        app.probe_paths.set(True)
        app.on_start()
        assert started[1][1]["probe_common_paths"] is True and asked and "chủ động" in asked[0][1]
    finally:
        for child in root.winfo_children():
            child.destroy()
        root.destroy()
