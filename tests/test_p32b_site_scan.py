"""P32 – osint.site_scan: cấu hình thận trọng và chạy Discovery + Collection trên một website."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from osint import site_scan as ss

URL = "https://www.example.gov.vn/vi"


def test_parse_site_derives_scheme_host_port() -> None:
    assert ss.parse_site(URL) == ("https", "www.example.gov.vn", 443)
    assert ss.parse_site("http://Example.GOV.vn:8080/x") == ("http", "example.gov.vn", 8080)
    assert ss.parse_site("http://example.vn/") == ("http", "example.vn", 80)


@pytest.mark.parametrize("bad", ["", "ftp://x.vn", "https:///path", "example.vn", "https://u:p@x.vn/", None, 5])
def test_parse_site_rejects_bad_urls(bad: Any) -> None:
    with pytest.raises(ss.ScanInputError):
        ss.parse_site(bad)


def test_build_configs_are_strict_and_scoped(tmp_path: Path) -> None:
    discovery, collection = ss.build_configs(URL, tmp_path / "out")
    assert discovery.allowed_hosts == ["www.example.gov.vn"] and discovery.allowed_ports == [443]
    assert discovery.allowed_schemes == ["https"]
    assert discovery.verify_disallowed_access is True and discovery.probe_disallowed_paths == []
    assert discovery.allow_unknown_robots is True
    assert discovery.max_pages == ss.DEFAULT_MAX_PAGES and discovery.max_depth == ss.DEFAULT_MAX_DEPTH
    assert discovery.request_delay_seconds >= 1.0
    assert collection.skip_robots_disallowed is True and collection.allow_unknown_robots is True
    assert collection.allowed_hosts == ["www.example.gov.vn"] and collection.allowed_ports == [443]
    assert collection.max_downloads == ss.DEFAULT_MAX_DOWNLOADS
    assert collection.prioritize_documents is True
    assert collection.request_delay_seconds == discovery.request_delay_seconds
    assert Path(collection.input_file) == tmp_path / "out" / "discovery_results.json"
    assert Path(collection.output_file) == tmp_path / "out" / "collection_results.json"
    assert Path(collection.storage_dir) == tmp_path / "out" / "collected"


def test_other_subdomains_are_out_of_scope(tmp_path: Path) -> None:
    discovery, _ = ss.build_configs(URL, tmp_path / "o")
    from osint.discovery import WebDiscovery

    scanner = WebDiscovery(discovery)
    assert scanner.is_allowed_origin("https://www.example.gov.vn/a")
    assert not scanner.is_allowed_origin("https://quantri.example.gov.vn/")
    assert not scanner.is_allowed_origin("http://www.example.gov.vn/a")


@pytest.mark.parametrize(
    "kwargs",
    [{"max_pages": 0}, {"max_pages": True}, {"max_depth": -1}, {"delay": 0.1}, {"delay": True}, {"max_downloads": 0}],
)
def test_build_configs_rejects_bad_limits(kwargs: dict[str, Any], tmp_path: Path) -> None:
    with pytest.raises(ss.ScanInputError):
        ss.build_configs(URL, tmp_path / "o", **kwargs)


class FakeDiscovery:
    def __init__(self, config: Any) -> None:
        self.config = config

    def run(self, url: str) -> dict[str, Any]:
        return {"target_url": url, "robots": {"status": "success"}, "summary": {"pages_fetched": 1}, "discovered_urls": []}


class FakeCollector:
    def __init__(self, config: Any) -> None:
        self.config = config

    def run(self, discovery_path: Path, output_path: Path) -> dict[str, Any]:
        assert Path(discovery_path).is_file()
        result = {"summary": {"succeeded": 0}, "resources": []}
        Path(output_path).write_text(json.dumps(result), encoding="utf-8")
        return result


def test_run_scan_writes_into_out_root_only(tmp_path: Path) -> None:
    out = tmp_path / "out"
    summary = ss.run_scan(URL, out, discovery_factory=FakeDiscovery, collector_factory=FakeCollector)
    assert sorted(p.name for p in out.iterdir()) == ["collection_results.json", "discovery_results.json"]
    assert summary["discovery"] == {"pages_fetched": 1} and summary["collection"] == {"succeeded": 0}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out"]


def test_run_scan_refuses_existing_out_root(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(FileExistsError):
        ss.run_scan(URL, out, discovery_factory=FakeDiscovery, collector_factory=FakeCollector)
    assert list(out.iterdir()) == []


def test_run_scan_bad_input_creates_nothing(tmp_path: Path) -> None:
    with pytest.raises(ss.ScanInputError):
        ss.run_scan("ftp://x", tmp_path / "out", discovery_factory=FakeDiscovery, collector_factory=FakeCollector)
    assert not (tmp_path / "out").exists()


def test_main_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert ss.main(["--url", "ftp://x", "--out-root", str(tmp_path / "a")]) == 2
    existing = tmp_path / "b"
    existing.mkdir()
    assert ss.main(["--url", URL, "--out-root", str(existing)]) == 2
    assert "LỖI" in capsys.readouterr().err


def test_unlimited_mode_raises_ceilings_but_keeps_safety(tmp_path: Path) -> None:
    discovery, collection = ss.build_configs(URL, tmp_path / "u", max_pages=1, max_downloads=1, unlimited=True)
    assert discovery.max_pages == ss.UNLIMITED_MAX_PAGES and discovery.max_depth == ss.UNLIMITED_MAX_DEPTH
    assert discovery.max_urls == ss.UNLIMITED_MAX_URLS and discovery.max_requests == ss.UNLIMITED_MAX_REQUESTS
    assert collection.max_downloads == ss.UNLIMITED_MAX_DOWNLOADS
    assert collection.max_total_size_bytes == ss.UNLIMITED_TOTAL_BYTES
    assert collection.max_file_size_bytes == ss.MAX_FILE_BYTES
    assert discovery.allowed_hosts == ["www.example.gov.vn"] and discovery.verify_disallowed_access is True
    assert discovery.probe_disallowed_paths == [] and discovery.allow_unknown_robots is True
    assert collection.skip_robots_disallowed is True and collection.prioritize_documents is True
    assert discovery.request_delay_seconds >= 0.5


def test_unlimited_mode_still_enforces_delay_floor_and_type(tmp_path: Path) -> None:
    with pytest.raises(ss.ScanInputError):
        ss.build_configs(URL, tmp_path / "u", delay=0.1, unlimited=True)
    with pytest.raises(ss.ScanInputError):
        ss.build_configs(URL, tmp_path / "u", unlimited="yes")  # type: ignore[arg-type]


def test_default_mode_is_unchanged(tmp_path: Path) -> None:
    discovery, collection = ss.build_configs(URL, tmp_path / "d")
    assert discovery.max_urls == ss.MAX_URLS and discovery.max_requests == ss.MAX_REQUESTS
    assert collection.max_total_size_bytes == ss.MAX_TOTAL_BYTES
