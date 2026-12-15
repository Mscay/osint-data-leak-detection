"""P36 – chuẩn hóa URL gốc (host và host/ là một) và ưu tiên tải tài liệu trong Collection."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

import pytest

from osint.collection import CollectionConfig, DataCollector
from osint.discovery import DiscoveryConfig, WebDiscovery

ORIGIN = "http://127.0.0.1:8000"


def collector(**overrides: Any) -> DataCollector:
    base = Path(tempfile.mkdtemp())
    values: dict[str, Any] = {
        "input_file": str(base / "d.json"),
        "output_file": str(base / "c.json"),
        "storage_dir": str(base / "s"),
        "allowed_hosts": ["127.0.0.1"],
        "allowed_ports": [8000],
        "allowed_schemes": ["http"],
    }
    values.update(overrides)
    return DataCollector(CollectionConfig(**values))


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("https://Example.GOV.vn", "https://example.gov.vn/"),
        ("https://example.gov.vn/", "https://example.gov.vn/"),
        ("http://example.vn:8080", "http://example.vn:8080/"),
        ("https://example.vn/a", "https://example.vn/a"),
        ("https://example.vn/a/", "https://example.vn/a/"),
        ("https://example.vn?x=1", "https://example.vn/?x=1"),
    ],
)
def test_root_path_is_normalized_in_both_modules(raw: str, expected: str) -> None:
    assert DataCollector.normalize_url(raw) == expected
    discovery = WebDiscovery(DiscoveryConfig(default_url=ORIGIN, allowed_hosts=["127.0.0.1"], allowed_ports=[8000]))
    assert discovery.normalize_url(raw) == expected


def discovered(urls: list[str]) -> dict[str, Any]:
    return {
        "target_url": ORIGIN + "/",
        "robots": {"status": "success"},
        "pages": [],
        "discovered_urls": [
            {"url": u, "source_url": ORIGIN + "/", "discovery_method": "html_link", "scope_status": "internal",
             "robots_status": "allowed", "crawl_status": "discovered", "depth": 1}
            for u in urls
        ],
    }


def test_same_page_with_and_without_slash_is_one_candidate() -> None:
    result = collector().select_candidates(discovered([ORIGIN, ORIGIN + "/", ORIGIN + "/a"]))
    assert [c["source_url"] for c in result] == [ORIGIN + "/", ORIGIN + "/a"]


URLS = [
    ORIGIN + "/",
    ORIGIN + "/tin-tuc",
    ORIGIN + "/files/bao-cao.PDF",
    ORIGIN + "/about",
    ORIGIN + "/data/danh-sach.xlsx",
    ORIGIN + "/pic/a.png",
    ORIGIN + "/x/notes.txt?v=1",
]


def test_default_keeps_discovery_order() -> None:
    result = collector().select_candidates(discovered(URLS))
    assert [c["source_url"] for c in result] == URLS


def test_prioritize_documents_puts_documents_first_and_is_stable() -> None:
    result = collector(prioritize_documents=True).select_candidates(discovered(URLS))
    order = [c["source_url"] for c in result]
    # tài liệu trước (đuôi so theo đường dẫn, không phân biệt hoa thường, bỏ query), giữ thứ tự gốc trong mỗi nhóm
    assert order[:3] == [URLS[2], URLS[4], URLS[6]]
    assert order[3:] == [URLS[0], URLS[1], URLS[3], URLS[5]]


def test_query_string_does_not_hide_extension_but_path_decides() -> None:
    result = collector(prioritize_documents=True).select_candidates(discovered([ORIGIN + "/a", ORIGIN + "/b.txt?x=1"]))
    assert [c["source_url"] for c in result][0] == ORIGIN + "/b.txt?x=1"


def test_prioritize_documents_must_be_bool() -> None:
    with pytest.raises(ValueError):
        collector(prioritize_documents="yes")
