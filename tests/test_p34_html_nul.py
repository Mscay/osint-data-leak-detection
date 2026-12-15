"""P34: a few stray NUL characters in HTML text are removed (with a warning); real binary stays rejected."""

from __future__ import annotations

from pathlib import Path

import pytest

from osint.processing.parsers import HTMLParser
from osint.processing.parsers.decoder import MAX_HTML_NUL_RATIO, Decoder, DecodingError

from osint.processing.models import CollectionInput, RawExtraction

RESOURCE_ID = "2f1c1d57-3c22-4efb-8ec2-4e51b063c095"


def _parse(tmp_path: Path, content: bytes) -> RawExtraction:
    path = tmp_path / "page.html"
    path.write_bytes(content)
    size = path.stat().st_size
    resource = CollectionInput(
        source_url="https://example.test/page",
        final_url="https://example.test/page",
        discovered_from="https://example.test/",
        discovery_method="html_link",
        discovery_input="discovery.json",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name=path.name,
        storage_path=str(path),
        content_type="text/html",
        resource_type="html",
        file_size=size,
        http_status=200,
        content_length=size,
        collection_status="success",
        validation_errors=[],
        storage_path_status="accessible",
        eligible_for_processing=True,
        ineligibility_reasons=[],
        raw_record={"source_url": "https://example.test/page"},
    )
    return HTMLParser().parse(resource, resource_id=RESOURCE_ID)


def _page(body: str) -> bytes:
    return f"<!DOCTYPE html><html><head><title>t</title></head><body>{body}</body></html>".encode("utf-8")


def test_stray_nul_is_removed_and_reported(tmp_path: Path) -> None:
    html = _page("<p>tư\x00\x00ởng Campuchia</p>" + "<p>bình thường</p>" * 500)
    result = _parse(tmp_path, html)
    assert result.extraction_status == "success"
    text = result.documents[0].text or ""
    assert "tưởng Campuchia" in text and "\x00" not in text
    (warning,) = [e for e in result.errors if e.error_code == "HTML_NUL_CHARACTERS_REMOVED"]
    assert warning.severity == "warning" and "2 NUL" in warning.message


def test_clean_page_has_no_nul_warning(tmp_path: Path) -> None:
    result = _parse(tmp_path, _page("<p>sạch</p>"))
    assert not [e for e in result.errors if e.error_code == "HTML_NUL_CHARACTERS_REMOVED"]


def test_many_nul_is_still_rejected(tmp_path: Path) -> None:
    body = ("a" * 100 + "\x00") * 20  # ~1% NUL
    result = _parse(tmp_path, _page(f"<p>{body}</p>"))
    assert result.extraction_status == "failed"
    assert any(e.error_code == "HTML_INVALID_FORMAT" for e in result.errors)


def test_utf16_without_bom_is_not_mistaken_for_text(tmp_path: Path) -> None:
    result = _parse(tmp_path, _page("<p>hello</p>").decode("ascii").encode("utf-16-le"))
    assert result.extraction_status == "failed"


def test_ratio_boundary() -> None:
    n = 1000
    ok = ("a" * (n - 1) + "\x00").encode()
    decoded = Decoder.decode(ok, format_hint="html")
    assert decoded.nul_removed == 1 and "\x00" not in decoded.text and MAX_HTML_NUL_RATIO >= 1 / n
    over = ("a" * 998 + "\x00\x00").encode()
    with pytest.raises(DecodingError):
        Decoder.decode(over, format_hint="html")


def test_non_html_decoding_is_unchanged() -> None:
    with pytest.raises(DecodingError) as info:
        Decoder.decode(("abc" * 1000 + "\x00").encode())
    assert info.value.code == "binary_content"
    with pytest.raises(DecodingError):
        Decoder.decode(b"abc\x00def", format_hint=None)


def test_binary_signature_still_rejected_for_html(tmp_path: Path) -> None:
    result = _parse(tmp_path, b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n")
    assert result.extraction_status == "failed"
    assert any(e.error_code == "HTML_INVALID_FORMAT" for e in result.errors)


def test_version_exposed() -> None:
    assert HTMLParser().version == "1.2.0"
