from __future__ import annotations

from pathlib import Path

import osint.processing.parsers.text_base as text_base
import pytest
from osint.processing.models import CollectionInput
from osint.processing.parsers import ParserRegistry, TXTParser


RESOURCE_ID = "c6090dd0-d0b4-46db-9f8c-fecfcd7caf20"
TXT_MIME_TYPE = "text/plain"


def _resource(
    path: Path,
    *,
    resource_type: str = "txt",
    content_type: str = TXT_MIME_TYPE,
) -> CollectionInput:
    return CollectionInput(
        source_url="https://example.test/notes.txt",
        final_url="https://example.test/notes.txt",
        discovered_from=None,
        discovery_method="seed",
        discovery_input="seed",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name=path.name,
        storage_path=str(path),
        content_type=content_type,
        resource_type=resource_type,
        file_size=path.stat().st_size,
        http_status=200,
        content_length=path.stat().st_size,
        collection_status="success",
        validation_errors=[],
        storage_path_status="accessible",
        eligible_for_processing=True,
        ineligibility_reasons=[],
        raw_record={},
    )


def _parse(
    path: Path,
    *,
    resource_type: str = "txt",
    content_type: str = TXT_MIME_TYPE,
):
    return TXTParser(base_dir=path.parent).parse(
        _resource(
            path,
            resource_type=resource_type,
            content_type=content_type,
        ),
        resource_id=RESOURCE_ID,
    )


def test_txt_preserves_single_and_multiple_lines_exactly(tmp_path):
    path = tmp_path / "lines.txt"
    content = " First line  \r\nsecond\tline\n\nlast line"
    path.write_text(content, encoding="utf-8", newline="")

    result = _parse(path)
    document = result.documents[0]

    assert result.extraction_status == "success"
    assert document.text == content
    assert len(document.blocks) == 4
    assert [
        document.text[block["start"]:block["end"]]
        for block in document.blocks
    ] == [" First line  \r\n", "second\tline\n", "\n", "last line"]


def test_txt_preserves_vietnamese_unicode_and_special_characters(tmp_path):
    path = tmp_path / "unicode.txt"
    content = "Tiếng Việt: đậm, rõ — © #1\n"
    path.write_text(content, encoding="utf-8", newline="")

    result = _parse(path)

    assert result.documents[0].text == content
    assert result.extraction_status == "success"


def test_txt_empty_and_whitespace_only_files_are_successful(tmp_path):
    empty_path = tmp_path / "empty.txt"
    empty_path.write_bytes(b"")
    whitespace_path = tmp_path / "whitespace.txt"
    whitespace_path.write_text(" \t\r\n", encoding="utf-8", newline="")

    empty = _parse(empty_path)
    whitespace = _parse(whitespace_path)

    assert empty.extraction_status == "success"
    assert empty.documents[0].text == ""
    assert empty.documents[0].blocks == []
    assert whitespace.extraction_status == "success"
    assert whitespace.documents[0].text == " \t\r\n"


def test_txt_accepts_large_content_within_resource_limit(tmp_path):
    path = tmp_path / "large.txt"
    content = "line\n" * 100_000
    path.write_text(content, encoding="utf-8", newline="")

    result = _parse(path)

    assert result.extraction_status == "success"
    assert result.documents[0].text == content
    assert len(result.documents[0].blocks) == 100_000


def test_txt_reports_invalid_utf8_without_replacement(tmp_path):
    path = tmp_path / "invalid.txt"
    path.write_bytes(b"before\xffafter")

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "TXT_INVALID_ENCODING"
    assert result.documents == []


def test_txt_decodes_explicit_charset_and_preserves_original_bytes(tmp_path):
    path = tmp_path / "windows-1252.txt"
    original = "café".encode("windows-1252")
    path.write_bytes(original)

    result = _parse(
        path,
        content_type="text/plain; charset=windows-1252",
    )

    assert result.extraction_status == "success"
    assert result.documents[0].text == "café"
    assert result.metadata["txt"] == {
        "encoding": "cp1252",
        "encoding_source": "http_charset",
    }
    assert path.read_bytes() == original


def test_txt_rejects_binary_content_instead_of_treating_it_as_text(tmp_path):
    path = tmp_path / "binary.txt"
    path.write_bytes(b"\x00\x01\x02")

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "TXT_BINARY_CONTENT"
    assert result.documents == []


def test_txt_reports_unsupported_declared_charset(tmp_path):
    path = tmp_path / "unsupported-encoding.txt"
    path.write_bytes(b"plain text")

    result = _parse(
        path,
        content_type="text/plain; charset=not-a-codec",
    )

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "TXT_UNSUPPORTED_ENCODING"
    assert result.documents == []


@pytest.mark.parametrize(
    "content_type",
    [
        "text/plain; charset=\x00",
        "text/plain; charset=",
        "text/plain; charset",
        'text/plain; charset="utf-8',
    ],
)
def test_txt_malformed_charset_metadata_returns_controlled_failure(
    tmp_path,
    content_type,
):
    path = tmp_path / "malformed-charset.txt"
    path.write_text("text", encoding="utf-8")

    result = _parse(path, content_type=content_type)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "TXT_INVALID_CHARSET_METADATA"


def test_txt_malformed_content_type_returns_structured_unsupported(tmp_path):
    path = tmp_path / "malformed-content-type.txt"
    path.write_text("text", encoding="utf-8")

    result = _parse(
        path,
        content_type="malformed-content-type; charset=utf-8",
    )

    assert result.extraction_status == "unsupported"
    assert result.errors[0].error_code == "TXT_UNSUPPORTED_RESOURCE_METADATA"


def test_txt_mime_fallback_parser_accepts_unknown_resource_type(tmp_path):
    path = tmp_path / "mime-fallback.txt"
    path.write_text("text", encoding="utf-8")
    parser = TXTParser(base_dir=tmp_path)
    resource = _resource(path, resource_type="unknown")
    registry = ParserRegistry()
    registry.register(parser)

    selection = registry.select(resource)

    assert selection.selected
    assert selection.parser is parser
    result = parser.parse(resource, resource_id=RESOURCE_ID)
    assert result.extraction_status == "success"


def test_txt_reports_missing_file_as_recoverable_error(tmp_path):
    path = tmp_path / "missing.txt"
    resource = CollectionInput(
        source_url="https://example.test/missing.txt",
        final_url="https://example.test/missing.txt",
        discovered_from=None,
        discovery_method="seed",
        discovery_input="seed",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name=path.name,
        storage_path=str(path),
        content_type=TXT_MIME_TYPE,
        resource_type="txt",
        file_size=0,
        http_status=200,
        content_length=0,
        collection_status="success",
        validation_errors=[],
        storage_path_status="accessible",
        eligible_for_processing=True,
        ineligibility_reasons=[],
        raw_record={},
    )

    result = TXTParser(base_dir=tmp_path).parse(
        resource,
        resource_id=RESOURCE_ID,
    )

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "TXT_FILE_NOT_FOUND"
    assert result.errors[0].recoverable is True


def test_txt_enforces_shared_text_file_size_limit(tmp_path, monkeypatch):
    path = tmp_path / "over-limit.txt"
    path.write_text("four", encoding="utf-8")
    monkeypatch.setattr(text_base, "MAX_TEXT_FILE_BYTES", 3)

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "TXT_RESOURCE_LIMIT_EXCEEDED"
