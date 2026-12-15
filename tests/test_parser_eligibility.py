from pathlib import Path
from unittest.mock import patch

import pymupdf
import pytest
from docx import Document
from openpyxl import Workbook

from osint.processing.models import CollectionInput
from osint.processing.parsers import (
    CSVParser,
    DOCXParser,
    HTMLParser,
    JSONParser,
    PDFParser,
    ParserRegistry,
    TXTParser,
    XLSXParser,
)


RESOURCE_ID = "2f1c1d57-3c22-4efb-8ec2-4e51b063c095"
CASES = (
    ("pdf", PDFParser, "application/pdf", "csv", "PDF_UNSUPPORTED_RESOURCE_TYPE"),
    ("docx", DOCXParser, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "pdf", "DOCX_UNSUPPORTED_RESOURCE_METADATA"),
    ("xlsx", XLSXParser, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "docx", "XLSX_UNSUPPORTED_RESOURCE_METADATA"),
    ("html", HTMLParser, "text/html", "pdf", "HTML_UNSUPPORTED_RESOURCE_METADATA"),
    ("csv", CSVParser, "text/csv", "xlsx", "CSV_UNSUPPORTED_RESOURCE_METADATA"),
    ("json", JSONParser, "application/json", "html", "JSON_UNSUPPORTED_RESOURCE_METADATA"),
    ("txt", TXTParser, "text/plain", "docx", "TXT_UNSUPPORTED_RESOURCE_METADATA"),
)
KNOWN_TYPES = ("pdf", "docx", "xlsx", "html", "htm", "csv", "json", "txt", "image")


def _resource(path: Path, resource_type: str | None, content_type: str) -> CollectionInput:
    return CollectionInput(
        source_url="https://example.test/file",
        final_url="https://example.test/file",
        discovered_from=None,
        discovery_method="seed",
        discovery_input="seed",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name=path.name,
        storage_path=str(path),
        content_type=content_type,
        resource_type=resource_type,
        file_size=1,
        http_status=200,
        content_length=1,
        collection_status="success",
        validation_errors=[],
        storage_path_status="accessible",
        eligible_for_processing=True,
        ineligibility_reasons=[],
        raw_record={},
    )


def _registry(tmp_path: Path) -> ParserRegistry:
    registry = ParserRegistry()
    for _, parser_class, _, _, _ in CASES:
        registry.register(parser_class(base_dir=tmp_path))
    return registry


@pytest.mark.parametrize("name,parser_class,mime,conflict,error_code", CASES)
def test_known_conflict_is_rejected_before_file_access(
    tmp_path, name, parser_class, mime, conflict, error_code
):
    parser = parser_class(base_dir=tmp_path)
    resource = _resource(tmp_path / "not-accessed", f" {conflict.upper()} ", mime)

    with patch.object(Path, "resolve", side_effect=AssertionError("file accessed")):
        result = parser.parse(resource, resource_id=RESOURCE_ID)

    assert result.extraction_status == "unsupported"
    assert [error.error_code for error in result.errors] == [error_code]
    selection = _registry(tmp_path).select(resource)
    assert not selection.selected
    assert selection.status == ("unsupported" if mime == "text/plain" else "inconsistent")

    single_registry = ParserRegistry()
    single_registry.register(parser)
    single_selection = single_registry.select(resource)
    assert not single_selection.selected
    assert single_selection.status == "inconsistent"


@pytest.mark.parametrize("conflict", ("csv", "docx", "xlsx", "html", "image"))
def test_pdf_rejects_all_known_conflicting_types(tmp_path, conflict):
    parser = PDFParser(base_dir=tmp_path)
    resource = _resource(tmp_path / "not-accessed", conflict, "application/pdf")
    with patch.object(Path, "resolve", side_effect=AssertionError("file accessed")):
        result = parser.parse(resource, resource_id=RESOURCE_ID)
    assert result.extraction_status == "unsupported"
    assert result.errors[0].error_code == "PDF_UNSUPPORTED_RESOURCE_TYPE"


@pytest.mark.parametrize(
    "name,parser_class,mime,conflict,error_code",
    [
        (name, parser_class, mime, conflict, error_code)
        for name, parser_class, mime, _, error_code in CASES
        for conflict in KNOWN_TYPES
        if conflict != name and not (name == "html" and conflict == "htm")
    ],
)
def test_all_known_cross_format_types_reject_before_file_access(
    tmp_path, name, parser_class, mime, conflict, error_code
):
    parser = parser_class(base_dir=tmp_path)
    resource = _resource(tmp_path / "not-accessed", conflict, mime)
    with patch.object(Path, "resolve", side_effect=AssertionError("file accessed")):
        result = parser.parse(resource, resource_id=RESOURCE_ID)
    assert result.extraction_status == "unsupported"
    assert result.errors[0].error_code == error_code
    registry = ParserRegistry()
    registry.register(parser)
    assert registry.select(resource).status == "inconsistent"


def test_shared_text_mime_does_not_allow_cross_type_direct_parse(tmp_path):
    parser = TXTParser(base_dir=tmp_path)
    resource = _resource(tmp_path / "not-accessed", "csv", "text/plain")
    with patch.object(Path, "resolve", side_effect=AssertionError("file accessed")):
        result = parser.parse(resource, resource_id=RESOURCE_ID)
    assert result.extraction_status == "unsupported"
    selection = _registry(tmp_path).select(resource)
    assert selection.selected
    assert selection.parser.name == "csv"


def _write_valid_file(path: Path, name: str) -> None:
    if name == "pdf":
        with pymupdf.open() as document:
            page = document.new_page()
            page.insert_text((72, 72), "hello")
            document.save(path)
    elif name == "docx":
        document = Document()
        document.add_paragraph("hello")
        document.save(path)
    elif name == "xlsx":
        workbook = Workbook()
        workbook.active["A1"] = "hello"
        workbook.save(path)
        workbook.close()
    else:
        path.write_text(
            {"html": "<p>hello</p>", "csv": "hello,world", "json": '{"hello":1}', "txt": "hello"}[name],
            encoding="utf-8",
        )


@pytest.mark.parametrize("name,parser_class,mime,conflict,error_code", CASES)
@pytest.mark.parametrize("type_variant", ("unknown", "custom-format", "normalized"))
def test_unknown_fallback_and_normalized_known_type_parse_successfully(
    tmp_path, name, parser_class, mime, conflict, error_code, type_variant
):
    path = tmp_path / f"valid.{name}"
    _write_valid_file(path, name)
    parser = parser_class(base_dir=tmp_path)
    resource_type = f" {name.upper()} " if type_variant == "normalized" else type_variant
    resource = _resource(path, resource_type, mime.upper())
    registry = ParserRegistry()
    registry.register(parser)

    selection = registry.select(resource)
    assert selection.selected
    assert selection.parser is parser
    result = parser.parse(resource, resource_id=RESOURCE_ID)
    assert result.extraction_status == "success"
    full_selection = _registry(tmp_path).select(resource)
    if name == "txt" and type_variant != "normalized":
        assert full_selection.status == "unsupported"
    else:
        assert full_selection.selected
        assert full_selection.parser.name == name


def test_html_alias_is_accepted_by_registry_and_direct_parser(tmp_path):
    path = tmp_path / "valid.htm"
    _write_valid_file(path, "html")
    resource = _resource(path, " HTM ", "text/html")
    selection = _registry(tmp_path).select(resource)
    assert selection.selected
    assert selection.parser.name == "html"
    assert selection.parser.parse(resource, resource_id=RESOURCE_ID).extraction_status == "success"


def test_unknown_type_with_shared_mime_remains_ambiguous(tmp_path):
    resource = _resource(tmp_path / "file", "unknown", "text/plain")
    selection = _registry(tmp_path).select(resource)
    assert not selection.selected
    assert selection.status == "unsupported"
    assert "multiple parsers" in selection.reason


def test_unknown_type_does_not_bypass_format_validation(tmp_path):
    path = tmp_path / "invalid.pdf"
    path.write_bytes(b"not a PDF")
    parser = PDFParser(base_dir=tmp_path)
    resource = _resource(path, "unknown", "application/pdf")
    registry = ParserRegistry()
    registry.register(parser)
    assert registry.select(resource).selected
    result = parser.parse(resource, resource_id=RESOURCE_ID)
    assert result.extraction_status == "failed"
    assert result.errors[0].error_code != "PDF_UNSUPPORTED_RESOURCE_TYPE"
