import copy
import json

import pytest
import fitz
from docx import Document
from openpyxl import Workbook

from osint.processing.content_extractor import ContentExtractionPolicy, extract_content
from osint.processing.models import (
    CollectionInput, ContentProjection, ContentUnit, ErrorInfo, ParserInfo, RawExtraction,
    RawExtractionDocument, RawExtractionSource,
)
from osint.processing.normalization import TEXT_NFC_LF_V1, normalize_projection
from osint.processing.parsers import DOCXParser, HTMLParser, PDFParser, XLSXParser
from osint.processing.parsers.csv import CSVParser
from osint.processing.parsers.json import JSONParser
from osint.processing.parsers.txt import TXTParser


RESOURCE_ID = "2f1c1d57-3c22-4efb-8ec2-4e51b063c095"
FORMATS = {
    "html": ("1.2.0", "html_document"),
    "pdf": ("1.1.0", "pdf_page"),
    "docx": ("1.0.0", "docx_document"),
    "xlsx": ("1.0.0", "xlsx_worksheet"),
    "csv": ("1.0.0", "csv_document"),
    "json": ("1.0.0", "json_document"),
    "txt": ("1.0.0", "txt_document"),
}


def source(name):
    return RawExtractionSource(RESOURCE_ID, name, "text/plain")


def document(name, text: str | None = "", blocks=None, **kwargs):
    return RawExtractionDocument(
        "document-1", FORMATS[name][1], 1, {"document": 1}, text,
        blocks=blocks or [], **kwargs,
    )


def raw(name, docs=None, status="success", errors=None):
    return RawExtraction(
        source(name), ParserInfo(name, FORMATS[name][0]), status,
        documents=docs or [], errors=errors or [],
    )


def block(kind, start, end, **extra):
    return {"kind": kind, "start": start, "end": end, **extra}


def extract(value, **policy):
    return extract_content(value, policy=ContentExtractionPolicy(**policy))


def codes(result):
    return [error.error_code for error in result.errors]


def texts(result):
    values = []
    for unit in result.projection.units:
        if unit.kind == "text":
            assert unit.text is not None
            values.append(unit.text)
    return values


def locator(item: ContentUnit | ErrorInfo):
    assert item.locator is not None
    return item.locator


@pytest.mark.parametrize(
    ("name", "parser", "text"),
    [
        ("txt", TXTParser(), "a\r\n\n \tlast"),
        ("csv", CSVParser(), 'Name,Note\nBob,"one\ntwo"\n'),
        ("json", JSONParser(), '{"value":null,"n":0}'),
    ],
)
def test_real_text_parser_outputs_preserve_text_and_payload(name, parser, text):
    parsed = parser._parse_text(source(name), text)
    before = parsed.to_dict()
    result = extract(parsed)
    assert result.status == "success"
    assert "".join(texts(result)) == text
    assert parsed.to_dict() == before
    assert ContentProjection.from_dict(result.projection.to_dict()).to_dict() == result.projection.to_dict()
    if name == "csv":
        table = result.projection.units[-1]
        assert table.kind == "table"
        assert table.data["has_header"] is False
        assert table.data["rows"][1]["cells"][1]["value"] == "one\ntwo"
    if name == "json":
        assert result.projection.units[-1].data["value"] == {"value": None, "n": 0}


@pytest.mark.parametrize("value", ['{}', '[]', '"a"', '0', 'false', 'null', '""'])
def test_json_scalars_and_empty_values_are_wrapped(value):
    parsed = JSONParser()._parse_text(source("json"), value)
    result = extract(parsed)
    assert texts(result) == [value]
    assert result.projection.units[1].data == {"kind": "json_value", "value": json.loads(value), "locator": {"document": 1}}


def test_html_heading_tables_links_and_separator():
    heading_locator = {"element": "h1", "index": 1}
    doc = document(
        "html", "Head\nCell",
        [block("heading", 0, 4, locator=heading_locator), block("body_text", 5, 9)],
        tables=[{"rows": [{"cells": [{"text": "Cell"}]}], "locator": {"element": "table"}}],
        links=[{"href": "../next", "text": "Cell", "locator": {"element": "a", "index": 1}}],
        structured_data=[{"kind": "heading", "level": 1, "text": "Head", "locator": heading_locator}],
    )
    result = extract(raw("html", [doc]))
    assert result.status == "success"
    assert [unit.kind for unit in result.projection.units] == ["text", "text", "text", "table", "structured_data"]
    assert texts(result) == ["Head", "\n", "Cell"]
    assert locator(result.projection.units[1])["fallback"] == {"start": 4, "end": 5, "reason": "synthetic_separator"}
    assert locator(result.projection.units[0])["block"]["heading"]["item"]["level"] == 1
    assert result.projection.units[-1].data["href"] == "../next"
    assert codes(result) == ["CONTENT_SYNTHETIC_SEPARATOR"]


def test_docx_nested_tables_and_ambiguous_heading_preserved():
    doc = document(
        "docx", "Cell", [block("paragraph", 0, 4, locator={"table_index": 1, "row_index": 1})],
        tables=[{"rows": [{"cells": [{"text": "Cell"}]}]}, {"rows": []}],
        structured_data=[{"kind": "heading", "text": "Cell", "locator": {"paragraph_index": 9}}],
    )
    result = extract(raw("docx", [doc], status="partial_success"))
    assert result.status == "partial_success"
    assert [u.kind for u in result.projection.units] == ["text", "table", "table", "structured_data"]
    assert "CONTENT_HEADING_RELATION_UNKNOWN" in codes(result)


def test_xlsx_and_pdf_provenance_and_gap():
    doc = document(
        "xlsx", "a\t1\n\t=1",
        [block("worksheet_row", 0, 3), block("worksheet_row", 4, 7)],
        tables=[{"kind": "worksheet", "rows": [{"cells": [
            {"value": 1, "coordinate": "B1", "hyperlink": {"target": "relative"}},
            {"value": "=1", "formula": "=1", "merged_range": "B2:C2"},
        ]}]}],
        structured_data=[{"kind": "worksheet", "sheet_name": "Data"}],
    )
    result = extract(raw("xlsx", [doc]))
    assert texts(result) == ["a\t1", "\n", "\t=1"]
    assert result.projection.units[3].data["rows"][0]["cells"][0]["value"] == 1
    pdf = document("pdf", "layer\nocr", [
        block("page_text", 0, 5, source="text_layer"),
        block("ocr_text", 6, 9, source="ocr", engine="tesseract"),
    ])
    projected = extract(raw("pdf", [pdf]))
    assert texts(projected) == ["layer", "\n", "ocr"]
    assert locator(projected.projection.units[-1])["block"]["source"] == "ocr"
    assert "CONTENT_SYNTHETIC_SEPARATOR" in codes(projected)


@pytest.mark.parametrize("gap", ["\n", " ", "\t", "missing"])
def test_gap_is_preserved_including_whitespace_and_unexpected_content(gap):
    value = "a" + gap + "b"
    doc = document("txt", value, [block("text_line", 0, 1), block("text_line", 1 + len(gap), len(value))])
    result = extract(raw("txt", [doc]))
    assert texts(result) == ["a", gap, "b"]
    assert locator(result.projection.units[1])["raw_path"] == ["documents", 0, "text"]
    assert result.status == "partial_success"
    assert "CONTENT_COVERAGE_GAP_UNEXPECTED" in codes(result)


@pytest.mark.parametrize("bad_blocks", [
    [{"kind": "text_line", "end": 2}],
    [block("text_line", True, 2)],
    [block("text_line", "0", 2)],
    [block("text_line", -1, 2)],
    [block("text_line", 0, 9)],
    [block("text_line", 2, 1)],
    [block("text_line", 0, 2), block("text_line", 1, 3)],
    [block("text_line", 2, 3), block("text_line", 0, 1)],
    [block("unknown", 0, 2)],
])
def test_invalid_or_overlapping_offsets_fallback_whole_document(bad_blocks):
    doc = document("txt", "abc")
    doc.blocks = bad_blocks
    result = extract(raw("txt", [doc]))
    assert texts(result) == ["abc"]
    assert locator(result.projection.units[0])["fallback"]["reason"] == "invalid_blocks"
    assert result.status == "partial_success"
    assert "CONTENT_INVALID_BLOCK" in codes(result)


def test_null_empty_and_whitespace_text():
    missing = extract(raw("txt", [document("txt", None)]))
    assert missing.status == "failed"
    assert "CONTENT_COVERAGE_UNKNOWN" in codes(missing)
    empty = extract(raw("txt", [document("txt", "")]))
    assert empty.status == "success"
    assert empty.projection.units == []
    spaces = extract(raw("txt", [document("txt", " \t\n", [block("text_line", 0, 3)])]))
    assert texts(spaces) == [" \t\n"]


def test_ids_raw_path_and_deep_immutability():
    doc = document("html", "xx", [block("body_text", 0, 1), block("body_text", 1, 2)],
                   tables=[{"rows": [{"cells": [{"text": "x"}]}]}])
    original = raw("html", [doc])
    before = copy.deepcopy(original.to_dict())
    first = extract(original)
    again = extract(original)
    ids = [unit.content_id for unit in first.projection.units]
    assert len(set(ids)) == 3
    assert ids == [unit.content_id for unit in again.projection.units]
    assert ids != [unit.content_id for unit in extract(original, version="2").projection.units]
    assert locator(first.projection.units[0])["raw_path"] == ["documents", 0, "blocks", 0]
    assert first.projection.units[0].source_document_id == doc.document_id
    assert "source" not in locator(first.projection.units[0])["block"]
    first.projection.units[-1].data["rows"][0]["cells"][0]["text"] = "changed"
    locator(first.projection.units[0])["document_locator"]["document"] = 99
    assert original.to_dict() == before


def test_error_salvage_and_parser_errors_are_preserved():
    warning = ErrorInfo("PDF_OCR_FAILED", "OCR failed", "parser", "warning", True, {"page": 1})
    doc = document("pdf", "ok", [block("page_text", 0, 2, source="text_layer")])
    value = raw("pdf", [doc], status="failed", errors=[warning])
    result = extract(value)
    assert result.status == "partial_success"
    assert texts(result) == ["ok"]
    assert result.errors[0].to_dict() == warning.to_dict()
    locator(result.errors[0])["page"] = 2
    assert locator(warning)["page"] == 1
    assert value.extraction_status == "failed"
    assert extract(raw("pdf", status="failed")).status == "failed"
    assert extract(raw("pdf", status="unsupported")).status == "skipped"


def test_invalid_item_is_reported_and_independent_item_survives():
    doc = document("html", "x", [block("body_text", 0, 1)],
                   tables=[{"kind": "unknown", "rows": []}, {"rows": []}],
                   structured_data=[{"kind": "unknown"}])
    result = extract(raw("html", [doc]))
    assert [unit.kind for unit in result.projection.units] == ["text", "table"]
    assert codes(result).count("CONTENT_UNSUPPORTED_ITEM") == 2
    assert result.status == "partial_success"


@pytest.mark.parametrize("setting", [
    {"max_units": 1}, {"max_payload_bytes": 4}, {"max_structured_items": 1},
    {"max_nesting_depth": 1},
])
def test_resource_limits_never_silently_truncate(setting):
    doc = document("html", "x", [block("body_text", 0, 1)],
                   tables=[{"rows": [{"cells": []}]}, {"rows": []}])
    result = extract(raw("html", [doc]), **setting)
    assert "CONTENT_RESOURCE_LIMIT" in codes(result)
    assert result.status in {"partial_success", "failed"}
    assert locator(result.errors[-1])["raw_path"][:2] == ["documents", 0]


def test_selected_text_units_are_compatible_with_p13():
    result = extract(raw("txt", [document("txt", "e\u0302\r\n", [block("text_line", 0, 4)])]))
    unit = result.projection.units[0]
    normalized = normalize_projection(result.projection, content_ids=[unit.content_id], policy=TEXT_NFC_LF_V1)
    assert normalized.projection.units[0].text == "ê\n"
    assert normalized.projection.units[0].locator == unit.locator
    assert unit.text == "e\u0302\r\n"


def test_policy_and_api_reject_invalid_arguments():
    with pytest.raises(TypeError):
        extract_content(None, policy=ContentExtractionPolicy())  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError):
        extract_content(raw("txt"), policy=None)  # pyright: ignore[reportArgumentType]
    with pytest.raises(ValueError):
        ContentExtractionPolicy(max_units=True)
    with pytest.raises(ValueError):
        ContentExtractionPolicy(supported_parsers=("unknown",))


def collection(path, name, mime):
    return CollectionInput(
        source_url="https://example.test/a", final_url=None, discovered_from=None,
        discovery_method=None, discovery_input=None, collected_at="2026-01-01T00:00:00Z",
        file_name=path.name, storage_path=str(path), content_type=mime,
        resource_type=name, file_size=path.stat().st_size, http_status=200,
        content_length=None, collection_status="success", validation_errors=[],
        storage_path_status="accessible", eligible_for_processing=True,
        ineligibility_reasons=[], raw_record={},
    )


@pytest.mark.parametrize("name", ["html", "pdf", "docx", "xlsx"])
def test_real_parser_outputs_cover_document_text(tmp_path, name):
    if name == "html":
        path = tmp_path / "example.html"
        path.write_text('<h1>Title</h1><p>Text <a href="../next">link</a></p><table><tr><td>Cell</td></tr></table>', encoding="utf-8")
        parser, mime = HTMLParser(base_dir=tmp_path), "text/html"
    elif name == "pdf":
        path = tmp_path / "example.pdf"
        pdf = fitz.open()
        page = pdf.new_page()
        page.insert_text((72, 72), "Hello PDF")
        pdf.save(path)
        pdf.close()
        parser, mime = PDFParser(base_dir=tmp_path), "application/pdf"
    elif name == "docx":
        path = tmp_path / "example.docx"
        doc = Document()
        doc.add_heading("Heading", level=1)
        doc.add_table(rows=1, cols=1).cell(0, 0).text = "Cell"
        doc.add_paragraph("After")
        doc.save(path)
        parser = DOCXParser(base_dir=tmp_path)
        mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    else:
        path = tmp_path / "example.xlsx"
        book = Workbook()
        sheet = book.active
        assert sheet is not None
        sheet["A1"] = "Cell"
        sheet["B1"] = 42
        sheet["A2"] = "=B1"
        sheet["A2"].hyperlink = "../next"
        book.save(path)
        parser = XLSXParser(base_dir=tmp_path)
        mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    parsed = parser.parse(collection(path, name, mime), resource_id=RESOURCE_ID)
    assert parsed.extraction_status == "success"
    projected = extract(parsed)
    assert projected.status == "success"
    for doc in parsed.documents:
        document_units = [unit for unit in projected.projection.units if unit.kind == "text" and unit.source_document_id == doc.document_id]
        assert all(unit.text is not None for unit in document_units)
        assert "".join(unit.text for unit in document_units if unit.text is not None) == doc.text
    if name in {"html", "docx", "xlsx"}:
        assert any(unit.kind == "table" for unit in projected.projection.units)
    if name == "html":
        assert any(unit.data and unit.data.get("href") == "../next" for unit in projected.projection.units if unit.kind == "structured_data")
    if name == "xlsx":
        table = next(unit.data for unit in projected.projection.units if unit.kind == "table")
        assert table["rows"][1]["cells"][0]["formula"] == "=B1"


def test_unknown_parser_version_and_document_kind_are_reported():
    value = raw("txt", [document("txt", "x", [block("text_line", 0, 1)])])
    value.parser.name = "unknown"
    assert extract(value).status == "skipped"
    value.parser.name = "txt"
    value.parser.version = "999"
    assert "CONTENT_PARSER_VERSION_UNSUPPORTED" in codes(extract(value))
    value.parser.version = "1.0.0"
    value.documents[0].kind = "unknown"
    assert "CONTENT_UNSUPPORTED_DOCUMENT" in codes(extract(value))


def test_multiple_documents_ids_and_failed_salvage():
    first = document("pdf", "a", [block("page_text", 0, 1)])
    second = document("pdf", "a", [block("page_text", 0, 1)])
    second.document_id = "document-2"
    result = extract(raw("pdf", [first, second], status="failed"))
    assert result.status == "partial_success"
    assert len({unit.content_id for unit in result.projection.units}) == 2
    assert [unit.source_document_id for unit in result.projection.units] == ["document-1", "document-2"]


def test_unknown_heading_is_retained_and_null_text_salvages_table():
    doc = document("docx", None, tables=[{"rows": []}],
                   structured_data=[{"kind": "heading", "text": "heading", "locator": {"paragraph_index": 1}}])
    result = extract(raw("docx", [doc]))
    assert [unit.kind for unit in result.projection.units] == ["table", "structured_data"]
    assert "CONTENT_COVERAGE_UNKNOWN" in codes(result)
    assert "CONTENT_HEADING_RELATION_UNKNOWN" in codes(result)


def test_default_policy_accepts_one_hundred_thousand_txt_blocks():
    text = "x\n" * 100_000
    value = TXTParser()._parse_text(source("txt"), text)
    result = extract(value)
    assert result.status == "success"
    assert len(result.projection.units) == 100_000
    assert "".join(texts(result)) == text


def test_deep_json_and_object_key_order_are_preserved():
    parsed = JSONParser()._parse_text(source("json"), '{"first":1,"second":' + "[" * 300 + "0" + "]" * 300 + "}")
    result = extract(parsed)
    assert result.status == "success"
    assert list(result.projection.units[-1].data["value"]) == ["first", "second"]


def test_mismatched_heading_text_is_not_silently_discarded():
    locator = {"element": "h1", "index": 1}
    doc = document("html", "First", [block("heading", 0, 5, locator=locator)],
                   structured_data=[{"kind": "heading", "text": "Other", "level": 1, "locator": locator}])
    result = extract(raw("html", [doc]))
    assert [unit.kind for unit in result.projection.units] == ["text", "structured_data"]
    assert "CONTENT_HEADING_RELATION_UNKNOWN" in codes(result)


def test_invalid_locator_preserves_independent_text_and_invalid_block_falls_back():
    doc = document("txt", "abc", [block("text_line", 0, 3)])
    doc.locator = {"invalid": object()}
    result = extract(raw("txt", [doc]))
    assert texts(result) == ["abc"]
    assert locator(result.projection.units[0])["document_locator"] is None
    assert "CONTENT_INVALID_LOCATOR" in codes(result)

    doc.locator = {"document": 1}
    doc.blocks[0]["locator"] = {"invalid": object()}
    result = extract(raw("txt", [doc]))
    assert texts(result) == ["abc"]
    assert locator(result.projection.units[0])["fallback"]["reason"] == "invalid_blocks"
    assert "CONTENT_INVALID_BLOCK" in codes(result)


def test_unsupported_items_are_counted_towards_structured_limit():
    doc = document("html", "", structured_data=[{"kind": "unknown"}, {"kind": "unknown"}])
    result = extract(raw("html", [doc]), max_structured_items=1)
    assert "CONTENT_UNSUPPORTED_ITEM" in codes(result)
    assert "CONTENT_RESOURCE_LIMIT" in codes(result)
    assert locator(result.errors[-1])["raw_path"] == ["documents", 0, "structured_data", 1]


def test_heading_linkage_requires_unique_structured_item():
    locator = {"element": "h1", "index": 1}
    heading = {"kind": "heading", "text": "Head", "level": 1, "locator": locator}
    doc = document("html", "Head", [block("heading", 0, 4, locator=locator)],
                   structured_data=[copy.deepcopy(heading), copy.deepcopy(heading)])
    result = extract(raw("html", [doc]))
    assert [unit.kind for unit in result.projection.units] == ["text", "structured_data", "structured_data"]
    assert codes(result).count("CONTENT_HEADING_RELATION_UNKNOWN") == 2


def test_partial_docx_table_does_not_replace_cell_text_block():
    doc = document("docx", "Cell", [block("paragraph", 0, 4, locator={"table_index": 1})],
                   tables=[{"rows": []}])
    warning = ErrorInfo("DOCX_RESOURCE_LIMIT_EXCEEDED", "Extraction stopped", "parser", "warning", True)
    result = extract(raw("docx", [doc], status="partial_success", errors=[warning]))
    assert texts(result) == ["Cell"]
    assert result.projection.units[1].data == {"rows": []}
    assert result.status == "partial_success"
    assert codes(result) == ["DOCX_RESOURCE_LIMIT_EXCEEDED"]


def test_pdf_gap_not_matching_parser_invariant_is_unexpected():
    doc = document("pdf", "x \ny", [
        block("page_text", 0, 2, source="text_layer"),
        block("ocr_text", 3, 4, source="ocr"),
    ])
    result = extract(raw("pdf", [doc]))
    assert texts(result) == ["x ", "\n", "y"]
    assert "CONTENT_COVERAGE_GAP_UNEXPECTED" in codes(result)
    diagnostic = result.errors[0]
    assert diagnostic.locator == {"raw_path": ["documents", 0, "text"], "start": 2, "end": 3}


def test_invalid_table_row_is_reported_without_losing_other_tables():
    doc = document("html", "", tables=[{"rows": [{"cells": "invalid"}]}, {"rows": []}])
    result = extract(raw("html", [doc]))
    assert [unit.data for unit in result.projection.units] == [{"rows": []}]
    assert "CONTENT_INVALID_ITEM" in codes(result)
