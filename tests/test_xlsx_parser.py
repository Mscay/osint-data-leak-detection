from __future__ import annotations

from datetime import date, datetime
from pathlib import Path
import warnings
import zipfile

from openpyxl import Workbook

import osint.processing.parsers.office_utils as office_utils
import osint.processing.parsers.xlsx as xlsx_module
from osint.processing.models import CollectionInput
from osint.processing.parsers import ParserRegistry, XLSXParser


RESOURCE_ID = "8b0af0e0-c08c-4c33-9a65-3f692be1a6bf"
XLSX_MIME_TYPE = (
    "application/vnd.openxmlformats-officedocument."
    "spreadsheetml.sheet"
)


def _resource(
    path: Path,
    *,
    resource_type: str = "xlsx",
    content_type: str = XLSX_MIME_TYPE,
) -> CollectionInput:
    return CollectionInput(
        source_url="https://example.test/workbook.xlsx",
        final_url="https://example.test/workbook.xlsx",
        discovered_from="https://example.test/",
        discovery_method="html_link",
        discovery_input="discovery.json",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name=path.name,
        storage_path=str(path),
        content_type=content_type,
        resource_type=resource_type,
        file_size=path.stat().st_size if path.is_file() else 0,
        http_status=200,
        content_length=None,
        collection_status="success",
        validation_errors=[],
        storage_path_status="accessible",
        eligible_for_processing=True,
        ineligibility_reasons=[],
        raw_record={"source_url": "https://example.test/workbook.xlsx"},
    )


def _parse(
    path: Path,
    *,
    resource_type: str = "xlsx",
    content_type: str = XLSX_MIME_TYPE,
):
    parser = XLSXParser(base_dir=path.parent)
    return parser.parse(
        _resource(path, resource_type=resource_type, content_type=content_type),
        resource_id=RESOURCE_ID,
    )


def _cell(document, coordinate: str) -> dict:
    for row in document.tables[0]["rows"]:
        for cell in row["cells"]:
            if cell["coordinate"] == coordinate:
                return cell
    raise AssertionError(f"Cell {coordinate} was not extracted")


def _document(result, index: int = 0):
    assert result.documents
    document = result.documents[index]
    assert document.locator is not None
    return document


def _sheet_name(result, index: int) -> str:
    document = _document(result, index)
    assert document.locator is not None
    return document.locator["sheet"]


def _rewrite_archive(path: Path, replacement) -> None:
    temporary_path = path.with_suffix(".rewritten.xlsx")
    with zipfile.ZipFile(path, "r") as source, zipfile.ZipFile(
        temporary_path,
        "w",
    ) as target:
        for entry in source.infolist():
            contents = source.read(entry.filename)
            contents = replacement(entry.filename, contents)
            target.writestr(entry, contents)
    temporary_path.replace(path)


def _add_archive_member(path: Path, member_name: str, contents: bytes) -> None:
    temporary_path = path.with_suffix(".updated.xlsx")
    with zipfile.ZipFile(path, "r") as source, zipfile.ZipFile(
        temporary_path,
        "w",
    ) as target:
        for entry in source.infolist():
            target.writestr(entry, source.read(entry.filename))
        target.writestr(member_name, contents)
    temporary_path.replace(path)


def _add_duplicate_member(path: Path, member_name: str) -> None:
    temporary_path = path.with_suffix(".duplicate.xlsx")
    with zipfile.ZipFile(path, "r") as source, zipfile.ZipFile(
        temporary_path,
        "w",
    ) as target:
        for entry in source.infolist():
            target.writestr(entry, source.read(entry.filename))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            target.writestr(member_name, b"<duplicate/>")
    temporary_path.replace(path)


def test_xlsx_preserves_all_worksheet_order_and_typed_cell_values(tmp_path):
    path = tmp_path / "values.xlsx"
    workbook = Workbook()
    first = workbook.active
    assert first is not None
    first.title = "Data"
    first["A1"] = "Xin chào"
    first["B1"] = 42
    first["A2"] = 1.5
    first["B2"] = True
    first["A3"] = date(2026, 11, 4)
    first["B3"] = datetime(2026, 11, 4, 12, 30)
    first["C1"] = "=SUM(B1:B2)"
    first.merge_cells("A4:B4")
    first["A4"] = "merged"
    second = workbook.create_sheet("Second")
    assert second is not None
    second["A1"] = "thứ hai"
    workbook.create_sheet("Blank")
    workbook.properties.title = "Office workbook"
    workbook.properties.creator = "Analyst"
    workbook.save(path)

    result = _parse(path)

    assert result.extraction_status == "success"
    assert [_sheet_name(result, index) for index in range(len(result.documents))] == [
        "Data", "Second", "Blank",
    ]
    data = _document(result)
    assert _cell(data, "A1")["value"] == "Xin chào"
    assert _cell(data, "B1")["value"] == 42
    assert _cell(data, "A2")["value"] == 1.5
    assert _cell(data, "B2")["value"] is True
    assert _cell(data, "A3")["value"] == "2026-11-04T00:00:00"
    assert _cell(data, "B3")["value"] == "2026-11-04T12:30:00"
    assert _cell(data, "C1")["formula"] == "=SUM(B1:B2)"
    assert _cell(data, "C1")["value"] == "=SUM(B1:B2)"
    assert _cell(data, "C2")["value"] is None
    assert _cell(data, "A4")["merged"] is True
    assert _cell(data, "A4")["merged_range"] == "A4:B4"
    assert _cell(data, "B4")["merged"] is True
    blank_sheet = _document(result, 2)
    assert blank_sheet.text == ""
    assert blank_sheet.tables[0]["rows"] == []
    assert result.metadata["xlsx"]["title"] == "Office workbook"
    assert result.metadata["xlsx"]["creator"] == "Analyst"
    assert result.metadata["xlsx"]["worksheets"] == [
        {"name": "Data", "state": "visible"},
        {"name": "Second", "state": "visible"},
        {"name": "Blank", "state": "visible"},
    ]


def test_xlsx_preserves_external_internal_and_invalid_hyperlinks(tmp_path):
    path = tmp_path / "hyperlinks.xlsx"
    workbook = Workbook()
    worksheet = workbook.active
    assert worksheet is not None
    worksheet.title = "Data"
    worksheet["A1"] = "Display text"
    worksheet["A1"].hyperlink = "https://example.test/target"
    worksheet["A2"] = "Internal link"
    worksheet["A2"].hyperlink = "#'Data'!A1"
    worksheet["A3"] = "Malformed target"
    worksheet["A3"].hyperlink = "://[invalid"
    worksheet["A4"] = "No link"
    workbook.save(path)

    result = _parse(path)
    document = _document(result)

    assert result.extraction_status == "success"
    assert _cell(document, "A1")["value"] == "Display text"
    assert _cell(document, "A1")["hyperlink"]["target"] == (
        "https://example.test/target"
    )
    assert _cell(document, "A2")["value"] == "Internal link"
    assert _cell(document, "A2")["hyperlink"]["target"] == "#'Data'!A1"
    assert _cell(document, "A3")["value"] == "Malformed target"
    assert _cell(document, "A3")["hyperlink"]["target"] == "://[invalid"
    assert "hyperlink" not in _cell(document, "A4")
    assert result.errors == []


def test_xlsx_rejects_duplicate_worksheet_parts_before_loading(
    tmp_path,
    monkeypatch,
):
    path = tmp_path / "duplicate-worksheet.xlsx"
    workbook = Workbook()
    worksheet = workbook.active
    assert worksheet is not None
    worksheet["A1"] = "value"
    workbook.save(path)
    assert _parse(path).extraction_status == "success"
    _add_duplicate_member(path, "xl/worksheets/sheet1.xml")

    def unexpected_load(*args, **kwargs):
        del args, kwargs
        raise AssertionError("Duplicate ZIP members must be rejected before loading")

    monkeypatch.setattr(xlsx_module, "load_workbook", unexpected_load)
    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "XLSX_DUPLICATE_ARCHIVE_MEMBER"


def test_xlsx_handles_single_sheet_and_explicit_empty_cells(tmp_path):
    path = tmp_path / "single.xlsx"
    workbook = Workbook()
    worksheet = workbook.active
    assert worksheet is not None
    worksheet["A1"] = "left"
    worksheet["C1"] = "right"
    workbook.save(path)

    document = _document(_parse(path))

    assert document.kind == "xlsx_worksheet"
    assert document.text == "left\t\tright"
    assert _cell(document, "B1")["value"] is None
    assert _cell(document, "C1")["value"] == "right"
    assert document.tables[0]["row_count"] == 1
    assert document.tables[0]["column_count"] == 2


def test_xlsx_reports_missing_empty_invalid_and_corrupt_files(tmp_path):
    missing = _parse(tmp_path / "missing.xlsx")
    empty_path = tmp_path / "empty.xlsx"
    empty_path.write_bytes(b"")
    empty = _parse(empty_path)
    invalid_path = tmp_path / "invalid.xlsx"
    invalid_path.write_bytes(b"not an Office package")
    invalid = _parse(invalid_path)
    corrupt_path = tmp_path / "corrupt.xlsx"
    workbook = Workbook()
    worksheet = workbook.active
    assert worksheet is not None
    worksheet["A1"] = "value"
    workbook.save(corrupt_path)
    _rewrite_archive(
        corrupt_path,
        lambda name, data: b"<broken" if name == "xl/worksheets/sheet1.xml" else data,
    )
    corrupt = _parse(corrupt_path)

    assert missing.errors[0].error_code == "XLSX_FILE_NOT_FOUND"
    assert empty.errors[0].error_code == "XLSX_EMPTY_FILE"
    assert invalid.errors[0].error_code == "XLSX_INVALID_FILE"
    assert corrupt.errors[0].error_code == "XLSX_CORRUPT_FILE"


def test_xlsx_rejects_encrypted_or_legacy_compound_documents(tmp_path):
    path = tmp_path / "encrypted.xlsx"
    path.write_bytes(bytes.fromhex("D0CF11E0A1B11AE1") + b"encrypted")

    result = _parse(path)

    assert result.extraction_status == "unsupported"
    assert result.errors[0].error_code == "XLSX_ENCRYPTED_OR_LEGACY_FORMAT"


def test_xlsx_reports_archive_and_cell_resource_limits(tmp_path, monkeypatch):
    path = tmp_path / "limits.xlsx"
    workbook = Workbook()
    worksheet = workbook.active
    assert worksheet is not None
    worksheet["A1"] = "one"
    worksheet["B1"] = "two"
    workbook.save(path)

    monkeypatch.setattr(xlsx_module, "MAX_XLSX_CELLS", 1)
    limited_cells = _parse(path)
    assert limited_cells.extraction_status == "failed"
    assert limited_cells.errors[0].error_code == "XLSX_RESOURCE_LIMIT_EXCEEDED"

    monkeypatch.setattr(xlsx_module, "MAX_XLSX_CELLS", 100_000)
    monkeypatch.setattr(office_utils, "MAX_OFFICE_ARCHIVE_BYTES", 1)
    limited_archive = _parse(path)
    assert limited_archive.extraction_status == "failed"
    assert limited_archive.errors[0].error_code == "XLSX_RESOURCE_LIMIT_EXCEEDED"

    monkeypatch.setattr(
        office_utils,
        "MAX_OFFICE_ARCHIVE_BYTES",
        100_000_000,
    )
    monkeypatch.setattr(office_utils, "MAX_OFFICE_ARCHIVE_MEMBERS", 1)
    limited_members = _parse(path)
    assert limited_members.extraction_status == "failed"
    assert limited_members.errors[0].error_code == "XLSX_RESOURCE_LIMIT_EXCEEDED"


def test_xlsx_rejects_excessive_worksheet_count_before_loading(tmp_path, monkeypatch):
    path = tmp_path / "many-sheets.xlsx"
    workbook = Workbook()
    second = workbook.create_sheet("Second")
    assert second is not None
    workbook.save(path)
    monkeypatch.setattr(xlsx_module, "MAX_XLSX_WORKSHEETS", 1)

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "XLSX_RESOURCE_LIMIT_EXCEEDED"


def test_xlsx_reports_chart_parts_not_extracted(tmp_path):
    path = tmp_path / "chart.xlsx"
    workbook = Workbook()
    worksheet = workbook.active
    assert worksheet is not None
    worksheet.append(["Category", "Value"])
    worksheet.append(["A", 3])
    worksheet.append(["B", 5])
    workbook.save(path)
    _add_archive_member(path, "xl/charts/chart1.xml", b"<chart/>")

    result = _parse(path)

    assert result.extraction_status == "partial_success"
    assert _document(result).tables[0]["rows"][1]["cells"][1]["value"] == 3
    assert result.errors[0].error_code == "XLSX_CONTENT_NOT_EXTRACTED"
    locator = result.errors[0].locator
    assert locator is not None
    assert any(part.startswith("xl/charts/") for part in locator["parts"])


def test_xlsx_rejects_huge_sparse_cell_coordinates_before_loading(
    tmp_path,
    monkeypatch,
):
    path = tmp_path / "sparse.xlsx"
    workbook = Workbook()
    worksheet = workbook.active
    assert worksheet is not None
    worksheet["A1"] = "safe"
    workbook.save(path)
    _rewrite_archive(
        path,
        lambda name, data: (
            data.replace(b'r="A1"', b'r="XFD1048576"')
            if name == "xl/worksheets/sheet1.xml"
            else data
        ),
    )
    def unexpected_load(*args, **kwargs):
        del args, kwargs
        raise AssertionError("Workbook loading must follow resource preflight")

    monkeypatch.setattr(xlsx_module, "load_workbook", unexpected_load)

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "XLSX_RESOURCE_LIMIT_EXCEEDED"


def test_xlsx_rejects_inconsistent_resource_metadata(tmp_path):
    path = tmp_path / "mismatch.xlsx"
    Workbook().save(path)

    result = _parse(path, content_type="application/pdf")

    assert result.extraction_status == "unsupported"
    assert result.errors[0].error_code == "XLSX_UNSUPPORTED_RESOURCE_METADATA"


def test_xlsx_mime_fallback_parser_accepts_unknown_resource_type(tmp_path):
    path = tmp_path / "mime-fallback.xlsx"
    Workbook().save(path)
    parser = XLSXParser(base_dir=tmp_path)
    resource = _resource(path, resource_type="unknown")
    registry = ParserRegistry()
    registry.register(parser)

    selection = registry.select(resource)

    assert selection.selected
    assert selection.parser is parser
    result = parser.parse(resource, resource_id=RESOURCE_ID)
    assert result.extraction_status == "success"
