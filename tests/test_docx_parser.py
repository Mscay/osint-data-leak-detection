from __future__ import annotations

from pathlib import Path
import zipfile
import warnings

from docx import Document
import pytest

import osint.processing.parsers.office_utils as office_utils
import osint.processing.parsers.docx as docx_module
from osint.processing.models import CollectionInput
from osint.processing.parsers import DOCXParser, ParserRegistry


RESOURCE_ID = "2f1c1d57-3c22-4efb-8ec2-4e51b063c095"
DOCX_MIME_TYPE = (
    "application/vnd.openxmlformats-officedocument."
    "wordprocessingml.document"
)


def _resource(
    path: Path,
    *,
    resource_type: str = "docx",
    content_type: str = DOCX_MIME_TYPE,
) -> CollectionInput:
    return CollectionInput(
        source_url="https://example.test/document.docx",
        final_url="https://example.test/document.docx",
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
        raw_record={"source_url": "https://example.test/document.docx"},
    )


def _parse(
    path: Path,
    *,
    resource_type: str = "docx",
    content_type: str = DOCX_MIME_TYPE,
):
    parser = DOCXParser(base_dir=path.parent)
    return parser.parse(
        _resource(path, resource_type=resource_type, content_type=content_type),
        resource_id=RESOURCE_ID,
    )


def _write_docx(path: Path) -> None:
    document = Document()
    document.save(str(path))


def _rewrite_archive(path: Path, replacement) -> None:
    temporary_path = path.with_suffix(".rewritten.docx")
    with zipfile.ZipFile(path, "r") as source, zipfile.ZipFile(
        temporary_path,
        "w",
    ) as target:
        for entry in source.infolist():
            contents = replacement(entry.filename, source.read(entry.filename))
            target.writestr(entry, contents)
    temporary_path.replace(path)


def _add_text_box(path: Path, content: bytes) -> None:
    textbox = (
        b"<w:p><w:r><w:txbxContent>"
        b"<w:p><w:r><w:t>" + content + b"</w:t></w:r></w:p>"
        b"</w:txbxContent></w:r></w:p>"
    )
    _rewrite_archive(
        path,
        lambda name, data: (
            data.replace(b"</w:body>", textbox + b"</w:body>")
            if name == "word/document.xml"
            else data
        ),
    )


def _add_foreign_text_box_named_element(path: Path, text: bytes) -> None:
    foreign_element = (
        b"<x:txbxContent><x:t>" + text + b"</x:t></x:txbxContent>"
    )

    def add_foreign_element(name: str, data: bytes) -> bytes:
        if name != "word/document.xml":
            return data
        data = data.replace(
            b"<w:document",
            b'<w:document xmlns:x="urn:foreign-extension"',
            1,
        )
        return data.replace(b"</w:body>", foreign_element + b"</w:body>")

    _rewrite_archive(path, add_foreign_element)


def _add_duplicate_member(path: Path, member_name: str) -> None:
    temporary_path = path.with_suffix(".duplicate.docx")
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


def test_docx_preserves_paragraph_heading_table_order_and_offsets(tmp_path):
    path = tmp_path / "ordered.docx"
    document = Document()
    document.add_paragraph("Before")
    document.add_heading("Tiếng Việt", level=2)
    table = document.add_table(rows=1, cols=2)
    table.cell(0, 0).text = "first"
    table.cell(0, 1).text = "second"
    document.add_paragraph("After")
    document.save(path)

    result = _parse(path)
    extracted = result.documents[0]

    assert result.extraction_status == "success"
    assert extracted.text == "Before\nTiếng Việt\nfirst\nsecond\nAfter"
    assert [block["kind"] for block in extracted.blocks] == [
        "paragraph",
        "heading",
        "paragraph",
        "paragraph",
        "paragraph",
    ]
    assert extracted.structured_data == [{
        "kind": "heading",
        "level": 2,
        "text": "Tiếng Việt",
        "locator": {
            "part": "word/document.xml",
            "paragraph_index": 2,
        },
    }]
    for block in extracted.blocks:
        assert extracted.text[block["start"]:block["end"]] in {
            "Before", "Tiếng Việt", "first", "second", "After",
        }


def test_docx_preserves_two_tables_interleaved_with_three_paragraphs(tmp_path):
    path = tmp_path / "interleaved.docx"
    document = Document()
    document.add_paragraph("Paragraph A")
    first_table = document.add_table(rows=1, cols=1)
    first_table.cell(0, 0).text = "Table A"
    document.add_paragraph("Paragraph B")
    second_table = document.add_table(rows=1, cols=1)
    second_table.cell(0, 0).text = "Table B"
    document.add_paragraph("Paragraph C")
    document.save(path)

    extracted = _parse(path).documents[0]
    expected_text = "Paragraph A\nTable A\nParagraph B\nTable B\nParagraph C"
    expected_blocks = [
        ("Paragraph A", 0, 11),
        ("Table A", 12, 19),
        ("Paragraph B", 20, 31),
        ("Table B", 32, 39),
        ("Paragraph C", 40, 51),
    ]

    assert extracted.text == expected_text
    assert len(extracted.tables) == 2
    assert [
        table["rows"][0]["cells"][0]["text"] for table in extracted.tables
    ] == ["Table A", "Table B"]
    assert [
        (extracted.text[block["start"]:block["end"]], block["start"], block["end"])
        for block in extracted.blocks
    ] == expected_blocks


def test_docx_reports_nonempty_text_box_as_partial_success(tmp_path):
    path = tmp_path / "textbox.docx"
    Document().save(path)
    _add_text_box(path, b"Text box content")

    result = _parse(path)

    assert result.extraction_status == "partial_success"
    assert result.documents[0].text == ""
    assert len(result.errors) == 1
    assert result.errors[0].error_code == "DOCX_TEXT_BOX_NOT_EXTRACTED"
    assert result.errors[0].severity == "warning"
    assert result.errors[0].locator == {
        "part": "word/document.xml",
        "element": "txbxContent",
    }


def test_docx_empty_text_box_does_not_report_lost_text(tmp_path):
    path = tmp_path / "empty-textbox.docx"
    Document().save(path)
    _add_text_box(path, b"")

    result = _parse(path)

    assert result.extraction_status == "success"
    assert result.errors == []


def test_docx_without_text_box_remains_successful(tmp_path):
    path = tmp_path / "without-textbox.docx"
    document = Document()
    document.add_paragraph("Body")
    document.save(path)

    result = _parse(path)

    assert result.extraction_status == "success"
    assert result.documents[0].text == "Body"
    assert result.errors == []


def test_docx_ignores_foreign_namespace_textbox_named_element(tmp_path):
    path = tmp_path / "foreign-textbox.docx"
    Document().save(path)
    _add_foreign_text_box_named_element(path, b"foreign namespace text")

    result = _parse(path)

    assert result.extraction_status == "success"
    assert result.documents[0].text == ""
    assert result.errors == []


def test_docx_warns_for_word_textbox_but_ignores_foreign_namespace_element(
    tmp_path,
):
    path = tmp_path / "mixed-textboxes.docx"
    Document().save(path)
    _add_text_box(path, b"Word text")
    _add_foreign_text_box_named_element(path, b"foreign text")

    result = _parse(path)

    assert result.extraction_status == "partial_success"
    assert result.errors[0].error_code == "DOCX_TEXT_BOX_NOT_EXTRACTED"
    assert len(result.errors) == 1


def test_docx_rejects_duplicate_document_parts_before_loading(
    tmp_path,
    monkeypatch,
):
    path = tmp_path / "duplicate-document.docx"
    Document().save(path)
    assert _parse(path).extraction_status == "success"
    _add_duplicate_member(path, "word/document.xml")

    def unexpected_load(*args, **kwargs):
        del args, kwargs
        raise AssertionError("Duplicate ZIP members must be rejected before loading")

    monkeypatch.setattr(docx_module, "load_document", unexpected_load)
    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "DOCX_DUPLICATE_ARCHIVE_MEMBER"


def test_docx_rejects_malformed_package_before_calling_library_loader(
    tmp_path,
    monkeypatch,
):
    path = tmp_path / "malformed-package.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "[Content_Types].xml",
            '<Types><Default Extension="xml" ContentType="application/xml"/>'
            "</Types>",
        )
        archive.writestr("word/document.xml", "<document><body/></document>")

    def unexpected_load(*args, **kwargs):
        del args, kwargs
        raise AssertionError("Malformed package must fail structural preflight")

    monkeypatch.setattr(docx_module, "load_document", unexpected_load)
    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "DOCX_CORRUPT_FILE"


def test_docx_rejects_wrong_document_root_before_loading(tmp_path, monkeypatch):
    path = tmp_path / "wrong-root.docx"
    Document().save(path)
    _rewrite_archive(
        path,
        lambda name, data: (
            data.replace(b"<w:document", b"<w:wrongDocument", 1)
            .replace(b"</w:document>", b"</w:wrongDocument>", 1)
            if name == "word/document.xml"
            else data
        ),
    )

    def unexpected_load(*args, **kwargs):
        del args, kwargs
        raise AssertionError("Invalid roots must fail preflight")

    monkeypatch.setattr(docx_module, "load_document", unexpected_load)
    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "DOCX_CORRUPT_FILE"


def test_docx_rejects_missing_required_document_part(tmp_path, monkeypatch):
    path = tmp_path / "missing-document-part.docx"
    source_path = tmp_path / "source.docx"
    Document().save(source_path)
    with zipfile.ZipFile(source_path) as source, zipfile.ZipFile(path, "w") as target:
        for entry in source.infolist():
            if entry.filename != "word/document.xml":
                target.writestr(entry, source.read(entry.filename))

    def unexpected_load(*args, **kwargs):
        del args, kwargs
        raise AssertionError("Missing required parts must fail before loading")

    monkeypatch.setattr(docx_module, "load_document", unexpected_load)
    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "DOCX_INVALID_FILE"


@pytest.mark.parametrize(
    ("exception", "expected_code"),
    [
        (PermissionError("denied"), "DOCX_FILE_ACCESS_DENIED"),
        (FileNotFoundError("vanished"), "DOCX_FILE_NOT_FOUND"),
        (OSError("read failure"), "DOCX_FILE_ACCESS_ERROR"),
    ],
)
def test_docx_classifies_loader_io_errors_as_access_errors(
    tmp_path,
    monkeypatch,
    exception,
    expected_code,
):
    path = tmp_path / "loader-io-error.docx"
    Document().save(path)

    def fail_loading(*args, **kwargs):
        del args, kwargs
        raise exception

    monkeypatch.setattr(docx_module, "load_document", fail_loading)
    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == expected_code


@pytest.mark.parametrize(
    ("exception", "expected_code"),
    [
        (PermissionError("denied during preflight"), "DOCX_FILE_ACCESS_DENIED"),
        (FileNotFoundError("vanished during preflight"), "DOCX_FILE_NOT_FOUND"),
        (OSError("read failure during preflight"), "DOCX_FILE_ACCESS_ERROR"),
    ],
)
def test_docx_classifies_preflight_io_errors_as_access_errors(
    tmp_path,
    monkeypatch,
    exception,
    expected_code,
):
    path = tmp_path / "preflight-io-error.docx"
    Document().save(path)

    def fail_inspection(_path):
        raise exception

    monkeypatch.setattr(docx_module, "_inspect_docx_xml_parts", fail_inspection)
    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == expected_code


@pytest.mark.parametrize(
    "exception",
    [
        RuntimeError("internal"),
        AttributeError("internal"),
        ValueError("internal"),
    ],
)
def test_docx_does_not_convert_programming_errors_to_corrupt_file(
    tmp_path,
    monkeypatch,
    exception,
):
    path = tmp_path / "loader-programming-error.docx"
    Document().save(path)

    def fail_loading(*args, **kwargs):
        del args, kwargs
        raise exception

    monkeypatch.setattr(docx_module, "load_document", fail_loading)

    with pytest.raises(type(exception), match="internal"):
        _parse(path)


def test_docx_extracts_multiple_tables_empty_cells_and_merged_cells(tmp_path):
    path = tmp_path / "tables.docx"
    document = Document()
    first = document.add_table(rows=2, cols=2)
    first.cell(0, 0).text = "Tên"
    first.cell(0, 1).text = "Giá trị"
    first.cell(1, 0).text = "Hà Nội"
    second = document.add_table(rows=1, cols=2)
    second.cell(0, 0).merge(second.cell(0, 1)).text = "Merged"
    document.save(path)

    extracted = _parse(path).documents[0]

    assert len(extracted.tables) == 2
    assert extracted.tables[0]["rows"][1]["cells"][1]["text"] == ""
    assert extracted.tables[0]["rows"][1]["cells"][0]["text"] == "Hà Nội"
    merged_cell = extracted.tables[1]["rows"][0]["cells"][0]
    assert merged_cell["text"] == "Merged"
    assert merged_cell["colspan"] == 2
    assert merged_cell["merged"] is True


def test_docx_preserves_vertical_merges_and_nested_tables(tmp_path):
    path = tmp_path / "nested.docx"
    document = Document()
    table = document.add_table(rows=2, cols=2)
    table.cell(0, 0).merge(table.cell(1, 0)).text = "vertical"
    table.cell(0, 1).text = "top"
    table.cell(1, 1).text = "bottom"
    parent_cell = table.cell(1, 1)
    nested_table = parent_cell.add_table(rows=1, cols=1)
    nested_table.cell(0, 0).text = "nested"
    document.save(path)

    extracted = _parse(path).documents[0]

    assert extracted.tables[0]["rows"][0]["cells"][0]["vertical_merge"] == "restart"
    assert extracted.tables[0]["rows"][1]["cells"][0]["vertical_merge"] == "continue"
    assert len(extracted.tables) == 2
    assert extracted.tables[1]["rows"][0]["cells"][0]["text"] == "nested"


def test_docx_reports_header_content_not_extracted(tmp_path):
    path = tmp_path / "header.docx"
    document = Document()
    document.sections[0].header.paragraphs[0].text = "Header text"
    document.add_paragraph("Body text")
    document.save(path)

    result = _parse(path)

    assert result.extraction_status == "partial_success"
    assert result.documents[0].text == "Body text"
    assert result.errors[0].error_code == "DOCX_CONTENT_NOT_EXTRACTED"
    locator = result.errors[0].locator
    assert locator is not None
    assert any(
        part.startswith("word/header")
        for part in locator["parts"]
    )


def test_docx_reads_core_properties_without_inventing_values(tmp_path):
    path = tmp_path / "metadata.docx"
    document = Document()
    document.core_properties.title = "Incident notes"
    document.core_properties.author = "Analyst"
    document.save(path)

    result = _parse(path)

    assert result.metadata["docx"]["core_properties"]["title"] == "Incident notes"
    assert result.metadata["docx"]["core_properties"]["author"] == "Analyst"
    assert "subject" not in result.metadata["docx"]["core_properties"]


def test_docx_empty_document_is_successful_and_empty(tmp_path):
    path = tmp_path / "empty-document.docx"
    _write_docx(path)

    result = _parse(path)

    assert result.extraction_status == "success"
    assert result.documents[0].text == ""
    assert result.documents[0].blocks == []


def test_docx_reports_missing_empty_invalid_and_corrupt_files(tmp_path):
    missing = _parse(tmp_path / "missing.docx")
    empty_path = tmp_path / "empty.docx"
    empty_path.write_bytes(b"")
    empty = _parse(empty_path)
    invalid_path = tmp_path / "invalid.docx"
    invalid_path.write_bytes(b"not an Office package")
    invalid = _parse(invalid_path)
    corrupt_path = tmp_path / "corrupt.docx"
    with zipfile.ZipFile(corrupt_path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<document>")
    corrupt = _parse(corrupt_path)

    assert missing.errors[0].error_code == "DOCX_FILE_NOT_FOUND"
    assert empty.errors[0].error_code == "DOCX_EMPTY_FILE"
    assert invalid.errors[0].error_code == "DOCX_INVALID_FILE"
    assert corrupt.errors[0].error_code == "DOCX_CORRUPT_FILE"


def test_docx_rejects_encrypted_or_legacy_compound_documents(tmp_path):
    path = tmp_path / "encrypted.docx"
    path.write_bytes(bytes.fromhex("D0CF11E0A1B11AE1") + b"encrypted")

    result = _parse(path)

    assert result.extraction_status == "unsupported"
    assert result.errors[0].error_code == "DOCX_ENCRYPTED_OR_LEGACY_FORMAT"


def test_docx_reports_permission_denied_as_file_access_error(tmp_path, monkeypatch):
    path = tmp_path / "unreadable.docx"
    Document().save(path)

    def deny_open(self, *args, **kwargs):
        del self, args, kwargs
        raise PermissionError

    monkeypatch.setattr(Path, "open", deny_open)

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "DOCX_FILE_ACCESS_DENIED"


def test_docx_reports_resource_limits_instead_of_silent_truncation(
    tmp_path,
    monkeypatch,
):
    path = tmp_path / "limited.docx"
    document = Document()
    document.add_paragraph("first")
    document.add_paragraph("second")
    document.save(path)
    monkeypatch.setattr(docx_module, "MAX_OFFICE_CONTENT_UNITS", 1)

    def unexpected_load(*args, **kwargs):
        del args, kwargs
        raise AssertionError("DOCX loading must follow resource preflight")

    monkeypatch.setattr(docx_module, "load_document", unexpected_load)
    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.documents == []
    assert result.errors[0].error_code == "DOCX_RESOURCE_LIMIT_EXCEEDED"


def test_docx_rejects_oversized_source_file_before_parsing(tmp_path, monkeypatch):
    path = tmp_path / "too-large.docx"
    Document().save(path)
    monkeypatch.setattr(office_utils, "MAX_OFFICE_FILE_BYTES", 1)

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "DOCX_RESOURCE_LIMIT_EXCEEDED"


def test_docx_rejects_inconsistent_resource_metadata(tmp_path):
    path = tmp_path / "mismatch.docx"
    Document().save(path)

    result = _parse(path, content_type="application/pdf")

    assert result.extraction_status == "unsupported"
    assert result.errors[0].error_code == "DOCX_UNSUPPORTED_RESOURCE_METADATA"


def test_docx_mime_fallback_parser_accepts_unknown_resource_type(tmp_path):
    path = tmp_path / "mime-fallback.docx"
    _write_docx(path)
    parser = DOCXParser(base_dir=tmp_path)
    resource = _resource(path, resource_type="unknown")
    registry = ParserRegistry()
    registry.register(parser)

    selection = registry.select(resource)

    assert selection.selected
    assert selection.parser is parser
    result = parser.parse(resource, resource_id=RESOURCE_ID)
    assert result.extraction_status == "success"
