"""P25 – kiểm thử Detection Input Adapter."""

from __future__ import annotations

from typing import Any

import pytest

from osint.detection.detection_input import (
    COVERAGE_COMPLETE,
    COVERAGE_NOT_SCANNED,
    COVERAGE_PARTIAL,
    REASON_NO_CONTENT_UNITS,
    DetectionInput,
    DetectionUnit,
    build_detection_input,
    resolve_metadata_field,
)
from osint.processing.models import (
    ContentUnit,
    ParserInfo,
    ProcessedResource,
    RawExtraction,
    RawExtractionDocument,
    RawExtractionSource,
)

RESOURCE_ID = "123e4567-e89b-42d3-a456-426614174000"
SHA256 = "a" * 64
P22_AUTHOR_PATHS = [
    "document.pdf.author",
    "document.pdf.creator",
    "document.docx.core_properties.author",
    "document.docx.core_properties.last_modified_by",
    "document.xlsx.creator",
    "document.xlsx.last_modified_by",
]


def text_unit(content_id: str = f"{RESOURCE_ID}:page-1:text", text: str | None = "Aé🙂B", **overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "content_id": content_id,
        "kind": "text",
        "text": text,
        "data": None,
        "locator": {"page": 1},
        "source_document_id": "page-1",
    }
    values.update(overrides)
    return ContentUnit(**values).to_dict()


def raw_extraction() -> RawExtraction:
    document = RawExtractionDocument(
        document_id="page-1",
        kind="page",
        ordinal=1,
        locator={"page": 1},
        text="Aé🙂B",
        blocks=[{"block_id": "b1", "kind": "paragraph", "start": 1, "end": 3}],
        tables=[],
        links=[],
        structured_data=[],
    )
    return RawExtraction(
        source=RawExtractionSource(resource_id=RESOURCE_ID, file_type="pdf", mime_type="application/pdf"),
        parser=ParserInfo(name="pdf", version="1.0"),
        extraction_status="success",
        documents=[document],
        metadata={"title": "Example"},
        errors=[],
    )


def make_resource(**overrides: Any) -> ProcessedResource:
    values: dict[str, Any] = {
        "schema_version": "1.0",
        "resource_id": RESOURCE_ID,
        "source": {
            "source_url": "https://example.test/report.pdf",
            "final_url": "https://example.test/archive/report.pdf",
            "discovery_input": "output/discovery_results.json",
            "discovered_from": "https://example.test/",
            "discovery_method": "html_link",
            "collection_run_id": None,
            "collected_at": "2026-10-31T10:37:01+00:00",
        },
        "file": {
            "file_name": "report.pdf",
            "file_path": "output/collected/documents/report.pdf",
            "file_type": "pdf",
            "mime_type": "application/pdf",
            "file_size": 1234,
            "http_status": 200,
        },
        "hash": {"algorithm": None, "value": None},
        "deduplication": {"status": "skipped", "is_duplicate": None, "duplicate_of": None},
        "processing_provenance": {"extraction_reused": False, "reused_from_resource_id": None},
        "metadata": {"http": {}, "document": {}, "normalized": {}},
        "raw_extraction": raw_extraction().to_dict(),
        "content": {"units": [text_unit()]},
        "status": {
            "processing": "success",
            "extraction": "success",
            "started_at": "2026-10-31T10:37:01+00:00",
            "completed_at": "2026-10-31T10:37:02+00:00",
        },
        "errors": [],
    }
    values.update(overrides)
    return ProcessedResource.from_dict(values)


def status(processing: str, extraction: str) -> dict[str, Any]:
    return {
        "processing": processing,
        "extraction": extraction,
        "started_at": "2026-10-31T10:37:01+00:00",
        "completed_at": "2026-10-31T10:37:02+00:00",
    }


def error(code: str, severity: str = "error", stage: str = "parse") -> dict[str, Any]:
    return {"error_code": code, "message": "m", "stage": stage, "severity": severity, "recoverable": True, "locator": None}


# ------------------------------------------------------------------ trường cơ bản


def test_basic_fields_are_copied() -> None:
    inp = build_detection_input(make_resource())
    assert isinstance(inp, DetectionInput)
    assert inp.resource_id == RESOURCE_ID
    assert inp.source_url == "https://example.test/report.pdf"
    assert inp.final_url == "https://example.test/archive/report.pdf"
    assert inp.base_url == "https://example.test/archive/report.pdf"
    assert inp.local_file_name == "report.pdf"
    assert inp.file_type == "pdf"
    assert inp.mime_type == "application/pdf"
    assert inp.content_hash is None
    assert inp.coverage == COVERAGE_COMPLETE
    assert inp.reasons == ()


def test_content_hash_includes_algorithm() -> None:
    inp = build_detection_input(make_resource(hash={"algorithm": "sha256", "value": SHA256}))
    assert inp.content_hash == f"sha256:{SHA256}"


def test_base_url_falls_back_to_source_url_then_none() -> None:
    source = {
        "source_url": "https://example.test/a.pdf",
        "final_url": None,
        "discovery_input": None,
        "discovered_from": None,
        "discovery_method": None,
        "collection_run_id": None,
        "collected_at": None,
    }
    assert build_detection_input(make_resource(source=source)).base_url == "https://example.test/a.pdf"
    source["source_url"] = None
    inp = build_detection_input(make_resource(source=source))
    assert inp.base_url is None and inp.source_url is None and inp.final_url is None


def test_missing_file_name_and_type_are_none() -> None:
    file_info = {"file_name": None, "file_path": None, "file_type": None, "mime_type": None, "file_size": None, "http_status": None}
    inp = build_detection_input(make_resource(file=file_info))
    assert inp.local_file_name is None and inp.file_type is None and inp.mime_type is None


def test_filesystem_path_and_raw_extraction_are_not_exposed() -> None:
    inp = build_detection_input(make_resource())
    for name in ("file_path", "storage_path", "raw_extraction", "file"):
        assert not hasattr(inp, name)
    assert "output/collected" not in repr(inp)


def test_input_is_frozen_and_equal_when_rebuilt() -> None:
    resource = make_resource()
    first = build_detection_input(resource)
    assert first == build_detection_input(resource)
    with pytest.raises(AttributeError):
        first.coverage = "x"  # type: ignore[misc]
    assert isinstance(first.units, tuple) and isinstance(first.reasons, tuple)


def test_rejects_wrong_type() -> None:
    with pytest.raises(TypeError):
        build_detection_input({"resource_id": "x"})  # type: ignore[arg-type]


def test_resource_is_not_modified() -> None:
    resource = make_resource()
    before = resource.to_dict()
    inp = build_detection_input(resource)
    assert resource.to_dict() == before
    assert inp.units  # có dữ liệu để chắc chắn đã đọc


# ------------------------------------------------------------------ units


def structured_unit(content_id: str, data: Any, **overrides: Any) -> dict[str, Any]:
    return text_unit(content_id, text=None, kind="structured_data", data=data, **overrides)


def test_unit_kinds_and_indexes_preserved() -> None:
    units = [
        text_unit(f"{RESOURCE_ID}:page-1:t1"),
        text_unit(f"{RESOURCE_ID}:page-1:m", text=None, kind="metadata", data={"k": "v"}, source_document_id=None, locator=None),
        text_unit(f"{RESOURCE_ID}:page-1:tb", text=None, kind="table", data={"kind": "csv", "rows": []}),
        structured_unit(f"{RESOURCE_ID}:page-1:sd", {"kind": "json_value", "value": {"a": 1}}),
    ]
    inp = build_detection_input(make_resource(content={"units": units}))
    assert [(u.index, u.kind) for u in inp.units] == [(0, "text"), (2, "table"), (3, "structured_data")]
    assert all(isinstance(u, DetectionUnit) for u in inp.units)


def test_unit_fields_and_locator_are_carried() -> None:
    inp = build_detection_input(make_resource())
    (unit,) = inp.units
    assert unit.text == "Aé🙂B"
    assert unit.data is None
    assert dict(unit.locator or {}) == {"page": 1}
    assert unit.source_document_id == "page-1"


def test_unit_data_is_a_copy() -> None:
    data = {"kind": "json_value", "value": {"a": ["x"]}}
    resource = make_resource(content={"units": [structured_unit(f"{RESOURCE_ID}:page-1:sd", data)]})
    inp = build_detection_input(resource)
    inp.units[0].data["value"]["a"].append("y")
    assert resource.content.units[0].data == {"kind": "json_value", "value": {"a": ["x"]}}


def test_unit_locator_is_read_only() -> None:
    inp = build_detection_input(make_resource())
    with pytest.raises(TypeError):
        inp.units[0].locator["page"] = 2  # type: ignore[index]


def test_text_is_not_normalized_by_adapter() -> None:
    nfd = "Nguyễn"
    resource = make_resource(content={"units": [text_unit(text=nfd)]})
    assert build_detection_input(resource).units[0].text == nfd


# ------------------------------------------------------------------ coverage


def test_coverage_complete_with_warning_only() -> None:
    resource = make_resource(errors=[error("CONTENT_SYNTHETIC_SEPARATOR", severity="warning", stage="content")])
    inp = build_detection_input(resource)
    assert inp.coverage == COVERAGE_COMPLETE
    assert inp.reasons == ()


def test_coverage_partial_from_processing_status() -> None:
    inp = build_detection_input(make_resource(status=status("partial", "partial_success")))
    assert inp.coverage == COVERAGE_PARTIAL
    assert inp.reasons == ("processing:partial", "extraction:partial_success")


@pytest.mark.parametrize("code", ["CONTENT_RESOURCE_LIMIT", "XLSX_RESOURCE_LIMIT_EXCEEDED", "HTML_TABLE_LIMIT_EXCEEDED", "NUMERIC_LIMIT_EXCEEDED"])
def test_limit_error_makes_coverage_partial_even_when_success(code: str) -> None:
    for severity in ("warning", "error"):
        inp = build_detection_input(make_resource(errors=[error(code, severity=severity)]))
        assert inp.coverage == COVERAGE_PARTIAL
        assert inp.reasons == (f"error:{code}",)


def test_error_severity_makes_coverage_partial() -> None:
    inp = build_detection_input(make_resource(errors=[error("PDF_PAGE_EXTRACTION_FAILED")]))
    assert inp.coverage == COVERAGE_PARTIAL
    assert inp.reasons == ("error:PDF_PAGE_EXTRACTION_FAILED",)


def test_reasons_are_deduplicated_in_order() -> None:
    resource = make_resource(
        status=status("partial", "success"),
        errors=[error("CONTENT_RESOURCE_LIMIT"), error("CONTENT_RESOURCE_LIMIT"), error("PDF_OCR_FAILED")],
    )
    assert build_detection_input(resource).reasons == (
        "processing:partial",
        "error:CONTENT_RESOURCE_LIMIT",
        "error:PDF_OCR_FAILED",
    )


def test_skipped_resource_is_not_scanned_but_keeps_url_and_name() -> None:
    resource = make_resource(
        status=status("skipped", "skipped"),
        errors=[error("PROCESSING_INELIGIBLE", stage="intake")],
        content={"units": []},
        raw_extraction=None,
    )
    inp = build_detection_input(resource)
    assert inp.coverage == COVERAGE_NOT_SCANNED
    assert inp.reasons == (
        "processing:skipped",
        "extraction:skipped",
        "error:PROCESSING_INELIGIBLE",
        REASON_NO_CONTENT_UNITS,
    )
    assert inp.source_url == "https://example.test/report.pdf"
    assert inp.local_file_name == "report.pdf"
    assert inp.units == ()


def test_failed_without_units_is_not_scanned() -> None:
    resource = make_resource(status=status("failed", "failed"), errors=[error("PARSER_ERROR")], content={"units": []}, raw_extraction=None)
    inp = build_detection_input(resource)
    assert inp.coverage == COVERAGE_NOT_SCANNED
    assert "processing:failed" in inp.reasons


def test_failed_with_units_is_partial() -> None:
    inp = build_detection_input(make_resource(status=status("failed", "failed")))
    assert inp.coverage == COVERAGE_PARTIAL
    assert inp.reasons == ("processing:failed", "extraction:failed")


def test_success_without_units_is_not_scanned() -> None:
    inp = build_detection_input(make_resource(content={"units": []}))
    assert inp.coverage == COVERAGE_NOT_SCANNED
    assert inp.reasons == (REASON_NO_CONTENT_UNITS,)


def test_only_non_scannable_units_means_not_scanned() -> None:
    meta_only = text_unit(f"{RESOURCE_ID}:page-1:m", text=None, kind="metadata", data={"k": "v"}, source_document_id=None, locator=None)
    inp = build_detection_input(make_resource(content={"units": [meta_only]}))
    assert inp.coverage == COVERAGE_NOT_SCANNED


@pytest.mark.parametrize("processing,extraction", [("weird", "success"), ("success", "weird"), ("unknown", "unknown")])
def test_unknown_status_values_are_never_complete(processing: str, extraction: str) -> None:
    inp = build_detection_input(make_resource(status=status(processing, extraction)))
    assert inp.coverage == COVERAGE_PARTIAL
    assert any(reason.startswith(("processing:", "extraction:")) for reason in inp.reasons)


# ------------------------------------------------------------------ metadata


def doc_metadata() -> dict[str, Any]:
    return {
        "http": {"content_type": "application/pdf"},
        "document": {
            "pdf": {"author": "Nguyễn Văn A", "creator": "Word", "keywords": ["a", "", 1, "b"], "pages": 3, "empty": ""},
            "docx": {"core_properties": {"author": "Trần B", "last_modified_by": "Lê C"}},
            "xlsx": {"creator": "Phạm D", "last_modified_by": "Hoàng E"},
        },
        "normalized": {},
    }


def test_metadata_is_copied_and_read_only() -> None:
    metadata = doc_metadata()
    resource = make_resource(metadata=metadata)
    inp = build_detection_input(resource)
    metadata["document"]["pdf"]["author"] = "changed"
    assert resolve_metadata_field(inp, "document.pdf.author") == ("Nguyễn Văn A",)
    with pytest.raises(TypeError):
        inp.metadata["document"]["x"] = 1  # type: ignore[index]
    with pytest.raises(TypeError):
        inp.metadata["extra"] = {}  # type: ignore[index]
    assert set(inp.metadata) == {"http", "document", "normalized"}


def test_resolve_all_p22_author_paths() -> None:
    inp = build_detection_input(make_resource(metadata=doc_metadata()))
    values = {path: resolve_metadata_field(inp, path) for path in P22_AUTHOR_PATHS}
    assert values == {
        "document.pdf.author": ("Nguyễn Văn A",),
        "document.pdf.creator": ("Word",),
        "document.docx.core_properties.author": ("Trần B",),
        "document.docx.core_properties.last_modified_by": ("Lê C",),
        "document.xlsx.creator": ("Phạm D",),
        "document.xlsx.last_modified_by": ("Hoàng E",),
    }


def test_resolve_missing_empty_and_non_string_values() -> None:
    inp = build_detection_input(make_resource(metadata=doc_metadata()))
    assert resolve_metadata_field(inp, "document.pdf.keywords") == ("a", "b")
    for path in ("document.pdf.pages", "document.pdf.empty", "document.pdf.missing", "document.nothing.author", "document.pdf", "document.pdf.author.deeper", "normalized.title", "http.nothing"):
        assert resolve_metadata_field(inp, path) == ()


def test_resolve_http_root() -> None:
    inp = build_detection_input(make_resource(metadata=doc_metadata()))
    assert resolve_metadata_field(inp, "http.content_type") == ("application/pdf",)


def test_resolve_with_empty_metadata() -> None:
    inp = build_detection_input(make_resource())
    for path in P22_AUTHOR_PATHS:
        assert resolve_metadata_field(inp, path) == ()


@pytest.mark.parametrize("path", ["", "pdf.author", "metadata.document.pdf.author", "document..author", ".document", "document.", "Document.pdf.author"])
def test_resolve_rejects_invalid_path(path: str) -> None:
    inp = build_detection_input(make_resource())
    with pytest.raises(ValueError):
        resolve_metadata_field(inp, path)


def test_resolve_rejects_non_string_path() -> None:
    inp = build_detection_input(make_resource())
    with pytest.raises(TypeError):
        resolve_metadata_field(inp, None)  # type: ignore[arg-type]
