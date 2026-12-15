import copy
import json
import fitz
import pytest
from docx import Document
from openpyxl import Workbook

from osint.processing.metadata_extractor import MetadataExtractionResult, extract_metadata
from osint.processing.models import (
    CollectionInput,
    ErrorInfo,
    Metadata,
    ParserInfo,
    ProcessedResource,
    RawExtraction,
    RawExtractionSource,
)
from osint.processing.parsers import (
    CSVParser, DOCXParser, HTMLParser, JSONParser, PDFParser, TXTParser, XLSXParser,
)


RESOURCE_ID = "2f1c1d57-3c22-4efb-8ec2-4e51b063c095"
OTHER_ID = "8b0af0e0-c08c-4c33-9a65-3f692be1a6bf"


def collection(**overrides):
    values = {
        "source_url": "https://example.test/file",
        "final_url": "https://example.test/file",
        "discovered_from": None,
        "discovery_method": "seed",
        "discovery_input": None,
        "collected_at": "2026-01-01T00:00:00Z",
        "file_name": "file.txt",
        "storage_path": "file.txt",
        "content_type": "text/plain; charset=utf-8",
        "resource_type": "txt",
        "file_size": 30,
        "http_status": 200,
        "content_length": 45,
        "collection_status": "success",
        "validation_errors": [],
        "storage_path_status": "accessible",
        "eligible_for_processing": True,
        "ineligibility_reasons": [],
        "raw_record": {"http_headers": {"X-Private": "not used"}},
    }
    values.update(overrides)
    return CollectionInput(**values)


def raw(name, metadata, *, status="success", source_id=RESOURCE_ID):
    return RawExtraction(
        source=RawExtractionSource(resource_id=source_id, file_type=name, mime_type="text/plain"),
        parser=ParserInfo(name=name, version="1.0"),
        extraction_status=status,
        metadata=metadata,
    )


def extract(input_raw=None, *, input_collection=None, existing=None):
    return extract_metadata(
        input_collection if input_collection is not None else collection(),
        input_raw,
        existing=existing if existing is not None else Metadata(),
    )


def test_http_fields_and_missing_values_without_fabricated_headers():
    result = extract()
    assert result.metadata.http == {
        "content_type": "text/plain; charset=utf-8", "content_length": 45, "http_status": 200,
    }
    assert result.metadata.document == {}
    assert result.errors == []
    missing = collection(
        content_type=None, content_length=None, http_status=None,
        eligible_for_processing=False,
    )
    assert extract(input_collection=missing).metadata.http == {}


@pytest.mark.parametrize(("name", "fields"), [
    ("html", {"title": "", "title_locator": None, "encoding": "utf-8",
              "encoding_source": "fallback", "encoding_confidence": "high"}),
    ("pdf", {"title": "Report", "author": "A", "subject": "B", "creator": "C",
             "producer": "D", "creation_date": "D:20260101", "modification_date": "D:20260102",
             "pdf_version": "PDF 1.7", "is_encrypted": False, "page_count": 1}),
    ("docx", {"core_properties": {"title": "Report", "author": "A", "revision": 2,
                                  "created": "2026-01-01T00:00:00"},
              "unsupported_parts": ["word/comments.xml"]}),
    ("xlsx", {"title": "Workbook", "creator": "B", "created": "2026-01-01T00:00:00",
              "worksheets": [{"name": "Sheet", "state": "visible"}]}),
    ("csv", {"delimiter": ",", "has_header": False, "encoding": "utf-8",
             "encoding_source": "fallback"}),
    ("json", {"encoding": "utf-8", "encoding_source": "fallback"}),
    ("txt", {"encoding": "utf-8", "encoding_source": "http_charset"}),
])
def test_supported_namespaces_and_types_are_preserved(name, fields):
    result = extract(raw(name, {name: fields}))
    assert isinstance(result, MetadataExtractionResult)
    assert result.metadata.document == {name: fields}
    assert result.errors == []
    assert result.metadata.document[name] is not fields


@pytest.mark.parametrize("status", ["success", "partial_success", "failed", "unsupported"])
def test_collects_available_metadata_regardless_of_parser_status(status):
    parsed = raw("pdf", {"pdf": {"is_encrypted": True, "title": "Report"}}, status=status)
    parsed.errors.append(ErrorInfo("PDF_ERROR", "parser error", "parser", "error", True))
    result = extract(parsed)
    assert result.metadata.document == {"pdf": {"is_encrypted": True, "title": "Report"}}
    assert parsed.extraction_status == status
    assert parsed.errors[0].error_code == "PDF_ERROR"
    assert not result.errors


def test_missing_empty_and_explicit_null_are_distinct():
    result = extract(raw("html", {"html": {"title": "", "title_locator": None}}))
    assert result.metadata.document["html"] == {"title": "", "title_locator": None}
    assert extract(raw("html", {"html": {}})).metadata.document == {"html": {}}
    assert extract(raw("html", {})).metadata.document == {}
    invalid = extract(raw("pdf", {"pdf": {"title": None}}))
    assert invalid.metadata.document == {}
    assert [error.error_code for error in invalid.errors] == ["METADATA_INVALID_TYPE"]


def test_nested_conflicts_keep_existing_and_merge_other_fields():
    existing = Metadata(
        http={"content_type": "old/type", "content_length": 45},
        document={"docx": {"core_properties": {"title": "Existing", "author": "A"}}},
        normalized={"nested": ["untouched"]},
    )
    parsed = raw("docx", {"docx": {"core_properties": {
        "title": "New", "author": "A", "subject": "Added",
    }, "unsupported_parts": []}})
    result = extract(parsed, existing=existing)
    assert result.metadata.http["content_type"] == "old/type"
    assert result.metadata.http["http_status"] == 200
    assert result.metadata.document["docx"] == {
        "core_properties": {"title": "Existing", "author": "A", "subject": "Added"},
        "unsupported_parts": [],
    }
    assert result.metadata.normalized == existing.normalized
    assert [(error.error_code, error.locator["path"]) for error in result.errors] == [
        ("METADATA_CONFLICT", ["http", "content_type"]),
        ("METADATA_CONFLICT", ["document", "docx", "core_properties", "title"]),
    ]
    assert extract(parsed, existing=result.metadata).metadata == result.metadata


def test_conflicting_namespace_and_type_sensitive_comparison():
    result = extract(
        raw("pdf", {"pdf": {"is_encrypted": False, "page_count": 1}}),
        existing=Metadata(document={"pdf": {"is_encrypted": 0}}),
    )
    assert result.metadata.document["pdf"] == {"is_encrypted": 0, "page_count": 1}
    assert [error.error_code for error in result.errors] == ["METADATA_CONFLICT"]
    conflict = extract(raw("pdf", {"pdf": {"title": "X"}}), existing=Metadata(document={"pdf": "old"}))
    assert conflict.metadata.document == {"pdf": "old"}
    assert conflict.errors[0].error_code == "METADATA_CONFLICT"


def test_invalid_fields_are_reported_even_when_namespace_conflicts():
    result = extract(
        raw("pdf", {"pdf": {"title": "valid", "page_count": "bad", "unknown": "value"}}),
        existing=Metadata(document={"pdf": "existing"}),
    )
    assert result.metadata.document == {"pdf": "existing"}
    assert {error.error_code for error in result.errors} == {
        "METADATA_CONFLICT", "METADATA_INVALID_TYPE", "METADATA_UNSUPPORTED_FIELD",
    }


def test_bad_unknown_fields_and_namespace_are_reported_without_values():
    parsed = raw("pdf", {
        "pdf": {"title": "Good", "page_count": "secret", "private-value": "secret"},
        "unknown-sensitive-namespace": {"title": "secret"},
        "html": [],
    })
    result = extract(parsed)
    assert result.metadata.document == {"pdf": {"title": "Good"}}
    assert {error.error_code for error in result.errors} == {
        "METADATA_INVALID_TYPE", "METADATA_UNSUPPORTED_FIELD", "METADATA_UNSUPPORTED_NAMESPACE",
    }
    serialized = json.dumps([error.to_dict() for error in result.errors])
    assert "secret" not in serialized
    assert "private-value" not in serialized
    assert "unknown-sensitive-namespace" not in serialized


def test_malformed_nested_and_list_values_do_not_hide_independent_fields():
    parsed = raw("docx", {
        "docx": {
            "core_properties": {"title": "Good", "revision": True, "unknown": "value"},
            "unsupported_parts": [42],
        },
        "xlsx": {"creator": "Valid", "worksheets": [{"name": "A", "state": 1}]},
    })
    result = extract(parsed)
    assert result.metadata.document == {
        "docx": {"core_properties": {"title": "Good"}},
        "xlsx": {"creator": "Valid"},
    }
    assert [error.error_code for error in result.errors].count("METADATA_INVALID_TYPE") == 3
    assert [error.error_code for error in result.errors].count("METADATA_UNSUPPORTED_FIELD") == 1


def test_unrecognized_fields_in_nested_list_are_explicit():
    parsed = raw("xlsx", {"xlsx": {
        "creator": "Valid",
        "worksheets": [{"name": "Sheet", "state": "visible", "private": "secret"}],
    }})
    result = extract(parsed)
    assert result.metadata.document == {"xlsx": {"creator": "Valid"}}
    assert [error.error_code for error in result.errors] == ["METADATA_UNSUPPORTED_FIELD"]
    assert result.errors[0].locator["path"] == ["document", "xlsx", "worksheets", "0"]


def test_mutated_http_metadata_and_outer_object_are_validated():
    input_collection = collection()
    input_collection.content_length = True
    input_collection.http_status = -1
    input_collection.content_type = ""
    parsed = raw("pdf", {})
    parsed.metadata = []
    result = extract(parsed, input_collection=input_collection)
    assert result.metadata.http == {}
    assert len(result.errors) == 4
    assert all(error.error_code == "METADATA_INVALID_TYPE" for error in result.errors)


def test_invalid_api_arguments_raise_type_error():
    with pytest.raises(TypeError, match="collection"):
        extract_metadata(None, None, existing=Metadata())
    with pytest.raises(TypeError, match="raw_extraction"):
        extract_metadata(collection(), {}, existing=Metadata())
    with pytest.raises(TypeError, match="existing"):
        extract_metadata(collection(), None, existing={})


def test_deep_immutability_determinism_and_reused_source():
    input_collection = collection()
    parsed = raw("xlsx", {"xlsx": {"worksheets": [{"name": "Sheet", "state": "visible"}]}},
                 source_id=OTHER_ID)
    existing = Metadata(document={"existing": {"values": [1]}}, normalized={"values": [2]})
    before = copy.deepcopy((input_collection, parsed, existing))
    result = extract_metadata(input_collection, parsed, existing=existing)
    assert result == extract_metadata(input_collection, parsed, existing=existing)
    assert (input_collection, parsed, existing) == before
    result.metadata.document["xlsx"]["worksheets"][0]["name"] = "changed"
    result.metadata.document["existing"]["values"].append(3)
    result.metadata.normalized["values"].append(4)
    assert (input_collection, parsed, existing) == before
    assert parsed.source.resource_id == OTHER_ID


def test_existing_model_serialization_roundtrip():
    result = extract(raw("html", {"html": {"title": "Example", "title_locator": None}}))
    assert Metadata.from_dict(result.metadata.to_dict()) == result.metadata
    processed = ProcessedResource.from_dict({
        "schema_version": "1.0", "resource_id": RESOURCE_ID,
        "source": dict.fromkeys(("source_url", "final_url", "discovery_input", "discovered_from",
                                 "discovery_method", "collection_run_id", "collected_at")),
        "file": dict.fromkeys(("file_name", "file_path", "file_type", "mime_type",
                               "file_size", "http_status")),
        "hash": {"algorithm": None, "value": None},
        "deduplication": {"status": "skipped", "is_duplicate": None, "duplicate_of": None},
        "processing_provenance": {"extraction_reused": False, "reused_from_resource_id": None},
        "metadata": result.metadata.to_dict(), "raw_extraction": None,
        "content": {"units": []},
        "status": {"processing": "success", "extraction": "skipped",
                   "started_at": None, "completed_at": None},
        "errors": [],
    })
    assert ProcessedResource.from_json(processed.to_json()).metadata == result.metadata


@pytest.mark.parametrize(("name", "parser_class", "mime"), [
    ("html", HTMLParser, "text/html"),
    ("pdf", PDFParser, "application/pdf"),
    ("docx", DOCXParser, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ("xlsx", XLSXParser, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    ("csv", CSVParser, "text/csv"),
    ("json", JSONParser, "application/json"),
    ("txt", TXTParser, "text/plain"),
])
def test_real_parser_outputs_are_accepted(tmp_path, name, parser_class, mime):
    path = tmp_path / f"sample.{name}"
    if name == "pdf":
        document = fitz.open()
        page = document.new_page()
        page.insert_text((72, 72), "Example")
        document.set_metadata({"title": "Example"})
        document.save(str(path))
        document.close()
    elif name == "docx":
        document = Document()
        document.core_properties.title = "Example"
        document.add_paragraph("Example")
        document.save(path)
    elif name == "xlsx":
        workbook = Workbook()
        workbook.properties.title = "Example"
        workbook.active["A1"] = "Example"
        workbook.save(path)
        workbook.close()
    else:
        contents = {
            "html": "<title>Example</title><p>Text</p>",
            "csv": "a,b\n1,2\n",
            "json": '{"business": "value"}',
            "txt": "Example",
        }
        path.write_text(contents[name], encoding="utf-8")
    input_collection = collection(
        file_name=path.name, storage_path=str(path), content_type=mime,
        resource_type=name, file_size=path.stat().st_size,
    )
    parsed = parser_class(base_dir=tmp_path).parse(input_collection, resource_id=RESOURCE_ID)
    assert parsed.extraction_status in {"success", "partial_success"}
    result = extract(parsed, input_collection=input_collection)
    assert result.errors == []
    assert result.metadata.document == parsed.metadata
