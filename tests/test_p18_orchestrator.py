import copy
from pathlib import Path
from unittest.mock import patch

import pytest

import osint.processing.orchestrator as orchestrator
from osint.processing.content_extractor import ContentExtractionPolicy
from osint.processing.hashing import HashingError
from osint.processing.metadata_extractor import MetadataExtractionResult
from osint.processing.models import CollectionInput, ErrorInfo, HashInfo
from osint.processing.orchestrator import ProcessingPolicy, process_batch, process_one
from osint.processing.parsers import ParserInputError, TXTParser
from osint.processing.persistence import read_manifest, read_resource


@pytest.fixture
def paths(tmp_path):
    root = tmp_path / "collected"
    root.mkdir()
    return root, tmp_path / "processing"


def collection(path, **overrides):
    values = dict(
        source_url="https://example.test/a.txt", final_url=None,
        discovered_from=None, discovery_method="seed", discovery_input=None,
        collected_at="2026-01-01T00:00:00+00:00", file_name=path.name,
        storage_path=str(path), content_type="text/plain", resource_type="txt",
        file_size=path.stat().st_size if path.exists() else 0,
        http_status=200, content_length=7, collection_status="success",
        validation_errors=[], storage_path_status="accessible",
        eligible_for_processing=True, ineligibility_reasons=[], raw_record={},
    )
    values.update(overrides)
    return CollectionInput.from_dict(values)


def run(items, paths, **kwargs):
    return process_batch(items, storage_dir=paths[0], output_dir=paths[1], **kwargs)


def code(resource, value):
    return [error for error in resource.errors if error.error_code == value]


def test_real_pipeline_normalization_and_roundtrip(paths):
    path = paths[0] / "a.txt"
    path.write_bytes("e\u0301\r\nnext\r".encode())
    item = collection(path)
    original = copy.deepcopy(item.to_dict())
    result = process_one(item, storage_dir=paths[0], output_dir=paths[1])
    resource = result.resources[0]
    assert result.status == resource.status.processing == "success"
    assert resource.raw_extraction is not None
    assert resource.raw_extraction.source.resource_id == resource.resource_id
    assert "".join(u.text for u in resource.content.units if u.kind == "text" and u.text is not None) == "é\nnext\n"
    assert "".join(d.text for d in resource.raw_extraction.documents if d.text is not None) == "e\u0301\r\nnext\r"
    assert item.to_dict() == original
    assert read_resource(paths[1], resource.resource_id).to_dict() == resource.to_dict()
    manifest = read_manifest(paths[1], result.batch_id)
    assert manifest["persisted_resource_ids"] == [resource.resource_id]
    assert manifest["normalization_policy"] == {"name": "text_nfc_lf", "version": "1"}


def test_empty_batch(paths):
    result = run([], paths)
    assert (result.status, result.total_resources, result.duplicate_count) == ("success", 0, 0)
    assert read_manifest(paths[1], result.batch_id)["resource_ids"] == []


def test_duplicate_is_processed_independently_and_canonical_is_first(paths):
    items = []
    for name in ("a", "b", "c"):
        path = paths[0] / name
        path.write_text("same", encoding="utf-8")
        items.append(collection(path))
    with patch.object(orchestrator, "deduplicate_resources", wraps=orchestrator.deduplicate_resources) as dedup:
        with patch.object(TXTParser, "_parse_resource", autospec=True, side_effect=TXTParser._parse_resource) as parse:
            result = run(items, paths)
    first, second, third = result.resources
    assert dedup.call_count == 1
    assert parse.call_count == 3
    assert result.duplicate_count == 2
    assert first.deduplication.is_duplicate is False
    assert second.deduplication.duplicate_of == third.deduplication.duplicate_of == first.resource_id
    assert all(not resource.processing_provenance.extraction_reused for resource in result.resources)
    assert all(r.raw_extraction is not None for r in result.resources)
    assert len({r.raw_extraction.source.resource_id for r in result.resources if r.raw_extraction is not None}) == 3
    assert len({r.content.units[0].content_id for r in result.resources}) == 3


@pytest.mark.parametrize("item", [None, {}, "bad"])
def test_invalid_input_isolated(paths, item):
    path = paths[0] / "ok"
    path.write_text("valid", encoding="utf-8")
    result = run([item, collection(path)], paths)
    assert (result.failed, result.succeeded) == (1, 1)
    assert code(result.resources[0], "PROCESSING_INVALID_INPUT")
    assert result.resources[1].status.processing == "success"


def test_mutated_invalid_collection_is_isolated(paths):
    path = paths[0] / "ok"
    path.write_text("valid", encoding="utf-8")
    item = collection(path)
    setattr(item, "eligible_for_processing", "yes")
    result = run([item], paths)
    assert code(result.resources[0], "PROCESSING_INVALID_INPUT")


def test_ineligible_extracts_http_metadata_without_parse(paths):
    path = paths[0] / "none"
    item = collection(path, eligible_for_processing=False, storage_path_status="not_found",
                      ineligibility_reasons=["not found"])
    with patch.object(TXTParser, "_parse_resource", side_effect=AssertionError("must not parse")):
        with patch.object(orchestrator, "extract_content", side_effect=AssertionError("must not extract")):
            result = run([item], paths)
    resource = result.resources[0]
    assert resource.status.processing == "skipped"
    assert resource.metadata.http["http_status"] == 200
    assert code(resource, "PROCESSING_INELIGIBLE")
    assert code(resource, "DEDUP_HASH_MISSING")


@pytest.mark.parametrize("outside", [False, True])
def test_missing_or_outside_file_fails_without_parser(paths, tmp_path, outside):
    path = tmp_path / "outside" if outside else paths[0] / "missing"
    if outside:
        path.write_text("outside", encoding="utf-8")
    item = collection(path)
    with patch.object(TXTParser, "_parse_resource", side_effect=AssertionError("must not parse")):
        resource = run([item], paths).resources[0]
    assert resource.status.processing == "failed"
    assert code(resource, "HASH_OUTSIDE_STORAGE_ROOT" if outside else "HASH_FILE_NOT_FOUND")
    assert code(resource, "HASH_OUTSIDE_STORAGE_ROOT" if outside else "HASH_FILE_NOT_FOUND")[0].recoverable is not outside
    assert resource.metadata.http["http_status"] == 200


def test_hash_failure_never_parses(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    with patch.object(orchestrator, "hash_file_sha256", side_effect=HashingError("HASH_READ_FAILED", "read failed")):
        with patch.object(TXTParser, "_parse_resource", side_effect=AssertionError("must not parse")):
            resource = run([collection(path)], paths).resources[0]
    assert code(resource, "HASH_READ_FAILED")
    assert resource.hash.value is None


def test_unsupported_and_parser_exception_are_isolated(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    unknown = collection(path, resource_type="unknown", content_type="application/x-unknown")
    with patch.object(TXTParser, "_parse_resource", side_effect=ParserInputError("invalid input")):
        result = run([unknown, collection(path)], paths)
    assert result.failed == 2
    assert code(result.resources[0], "PARSER_UNSUPPORTED")
    assert code(result.resources[1], "PARSER_ERROR")


def test_unexpected_parser_error_is_not_hidden(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    with patch.object(TXTParser, "_parse_resource", side_effect=RuntimeError("bug")):
        with pytest.raises(RuntimeError, match="bug"):
            run([collection(path)], paths)


@pytest.mark.parametrize("status", ["partial_success", "failed"])
def test_salvages_parser_content_and_does_not_duplicate_raw_errors(paths, status):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    original = TXTParser._parse_resource
    error = ErrorInfo("PARSER_SAMPLE", "parser error", "parse", "error", False)

    def parse(parser, resource, *, resource_id):
        raw = original(parser, resource, resource_id=resource_id)
        raw.extraction_status = status
        raw.errors.append(error)
        return raw

    with patch.object(TXTParser, "_parse_resource", autospec=True, side_effect=parse):
        resource = run([collection(path)], paths).resources[0]
    assert resource.status.processing == "partial"
    assert resource.content.units
    assert len(code(resource, "PARSER_SAMPLE")) == 1
    assert code(resource, "PARSER_SAMPLE")[0].recoverable is False
    assert resource.raw_extraction is not None
    assert resource.raw_extraction.extraction_status == status


def test_parser_failure_without_documents(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    original = TXTParser._parse_resource

    def parse(parser, resource, *, resource_id):
        raw = original(parser, resource, resource_id=resource_id)
        raw.extraction_status = "failed"
        raw.documents = []
        return raw

    with patch.object(TXTParser, "_parse_resource", autospec=True, side_effect=parse):
        resource = run([collection(path)], paths).resources[0]
    assert resource.status.processing == "failed"


def test_metadata_errors_preserve_content(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    original = orchestrator.extract_metadata

    def with_conflict(*args, **kwargs):
        result = original(*args, **kwargs)
        return MetadataExtractionResult(
            result.metadata, [ErrorInfo("METADATA_CONFLICT", "conflict", "metadata", "error", True)]
        )

    with patch.object(orchestrator, "extract_metadata", side_effect=with_conflict):
        resource = run([collection(path)], paths).resources[0]
    assert resource.status.processing == "partial"
    assert resource.content.units
    assert code(resource, "METADATA_CONFLICT")


def test_metadata_exception_does_not_block_content(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    with patch.object(orchestrator, "extract_metadata", side_effect=ValueError("invalid metadata")):
        resource = run([collection(path)], paths).resources[0]
    assert resource.status.processing == "partial"
    assert resource.content.units
    assert code(resource, "METADATA_EXTRACTION_ERROR")


def test_normalization_failure_keeps_projection_and_raw(paths):
    path = paths[0] / "a"
    path.write_bytes("e\u0301\r\n".encode())
    with patch.object(orchestrator, "normalize_projection", side_effect=ValueError("test failure")):
        resource = run([collection(path)], paths).resources[0]
    assert resource.status.processing == "partial"
    assert resource.content.units[0].text == "e\u0301\r\n"
    assert resource.raw_extraction is not None
    assert resource.raw_extraction.documents[0].text == "e\u0301\r\n"
    assert code(resource, "NORMALIZATION_ERROR")


def test_json_nontext_is_not_normalized(paths):
    path = paths[0] / "a.json"
    path.write_text('{"value":"e\\u0301"}', encoding="utf-8")
    item = collection(path, content_type="application/json", resource_type="json")
    with patch.object(orchestrator, "normalize_projection", wraps=orchestrator.normalize_projection) as normalize:
        resource = run([item], paths).resources[0]
    assert normalize.call_args.kwargs["content_ids"] == [
        u.content_id for u in resource.content.units if u.kind == "text"
    ]
    assert next(u for u in resource.content.units if u.kind == "structured_data").data["value"]["value"] == "e\u0301"


def test_no_text_units_does_not_call_normalizer(paths):
    path = paths[0] / "a"
    path.write_bytes(b"")
    with patch.object(orchestrator, "normalize_projection", side_effect=AssertionError("no text")):
        resource = run([collection(path)], paths).resources[0]
    assert not resource.content.units
    assert resource.status.processing == "success"


def test_content_policy_failure_keeps_raw_and_hash(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    policy = ProcessingPolicy(content=ContentExtractionPolicy(supported_parsers=()))
    resource = run([collection(path)], paths, policy=policy).resources[0]
    assert resource.status.processing == "partial"
    assert resource.raw_extraction is not None
    assert resource.hash.value is not None
    assert code(resource, "CONTENT_PARSER_UNSUPPORTED")


def test_detects_file_change_and_drops_untrustworthy_hash(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    original = TXTParser._parse_resource

    def change(parser, resource, *, resource_id):
        raw = original(parser, resource, resource_id=resource_id)
        path.write_text("different content", encoding="utf-8")
        return raw

    with patch.object(TXTParser, "_parse_resource", autospec=True, side_effect=change):
        resource = run([collection(path)], paths).resources[0]
    assert resource.status.processing == "partial"
    assert resource.hash.value is None
    assert code(resource, "PROCESSING_FILE_CHANGED")
    assert code(resource, "PROCESSING_FILE_CHANGED")[0].recoverable is True
    assert code(read_resource(paths[1], resource.resource_id), "PROCESSING_FILE_CHANGED")[0].recoverable is True
    assert code(resource, "DEDUP_HASH_MISSING")


def test_resource_write_failure_continues_and_manifest_is_not_success(paths):
    items = []
    for name in ("a", "b"):
        path = paths[0] / name
        path.write_text(name, encoding="utf-8")
        items.append(collection(path))
    original = orchestrator.write_resource
    calls = 0

    def fail_first(*args):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise PermissionError("write denied")
        return original(*args)

    with patch.object(orchestrator, "write_resource", side_effect=fail_first):
        result = run(items, paths)
    assert result.status == "partial"
    assert len(result.persisted_resource_ids) == 1
    assert code(result.resources[0], "PERSISTENCE_RESOURCE_FAILED")
    manifest = read_manifest(paths[1], result.batch_id)
    assert manifest["status"] == "partial"
    assert manifest["persisted_resource_ids"] == [result.resources[1].resource_id]


def test_manifest_write_failure_is_returned(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    with patch.object(orchestrator, "write_manifest", side_effect=PermissionError("denied")):
        result = run([collection(path)], paths)
    assert result.status == "partial"
    assert result.manifest_path is None
    assert result.errors[0].error_code == "PERSISTENCE_MANIFEST_FAILED"


def test_relative_paths_use_explicit_collection_base(paths, tmp_path):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    item = collection(path, storage_path=str(path.relative_to(tmp_path)))
    result = process_one(item, storage_dir=paths[0].relative_to(tmp_path),
                         output_dir=Path("processing"), base_dir=tmp_path)
    assert result.resources[0].status.processing == "success"


def test_dedup_failure_preserves_parsed_result(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    with patch.object(orchestrator, "hash_file_sha256", return_value=HashInfo("md5", "abcd")):
        resource = run([collection(path)], paths).resources[0]
    assert resource.status.processing == "partial"
    assert resource.deduplication.status == "failed"
    assert code(resource, "DEDUP_UNSUPPORTED_ALGORITHM")
    assert resource.raw_extraction is not None and resource.content.units


def test_mixed_batch_counts_and_no_cross_batch_dedup(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    partial_path = paths[0] / "partial"
    partial_path.write_text("different", encoding="utf-8")
    skipped = collection(path, eligible_for_processing=False, ineligibility_reasons=["policy"])
    unsupported = collection(path, content_type="application/x-unknown", resource_type="unknown")
    previous = run([collection(path)], paths)
    original = orchestrator.extract_metadata

    def metadata_with_one_error(item, raw, *, existing):
        result = original(item, raw, existing=existing)
        if item.file_name == "partial":
            result.errors.append(ErrorInfo("METADATA_CONFLICT", "conflict", "metadata", "error", True))
        return result

    with patch.object(orchestrator, "extract_metadata", side_effect=metadata_with_one_error):
        result = run([collection(path), collection(partial_path), unsupported, skipped], paths)
    assert (result.succeeded, result.partial, result.failed, result.skipped) == (1, 1, 1, 1)
    assert result.status == "partial"
    assert result.resources[0].deduplication.is_duplicate is False
    assert result.resources[0].resource_id != previous.resources[0].resource_id


def test_content_error_preserves_raw_metadata_hash(paths):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    with patch.object(orchestrator, "extract_content", side_effect=ValueError("invalid extraction")):
        resource = run([collection(path)], paths).resources[0]
    assert resource.status.processing == "partial"
    assert resource.raw_extraction is not None
    assert resource.metadata.http["http_status"] == 200
    assert resource.hash.value is not None
    assert code(resource, "CONTENT_EXTRACTION_ERROR")


@pytest.mark.parametrize(
    ("error_code", "recoverable"),
    [
        ("HASH_INVALID_PATH", False),
        ("HASH_OUTSIDE_STORAGE_ROOT", False),
        ("HASH_NOT_REGULAR_FILE", False),
        ("HASH_FILE_NOT_FOUND", True),
        ("HASH_ACCESS_DENIED", True),
        ("HASH_READ_FAILED", True),
        ("HASH_FILE_CHANGED", True),
        ("HASH_UNKNOWN", False),
    ],
)
def test_hash_error_recoverability_by_code(paths, error_code, recoverable):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    with patch.object(orchestrator, "hash_file_sha256", side_effect=HashingError(error_code, "same message")):
        resource = run([collection(path)], paths).resources[0]
    assert code(resource, error_code)[0].recoverable is recoverable


@pytest.mark.parametrize(
    ("exception", "recoverable"),
    [(ParserInputError("same message"), False), (OSError("same message"), True)],
)
def test_parser_error_recoverability_by_exception(paths, exception, recoverable):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    with patch.object(TXTParser, "_parse_resource", side_effect=exception):
        resource = run([collection(path)], paths).resources[0]
    assert code(resource, "PARSER_ERROR")[0].recoverable is recoverable


@pytest.mark.parametrize("target", ["write_resource", "write_manifest"])
@pytest.mark.parametrize(
    ("exception", "recoverable"),
    [(FileExistsError("same message"), False), (PermissionError("same message"), True)],
)
def test_persistence_recoverability_by_exception(paths, target, exception, recoverable):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    with patch.object(orchestrator, target, side_effect=exception):
        result = run([collection(path)], paths)
    error_code = "PERSISTENCE_RESOURCE_FAILED" if target == "write_resource" else "PERSISTENCE_MANIFEST_FAILED"
    assert next(error for error in result.errors if error.error_code == error_code).recoverable is recoverable
    if target == "write_resource":
        manifest = read_manifest(paths[1], result.batch_id)
        assert next(error for error in manifest["errors"] if error["error_code"] == error_code)["recoverable"] is recoverable


def test_p18_permanent_and_changed_file_errors_recoverability(paths, tmp_path):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    skipped = collection(path, eligible_for_processing=False, ineligibility_reasons=["policy"])
    unsupported = collection(path, resource_type="unknown", content_type="application/x-unknown")
    outside = tmp_path / "outside"
    outside.write_text("content", encoding="utf-8")
    result = run([None, skipped, unsupported, collection(outside)], paths)
    for resource, error_code in zip(result.resources, (
        "PROCESSING_INVALID_INPUT", "PROCESSING_INELIGIBLE",
        "PARSER_UNSUPPORTED", "HASH_OUTSIDE_STORAGE_ROOT",
    )):
        assert code(resource, error_code)[0].recoverable is False


@pytest.mark.parametrize(
    ("dependency", "error_code"),
    [
        ("extract_metadata", "METADATA_EXTRACTION_ERROR"),
        ("extract_content", "CONTENT_EXTRACTION_ERROR"),
        ("normalize_projection", "NORMALIZATION_ERROR"),
    ],
)
def test_invalid_module_input_errors_are_not_recoverable(paths, dependency, error_code):
    path = paths[0] / "a"
    path.write_text("content", encoding="utf-8")
    with patch.object(orchestrator, dependency, side_effect=ValueError("same message")):
        resource = run([collection(path)], paths).resources[0]
    assert code(resource, error_code)[0].recoverable is False
