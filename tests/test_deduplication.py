import copy
import hashlib
import json
from uuid import UUID

import pytest

from osint.processing.deduplication import DeduplicationResult, deduplicate_resources
from osint.processing.models import DeduplicationInfo, ErrorInfo, ProcessedResource


HASH_A = hashlib.sha256(b"first").hexdigest()
HASH_B = hashlib.sha256(b"second").hexdigest()


def resource(number, digest=HASH_A, algorithm="sha256", *, filename="file.txt"):
    return ProcessedResource.from_dict({
        "schema_version": "1.0",
        "resource_id": str(UUID(int=number)),
        "source": {
            "source_url": "https://example.test/file",
            "final_url": None,
            "discovery_input": None,
            "discovered_from": None,
            "discovery_method": None,
            "collection_run_id": None,
            "collected_at": None,
        },
        "file": {
            "file_name": filename,
            "file_path": "unused/file.txt",
            "file_type": "txt",
            "mime_type": "text/plain",
            "file_size": 5,
            "http_status": 200,
        },
        "hash": {"algorithm": algorithm, "value": digest},
        "deduplication": {
            "status": "skipped", "is_duplicate": None, "duplicate_of": None,
        },
        "processing_provenance": {
            "extraction_reused": False, "reused_from_resource_id": None,
        },
        "metadata": {"http": {}, "document": {}, "normalized": {}},
        "raw_extraction": None,
        "content": {"units": []},
        "status": {
            "processing": "success", "extraction": "skipped",
            "started_at": None, "completed_at": None,
        },
        "errors": [],
    })


def fields(result):
    return (
        result.deduplication.status,
        result.deduplication.is_duplicate,
        result.deduplication.duplicate_of,
        result.error.error_code if result.error else None,
    )


def test_one_resource_is_canonical():
    result = deduplicate_resources([resource(1)])
    assert [fields(item) for item in result] == [("success", False, None, None)]


def test_same_filename_different_hashes_are_canonical():
    result = deduplicate_resources([resource(1), resource(2, HASH_B)])
    assert [fields(item) for item in result] == [
        ("success", False, None, None),
        ("success", False, None, None),
    ]


def test_two_identical_hashes_identify_first_canonical():
    first, second = resource(1), resource(2)
    result = deduplicate_resources([first, second])
    assert fields(result[0]) == ("success", False, None, None)
    assert fields(result[1]) == ("success", True, first.resource_id, None)


def test_many_duplicates_reference_first_directly_with_normalized_hash():
    resources = [
        resource(1),
        resource(2, HASH_A.upper(), "SHA256"),
        resource(3, HASH_A, "Sha256"),
        resource(4),
    ]
    result = deduplicate_resources(resources)
    assert fields(result[0]) == ("success", False, None, None)
    assert [fields(item) for item in result[1:]] == [
        ("success", True, resources[0].resource_id, None)
    ] * 3
    assert resources[1].hash.value == HASH_A.upper()


def test_different_names_and_metadata_do_not_change_identity():
    first = resource(1, filename="first.txt")
    second = resource(2, filename="second.pdf")
    second.source.source_url = "https://other.example.test/other"
    second.source.final_url = "https://other.example.test/redirect"
    second.file.file_path = "different/path"
    second.file.mime_type = "application/pdf"
    second.file.file_type = "pdf"
    second.metadata.document["title"] = "Different"
    assert fields(deduplicate_resources([first, second])[1]) == (
        "success", True, first.resource_id, None
    )


@pytest.mark.parametrize("algorithm", [None, "sha256", "md5"])
def test_missing_digest_is_skipped(algorithm):
    result = deduplicate_resources([resource(1, None, algorithm)])[0]
    assert fields(result) == ("skipped", None, None, "DEDUP_HASH_MISSING")
    assert result.error.stage == "deduplicate"
    assert result.error.severity == "warning"
    assert result.error.recoverable is True


def test_unsupported_algorithm_is_failed_and_not_indexed():
    unsupported = resource(1, HASH_A, "md5")
    valid = resource(2)
    results = deduplicate_resources([unsupported, valid])
    assert fields(results[0]) == ("failed", None, None, "DEDUP_UNSUPPORTED_ALGORITHM")
    assert results[0].error.severity == "error"
    assert results[0].error.recoverable is True
    assert fields(results[1]) == ("success", False, None, None)


@pytest.mark.parametrize("digest", ["bad", "g" * 64, "a" * 63, "a" * 65, "", 42])
def test_mutated_invalid_digest_is_failed(digest):
    bad = resource(1)
    bad.hash.value = digest
    result = deduplicate_resources([bad, resource(2)])[0]
    assert fields(result) == ("failed", None, None, "DEDUP_INVALID_HASH")


@pytest.mark.parametrize("algorithm", [None, "", " ", 42])
def test_mutated_invalid_algorithm_is_failed(algorithm):
    bad = resource(1)
    bad.hash.algorithm = algorithm
    assert fields(deduplicate_resources([bad])[0]) == (
        "failed", None, None, "DEDUP_INVALID_HASH"
    )


def test_empty_batch():
    assert deduplicate_resources([]) == []


@pytest.mark.parametrize("second_id", [
    "00000000-0000-0000-0000-000000000001",
    "{00000000-0000-0000-0000-000000000001}",
    "00000000000000000000000000000001",
])
def test_duplicate_resource_ids_are_rejected_after_uuid_normalization(second_id):
    second = resource(2)
    second.resource_id = second_id
    with pytest.raises(ValueError, match="duplicated"):
        deduplicate_resources([resource(1), second])


@pytest.mark.parametrize("bad_id", ["not-a-uuid", "", None, 123])
def test_mutated_invalid_resource_id_is_rejected(bad_id):
    bad = resource(2)
    bad.resource_id = bad_id
    with pytest.raises(ValueError, match="UUID"):
        deduplicate_resources([resource(1), bad])


def test_invalid_input_and_hash_object_are_rejected():
    with pytest.raises(TypeError, match="sequence"):
        deduplicate_resources(iter([resource(1)]))
    with pytest.raises(TypeError, match=r"resources\[1\]"):
        deduplicate_resources([resource(1), object()])
    bad = resource(2)
    bad.hash = None
    with pytest.raises(TypeError, match="HashInfo"):
        deduplicate_resources([resource(1), bad])


def test_inputs_and_existing_p14_errors_are_not_mutated():
    first, second, missing = resource(1), resource(2), resource(3, None, None)
    missing.errors.append(ErrorInfo(
        error_code="HASH_READ_FAILED", message="Read failed", stage="hash",
        severity="error", recoverable=True,
    ))
    resources = [first, second, missing]
    before = copy.deepcopy(resources)
    results = deduplicate_resources(resources)
    assert resources == before
    assert missing.errors[0].error_code == "HASH_READ_FAILED"
    assert results[2].error.error_code == "DEDUP_HASH_MISSING"


def test_result_serializes_with_existing_model_and_preserves_other_fields():
    first, second = resource(1), resource(2)
    original = second.to_dict()
    result = deduplicate_resources([first, second])[1]
    assert isinstance(result, DeduplicationResult)
    assert isinstance(result.deduplication, DeduplicationInfo)
    original["deduplication"] = json.loads(result.deduplication.to_json())
    restored = ProcessedResource.from_json(ProcessedResource.from_dict(original).to_json())
    assert restored.deduplication == result.deduplication
    assert restored.processing_provenance == second.processing_provenance
    missing = deduplicate_resources([resource(3, None, None)])[0]
    assert ErrorInfo.from_dict(json.loads(missing.error.to_json())) == missing.error


def test_determinism_ordering_and_independent_batches():
    first, second, third = resource(1), resource(2), resource(3)
    ordered = [first, second, third]
    result = deduplicate_resources(ordered)
    assert result == deduplicate_resources(ordered)
    reversed_result = deduplicate_resources([third, second, first])
    assert fields(reversed_result[0]) == ("success", False, None, None)
    assert fields(reversed_result[1]) == ("success", True, third.resource_id, None)
    assert fields(reversed_result[2]) == ("success", True, third.resource_id, None)
    assert fields(deduplicate_resources([second])[0]) == ("success", False, None, None)
