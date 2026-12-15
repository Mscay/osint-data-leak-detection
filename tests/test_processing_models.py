import hashlib
import json
import unittest
from pathlib import Path
from types import SimpleNamespace

from osint.processing.models import (
    CollectionInput,
    ContentProjection,
    ContentUnit,
    DeduplicationInfo,
    ErrorInfo,
    HashInfo,
    Metadata,
    ParserInfo,
    ProcessedResource,
    ProcessingProvenance,
    RawExtraction,
    RawExtractionDocument,
    RawExtractionSource,
)


RESOURCE_ID = "2f1c1d57-3c22-4efb-8ec2-4e51b063c095"
OTHER_RESOURCE_ID = "8b0af0e0-c08c-4c33-9a65-3f692be1a6bf"


class ProcessingModelTests(unittest.TestCase):
    def make_collection_input(self, **overrides):
        data = {
            "source_url": "https://example.test/report.pdf",
            "final_url": "https://example.test/archive/report.pdf",
            "discovered_from": "https://example.test/",
            "discovery_method": "html_link",
            "discovery_input": "output/discovery_results.json",
            "collected_at": "2026-10-31T10:37:01+00:00",
            "file_name": "report.pdf",
            "storage_path": "output/collected/documents/report.pdf",
            "content_type": "application/pdf",
            "resource_type": "pdf",
            "file_size": 1234,
            "http_status": 200,
            "content_length": 1234,
            "collection_status": "success",
            "validation_errors": [],
            "storage_path_status": "accessible",
            "eligible_for_processing": True,
            "ineligibility_reasons": [],
            "raw_record": {"source_url": "https://example.test/report.pdf"},
        }
        data.update(overrides)
        return CollectionInput(**data)

    def make_document(self, **overrides):
        values = {
            "document_id": "page-1",
            "kind": "page",
            "ordinal": 1,
            "locator": {"page": 1},
            "text": "Aé🙂B",
            "blocks": [
                {"block_id": "b1", "kind": "paragraph", "start": 1, "end": 3}
            ],
            "tables": [],
            "links": [],
            "structured_data": [],
        }
        values.update(overrides)
        return RawExtractionDocument(**values)

    def make_raw_extraction(self, resource_id=RESOURCE_ID, **overrides):
        values = {
            "source": RawExtractionSource(
                resource_id=resource_id,
                file_type="pdf",
                mime_type="application/pdf",
            ),
            "parser": ParserInfo(name="pdf", version="1.0"),
            "extraction_status": "success",
            "documents": [self.make_document()],
            "metadata": {"title": "Example"},
            "errors": [],
        }
        values.update(overrides)
        return RawExtraction(**values)

    def make_text_unit(self, **overrides):
        values = {
            "content_id": f"{RESOURCE_ID}:page-1:text",
            "kind": "text",
            "text": "Aé🙂B",
            "data": None,
            "locator": {"page": 1},
            "source_document_id": "page-1",
        }
        values.update(overrides)
        return ContentUnit(**values)

    def make_processed_resource(self, **overrides):
        values = {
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
            "deduplication": {
                "status": "skipped",
                "is_duplicate": None,
                "duplicate_of": None,
            },
            "processing_provenance": {
                "extraction_reused": False,
                "reused_from_resource_id": None,
            },
            "metadata": {"http": {}, "document": {}, "normalized": {}},
            "raw_extraction": self.make_raw_extraction().to_dict(),
            "content": {"units": [self.make_text_unit().to_dict()]},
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

    def test_collection_input_accepts_valid_p07_adapter_resource(self):
        adapted = SimpleNamespace(
            data={
                "source_url": "https://example.test/report.pdf",
                "final_url": "https://example.test/report.pdf",
                "discovered_from": None,
                "discovery_method": "seed",
                "collected_at": "2026-10-31T10:37:01+00:00",
                "file_name": "report.pdf",
                "storage_path": "output/collected/report.pdf",
                "content_type": "application/pdf",
                "resource_type": "pdf",
                "file_size": 10,
                "http_status": 200,
                "content_length": 10,
            },
            raw={"collection_status": "success", "future_field": True},
            collection_status="success",
            validation_errors=[],
            storage_path_status="accessible",
            eligible_for_processing=True,
            ineligibility_reasons=[],
        )

        model = CollectionInput.from_adapter_resource(
            adapted,
            discovery_input="discovery.json",
        )

        self.assertTrue(model.eligible_for_processing)
        self.assertEqual(model.discovery_input, "discovery.json")
        self.assertTrue(model.raw_record["future_field"])

    def test_collection_input_retains_invalid_p07_resource(self):
        adapted = SimpleNamespace(
            data={},
            raw=["malformed", "resource"],
            collection_status=None,
            validation_errors=["resource[0] must be an object"],
            storage_path_status="not_required",
            eligible_for_processing=False,
            ineligibility_reasons=["resource_validation_failed"],
        )

        model = CollectionInput.from_adapter_resource(
            adapted,
            discovery_input="discovery.json",
        )

        self.assertIsNone(model.source_url)
        self.assertIsNone(model.collection_status)
        self.assertEqual(model.raw_record, ["malformed", "resource"])
        self.assertFalse(model.eligible_for_processing)

    def test_collection_input_roundtrip_preserves_fields_and_raw_record(self):
        model = self.make_collection_input()

        restored = CollectionInput.from_json(model.to_json())

        self.assertEqual(restored.to_dict(), model.to_dict())
        self.assertEqual(restored.content_length, 1234)
        self.assertEqual(restored.file_size, 1234)

    def test_failed_collection_input_does_not_require_a_file(self):
        model = self.make_collection_input(
            final_url=None,
            storage_path=None,
            file_name=None,
            content_type=None,
            resource_type=None,
            file_size=0,
            http_status=404,
            content_length=None,
            collection_status="failed",
            validation_errors=[],
            storage_path_status="not_required",
            eligible_for_processing=False,
            ineligibility_reasons=["collection_status:failed"],
        )

        self.assertFalse(model.eligible_for_processing)
        self.assertIsNone(model.storage_path)
        self.assertEqual(model.collection_status, "failed")

    def test_collection_input_rejects_missing_nullable_key(self):
        values = self.make_collection_input().to_dict()
        del values["final_url"]

        with self.assertRaisesRegex(ValueError, "final_url is required"):
            CollectionInput.from_dict(values)

    def test_collection_input_cannot_mark_failed_record_eligible(self):
        with self.assertRaisesRegex(ValueError, "successful Collection resource"):
            self.make_collection_input(collection_status="failed")

    def test_collection_input_eligible_requires_http_404_rejected(self):
        with self.assertRaisesRegex(ValueError, "HTTP status from 200 to 299"):
            self.make_collection_input(http_status=404)

    def test_collection_input_eligible_requires_non_null_http_status(self):
        with self.assertRaisesRegex(ValueError, "HTTP status from 200 to 299"):
            self.make_collection_input(http_status=None)

    def test_collection_input_eligible_requires_http_status_in_dict(self):
        values = self.make_collection_input().to_dict()
        del values["http_status"]

        with self.assertRaisesRegex(ValueError, "http_status is required"):
            CollectionInput.from_dict(values)

    def test_collection_input_eligible_rejects_invalid_http_status_type(self):
        for value in (True, "200", 200.0):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "http_status must be an integer"):
                    self.make_collection_input(http_status=value)

    def test_collection_input_eligible_requires_non_null_file_size(self):
        with self.assertRaisesRegex(ValueError, "non-negative integer file_size"):
            self.make_collection_input(file_size=None)

    def test_collection_input_http_200_and_valid_file_size_is_eligible(self):
        model = self.make_collection_input(http_status=200, file_size=0)

        self.assertTrue(model.eligible_for_processing)

    def test_failed_collection_input_allows_null_file_size(self):
        model = self.make_collection_input(
            file_size=None,
            http_status=404,
            collection_status="failed",
            storage_path=None,
            storage_path_status="not_required",
            eligible_for_processing=False,
            ineligibility_reasons=["collection_status:failed"],
        )

        self.assertIsNone(model.file_size)
        self.assertFalse(model.eligible_for_processing)

    def test_raw_extraction_has_standard_envelope(self):
        raw = self.make_raw_extraction()

        self.assertEqual(raw.to_dict()["schema_version"], "1.0")
        self.assertEqual(raw.to_dict()["source"]["resource_id"], RESOURCE_ID)
        self.assertNotIn("text", raw.to_dict())

    def test_partial_success_is_a_valid_parser_status(self):
        raw = self.make_raw_extraction(extraction_status="partial_success")

        self.assertEqual(raw.extraction_status, "partial_success")

    def test_raw_extraction_can_have_no_documents(self):
        raw = self.make_raw_extraction(documents=[])

        self.assertEqual(raw.documents, [])

    def test_document_text_can_be_null(self):
        document = self.make_document(text=None, blocks=[])

        self.assertIsNone(document.text)
        self.assertEqual(document.to_dict()["tables"], [])

    def test_unicode_character_offsets_follow_python_string_indices(self):
        document = self.make_document(
            blocks=[{"block_id": "emoji", "kind": "text", "start": 2, "end": 3}]
        )

        if document.text is None:
            self.fail("The fixture must include document text")
        self.assertEqual(
            document.text[
                document.blocks[0]["start"]:document.blocks[0]["end"]
            ],
            "🙂",
        )

    def test_offsets_outside_document_text_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "exceeds document text length"):
            self.make_document(
                blocks=[{"block_id": "bad", "kind": "text", "start": 0, "end": 5}]
            )

    def test_offsets_require_a_valid_pair(self):
        with self.assertRaisesRegex(ValueError, "both start and end"):
            self.make_document(blocks=[{"block_id": "bad", "start": 0}])

    def test_raw_extraction_rejects_processing_status_as_parser_status(self):
        with self.assertRaisesRegex(ValueError, "Parser result status"):
            self.make_raw_extraction(extraction_status="processing")

    def test_raw_extraction_json_roundtrip(self):
        data = self.make_raw_extraction(extraction_status="partial_success").to_dict()
        data["documents"][0]["extension_field"] = {"kept": [1, True, None]}
        data["documents"][0]["text"] = None
        data["documents"][0]["blocks"] = []
        raw = RawExtraction.from_dict(data)

        restored = RawExtraction.from_json(raw.to_json())

        self.assertEqual(restored.to_dict(), raw.to_dict())

    def test_processed_resource_with_no_hash_is_valid(self):
        model = self.make_processed_resource()

        self.assertEqual(model.hash.algorithm, None)
        self.assertEqual(model.hash.value, None)
        algorithm_known_without_digest = HashInfo(
            algorithm="sha256",
            value=None,
        )
        self.assertIsNone(algorithm_known_without_digest.value)

    def test_sha256_hash_shape_is_validated(self):
        digest = hashlib.sha256(b"payload").hexdigest()
        model = self.make_processed_resource(
            hash={"algorithm": "sha256", "value": digest}
        )

        self.assertEqual(model.hash.value, digest)
        with self.assertRaisesRegex(ValueError, "64 hex digits"):
            HashInfo(algorithm="sha256", value="bad")

    def test_resource_id_is_uuid_and_not_a_hash(self):
        with self.assertRaisesRegex(ValueError, "resource_id must be a valid UUID"):
            self.make_processed_resource(resource_id="a" * 64)

        model = self.make_processed_resource(
            hash={
                "algorithm": "sha256",
                "value": hashlib.sha256(b"x").hexdigest(),
            }
        )
        self.assertNotEqual(model.resource_id, model.hash.value)

    def test_duplicate_reference_requires_duplicate_true(self):
        duplicate = DeduplicationInfo(
            status="success",
            is_duplicate=True,
            duplicate_of=RESOURCE_ID,
        )

        self.assertEqual(duplicate.duplicate_of, RESOURCE_ID)
        with self.assertRaisesRegex(ValueError, "require duplicate_of"):
            DeduplicationInfo(status="success", is_duplicate=True, duplicate_of=None)
        with self.assertRaisesRegex(ValueError, "only allowed"):
            DeduplicationInfo(
                status="success",
                is_duplicate=False,
                duplicate_of=RESOURCE_ID,
            )

    def test_duplicate_cannot_reference_the_current_resource(self):
        with self.assertRaisesRegex(ValueError, "cannot reference the current"):
            self.make_processed_resource(
                deduplication={
                    "status": "success",
                    "is_duplicate": True,
                    "duplicate_of": RESOURCE_ID,
                }
            )

    def test_extraction_reuse_requires_the_actual_source_resource(self):
        reused = self.make_processed_resource(
            processing_provenance={
                "extraction_reused": True,
                "reused_from_resource_id": OTHER_RESOURCE_ID,
            },
            raw_extraction=self.make_raw_extraction(
                resource_id=OTHER_RESOURCE_ID
            ).to_dict(),
            content={"units": []},
        )

        self.assertTrue(reused.processing_provenance.extraction_reused)
        if reused.raw_extraction is None:
            self.fail("The reused resource must include its Raw Extraction")
        self.assertEqual(
            reused.raw_extraction.source.resource_id,
            reused.processing_provenance.reused_from_resource_id,
        )
        with self.assertRaisesRegex(ValueError, "must be null"):
            ProcessingProvenance(
                extraction_reused=False,
                reused_from_resource_id=OTHER_RESOURCE_ID,
            )
        with self.assertRaisesRegex(ValueError, "is required"):
            ProcessingProvenance(
                extraction_reused=True,
                reused_from_resource_id=None,
            )

    def test_raw_extraction_source_must_match_processed_resource_identity(self):
        with self.assertRaisesRegex(ValueError, "must equal resource_id"):
            self.make_processed_resource(
                raw_extraction=self.make_raw_extraction(
                    resource_id=OTHER_RESOURCE_ID
                ).to_dict()
            )

    def test_reused_extraction_requires_its_raw_payload(self):
        with self.assertRaisesRegex(ValueError, "requires a Raw Extraction"):
            self.make_processed_resource(
                processing_provenance={
                    "extraction_reused": True,
                    "reused_from_resource_id": OTHER_RESOURCE_ID,
                },
                raw_extraction=None,
                content={"units": []},
            )

    def test_content_unit_must_reference_an_existing_document(self):
        with self.assertRaisesRegex(ValueError, "unknown document"):
            self.make_processed_resource(
                content={
                    "units": [
                        self.make_text_unit(
                            source_document_id="missing-document"
                        ).to_dict()
                    ]
                }
            )

    def test_content_ids_must_be_unique(self):
        duplicate_unit = self.make_text_unit().to_dict()
        with self.assertRaisesRegex(ValueError, "content_id values must be unique"):
            ContentProjection.from_dict({"units": [duplicate_unit, duplicate_unit]})

    def test_content_unit_has_exactly_six_contract_fields(self):
        with self.assertRaisesRegex(ValueError, "exactly"):
            ContentUnit.from_dict({
                **self.make_text_unit().to_dict(),
                "unexpected": True,
            })

    def test_resource_metadata_unit_can_have_null_locator_and_document(self):
        unit = ContentUnit(
            content_id="resource:metadata:title",
            kind="metadata",
            text=None,
            data={"field": "title", "value": "Example"},
            locator=None,
            source_document_id=None,
        )

        self.assertIsNone(unit.to_dict()["locator"])
        self.assertIsNone(unit.to_dict()["source_document_id"])

    def test_content_kind_shapes_are_validated(self):
        with self.assertRaisesRegex(ValueError, "require text and data=null"):
            self.make_text_unit(data={"copy": "text"})
        with self.assertRaisesRegex(ValueError, "require typed data"):
            ContentUnit(
                content_id="table-1",
                kind="table",
                text=None,
                data=None,
                locator={},
                source_document_id="page-1",
            )

    def test_processing_extraction_and_dedup_statuses_are_separate(self):
        model = self.make_processed_resource(
            deduplication={
                "status": "skipped",
                "is_duplicate": None,
                "duplicate_of": None,
            },
            status={
                "processing": "failed",
                "extraction": "skipped",
                "started_at": None,
                "completed_at": None,
            },
            raw_extraction=None,
            content={"units": []},
        )

        self.assertEqual(model.status.processing, "failed")
        self.assertEqual(model.status.extraction, "skipped")
        self.assertEqual(model.deduplication.status, "skipped")

    def test_structured_error_object_is_validated(self):
        error = ErrorInfo(
            error_code="parser_error",
            message="Could not parse page",
            stage="parser",
            severity="error",
            recoverable=True,
            locator={"page": 1},
        )
        self.assertEqual(error.to_dict()["error_code"], "parser_error")
        with self.assertRaisesRegex(ValueError, "recoverable"):
            ErrorInfo.from_dict({
                "error_code": "parser_error",
                "message": "failure",
                "stage": "parser",
                "severity": "error",
                "recoverable": "yes",
                "locator": None,
            })

    def test_processed_resource_roundtrip_preserves_json_contract(self):
        model = self.make_processed_resource(
            hash={
                "algorithm": "sha256",
                "value": hashlib.sha256(b"payload").hexdigest(),
            },
            errors=[{
                "error_code": "warning",
                "message": "partial result",
                "stage": "parser",
                "severity": "warning",
                "recoverable": True,
                "locator": None,
            }],
        )
        before = model.to_dict()

        restored = ProcessedResource.from_json(model.to_json())

        self.assertEqual(restored.to_dict(), before)
        self.assertEqual(json.loads(model.to_json()), before)

    def test_failed_resource_can_be_represented_without_parser_output(self):
        model = self.make_processed_resource(
            file={
                "file_name": None,
                "file_path": None,
                "file_type": None,
                "mime_type": None,
                "file_size": None,
                "http_status": 404,
            },
            raw_extraction=None,
            content={"units": []},
            status={
                "processing": "failed",
                "extraction": "skipped",
                "started_at": None,
                "completed_at": None,
            },
            errors=[{
                "error_code": "collection_failed",
                "message": "HTTP 404",
                "stage": "collection",
                "severity": "error",
                "recoverable": False,
                "locator": None,
            }],
        )

        self.assertIsNone(model.raw_extraction)
        self.assertEqual(model.file.http_status, 404)
        self.assertEqual(model.status.processing, "failed")

    def test_json_contract_rejects_path_and_binary_values(self):
        with self.assertRaisesRegex(TypeError, "JSON-compatible"):
            Metadata(http={"path": Path("file.pdf")})
        with self.assertRaisesRegex(TypeError, "JSON-compatible"):
            Metadata(http={"binary": b"payload"})

    def test_collection_input_rejects_path_object_for_storage_path(self):
        with self.assertRaisesRegex(ValueError, "storage_path"):
            self.make_collection_input(storage_path=Path("file.pdf"))


if __name__ == "__main__":
    unittest.main()
