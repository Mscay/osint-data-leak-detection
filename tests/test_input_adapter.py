import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from osint.input_adapter import (
    COLLECTION_STATUSES,
    CollectionInputAdapter,
    CollectionInputError,
)


class CollectionInputAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.base_dir = Path(self.temp_dir.name)
        self.storage_dir = self.base_dir / "output" / "collected"
        self.storage_dir.mkdir(parents=True)
        self.adapter = CollectionInputAdapter(
            storage_dir="output/collected",
            base_dir=self.base_dir,
        )

    def make_resource(self, **overrides):
        resource = {
            "source_url": "https://example.test/report.pdf",
            "discovered_from": "https://example.test/",
            "discovery_method": "html_link",
            "final_url": "https://example.test/report.pdf",
            "collected_at": "2026-10-31T10:37:01+00:00",
            "http_status": 200,
            "content_type": "application/pdf",
            "content_length": 7,
            "file_size": 7,
            "resource_type": "pdf",
            "file_name": "report.pdf",
            "storage_path": None,
            "robots_status": "allowed",
            "robots_disallowed": False,
            "scope_status": "internal",
            "crawl_status": "fetched",
            "depth": 1,
            "collection_status": "success",
            "error": None,
        }
        resource.update(overrides)
        return resource

    def make_output(self, resources=None, **overrides):
        output = {
            "target_url": "https://example.test/",
            "collected_at": "2026-10-31T10:37:05+00:00",
            "discovery_input": "output/discovery_results.json",
            "summary": {
                "candidates": len(resources or []),
                "downloads_attempted": len(resources or []),
                "requests_sent": len(resources or []),
                "bytes_collected": 7 * len(resources or []),
                "succeeded": len(resources or []),
                "failed": 0,
                "skipped": 0,
                "too_large": 0,
                "redirect_rejected": 0,
            },
            "resources": resources or [],
        }
        output.update(overrides)
        return output

    def write_output(self, output):
        path = self.base_dir / "collection_results.json"
        path.write_text(json.dumps(output), encoding="utf-8")
        return path

    def test_successful_collection_resource_is_processing_eligible(self):
        stored_file = self.storage_dir / "report.pdf"
        stored_file.write_bytes(b"payload")
        original = self.make_resource(storage_path=str(stored_file))

        result = self.adapter.adapt(self.make_output([original]))

        self.assertEqual(len(result.resources), 1)
        self.assertEqual(result.eligible_resources, result.resources)
        self.assertEqual(result.resources[0].data["source_url"], original["source_url"])
        self.assertEqual(result.resources[0].data["final_url"], original["final_url"])
        self.assertEqual(result.resources[0].storage_path_status, "accessible")

    def test_relative_storage_path_uses_collection_working_directory(self):
        (self.storage_dir / "report.pdf").write_bytes(b"payload")
        result = self.adapter.adapt(self.make_output([
            self.make_resource(storage_path="output/collected/report.pdf")
        ]))

        self.assertTrue(result.resources[0].eligible_for_processing)

    def test_successful_resource_with_missing_file_is_retained_and_ineligible(self):
        result = self.adapter.adapt(self.make_output([
            self.make_resource(storage_path="output/collected/missing.pdf")
        ]))

        self.assertEqual(len(result.resources), 1)
        self.assertFalse(result.resources[0].eligible_for_processing)
        self.assertEqual(result.resources[0].storage_path_status, "not_found")

    def test_successful_resource_without_storage_path_is_ineligible(self):
        resource = self.make_resource()
        del resource["storage_path"]
        result = self.adapter.adapt(self.make_output([resource]))

        self.assertFalse(result.resources[0].eligible_for_processing)
        self.assertEqual(result.resources[0].storage_path_status, "missing")
        self.assertIn("resource[0].storage_path is missing",
                      result.resources[0].validation_errors)

    def test_failed_resource_does_not_require_storage_path(self):
        failed = self.make_resource(
            http_status=404,
            content_length=None,
            file_size=0,
            collection_status="failed",
            error="HTTP 404",
        )
        result = self.adapter.adapt(self.make_output([failed]))

        self.assertEqual(result.resources[0].storage_path_status, "not_required")
        self.assertFalse(result.resources[0].eligible_for_processing)
        self.assertEqual(result.resources[0].collection_status, "failed")

    def test_non_success_collection_statuses_remain_ineligible(self):
        for status in COLLECTION_STATUSES - {"success"}:
            with self.subTest(status=status):
                resource = self.make_resource(collection_status=status)
                result = self.adapter.adapt(self.make_output([resource]))
                self.assertFalse(result.resources[0].eligible_for_processing)
                self.assertEqual(result.resources[0].collection_status, status)

    def test_missing_top_level_field_is_reported_without_dropping_resources(self):
        output = self.make_output([self.make_resource()])
        del output["discovery_input"]

        result = self.adapter.adapt(output)

        self.assertIn("missing top-level field: discovery_input", result.structure_errors)
        self.assertEqual(len(result.resources), 1)
        self.assertFalse(result.resources[0].eligible_for_processing)
        self.assertIn(
            "collection_structure_invalid",
            result.resources[0].ineligibility_reasons,
        )

    def test_null_or_empty_target_url_is_invalid_and_blocks_processing(self):
        stored_file = self.storage_dir / "report.pdf"
        stored_file.write_bytes(b"payload")

        for target_url in (None, "", "   "):
            with self.subTest(target_url=target_url):
                result = self.adapter.adapt(
                    self.make_output(
                        [self.make_resource(storage_path=str(stored_file))],
                        target_url=target_url,
                    )
                )

                self.assertIn(
                    "target_url must be a non-empty string",
                    result.structure_errors,
                )
                self.assertFalse(result.resources[0].eligible_for_processing)

    def test_invalid_summary_blocks_processing_but_retains_resources(self):
        stored_file = self.storage_dir / "report.pdf"
        stored_file.write_bytes(b"payload")
        output = self.make_output(
            [self.make_resource(storage_path=str(stored_file))]
        )
        output["summary"]["succeeded"] = "1"

        result = self.adapter.adapt(output)

        self.assertTrue(result.structure_errors)
        self.assertEqual(len(result.resources), 1)
        self.assertFalse(result.resources[0].eligible_for_processing)
        self.assertIn(
            "collection_structure_invalid",
            result.resources[0].ineligibility_reasons,
        )

    def test_storage_path_with_null_byte_is_reported_not_raised(self):
        result = self.adapter.adapt(
            self.make_output([
                self.make_resource(storage_path="output/collected/bad\x00name.pdf")
            ])
        )

        self.assertEqual(result.resources[0].storage_path_status, "invalid_path")
        self.assertFalse(result.resources[0].eligible_for_processing)

    def test_relative_path_traversal_outside_storage_root_is_rejected(self):
        outside = self.base_dir / "outside.pdf"
        outside.write_bytes(b"outside")
        result = self.adapter.adapt(
            self.make_output([
                self.make_resource(storage_path="output/collected/../../outside.pdf")
            ])
        )

        self.assertEqual(
            result.resources[0].storage_path_status,
            "outside_storage_root",
        )
        self.assertFalse(result.resources[0].eligible_for_processing)

    def test_resources_must_be_a_list(self):
        result = self.adapter.adapt(self.make_output(resources="not a list"))

        self.assertIn("resources must be a list", result.structure_errors)
        self.assertEqual(result.resources, [])

    def test_invalid_resource_type_is_retained(self):
        invalid = ["not", "an", "object"]
        result = self.adapter.adapt(self.make_output([invalid]))

        self.assertEqual(result.resources[0].raw, invalid)
        self.assertFalse(result.resources[0].eligible_for_processing)
        self.assertTrue(result.resources[0].validation_errors)

    def test_invalid_resource_field_type_does_not_drop_resource(self):
        resource = self.make_resource(file_size="7")
        result = self.adapter.adapt(self.make_output([resource]))

        self.assertEqual(len(result.resources), 1)
        self.assertIn("resource[0].file_size must be an integer",
                      result.resources[0].validation_errors)
        self.assertEqual(result.resources[0].data["file_size"], "7")

    def test_file_size_and_content_length_remain_distinct(self):
        stored_file = self.storage_dir / "report.pdf"
        stored_file.write_bytes(b"payload")
        resource = self.make_resource(
            content_length=12,
            file_size=7,
            storage_path=str(stored_file),
        )
        result = self.adapter.adapt(self.make_output([resource]))

        self.assertEqual(result.resources[0].data["content_length"], 12)
        self.assertEqual(result.resources[0].data["file_size"], 7)

    def test_null_file_size_is_invalid(self):
        result = self.adapter.adapt(self.make_output([
            self.make_resource(file_size=None)
        ]))

        self.assertIn("resource[0].file_size must not be null",
                      result.resources[0].validation_errors)

    def test_unreadable_storage_file_is_distinguished(self):
        stored_file = self.storage_dir / "report.pdf"
        stored_file.write_bytes(b"payload")
        resource = self.make_resource(storage_path=str(stored_file))
        with mock.patch.object(Path, "open", side_effect=PermissionError):
            result = self.adapter.adapt(self.make_output([resource]))

        self.assertEqual(result.resources[0].storage_path_status, "unreadable")
        self.assertFalse(result.resources[0].eligible_for_processing)

    def test_empty_collection_output_resources_is_valid(self):
        result = self.adapter.adapt(self.make_output())

        self.assertEqual(result.structure_errors, [])
        self.assertEqual(result.resources, [])
        self.assertEqual(result.statistics["total_resources"], 0)

    def test_base_dir_must_be_absolute(self):
        with self.assertRaises(ValueError):
            CollectionInputAdapter(
                storage_dir="output/collected",
                base_dir="relative/project/root",
            )

    def test_load_relative_collection_output_path_uses_base_dir(self):
        output_path = self.write_output(self.make_output())

        result = self.adapter.load("collection_results.json")

        self.assertEqual(result.statistics["total_resources"], 0)
        self.assertTrue(output_path.is_file())

    def test_invalid_json_is_reported(self):
        path = self.base_dir / "invalid.json"
        path.write_text("{", encoding="utf-8")

        with self.assertRaises(CollectionInputError) as raised:
            self.adapter.load(path)

        self.assertEqual(raised.exception.kind, "invalid_json")

    def test_missing_output_file_is_reported(self):
        with self.assertRaises(CollectionInputError) as raised:
            self.adapter.load(self.base_dir / "missing.json")

        self.assertEqual(raised.exception.kind, "file_not_found")

    def test_path_outside_storage_root_is_rejected(self):
        outside = self.base_dir / "outside.pdf"
        outside.write_bytes(b"not in storage")
        result = self.adapter.adapt(self.make_output([
            self.make_resource(storage_path=str(outside))
        ]))

        self.assertFalse(result.resources[0].eligible_for_processing)
        self.assertEqual(
            result.resources[0].storage_path_status,
            "outside_storage_root",
        )

    def test_symlink_to_outside_storage_root_is_rejected(self):
        outside = self.base_dir / "outside.pdf"
        outside.write_bytes(b"not in storage")
        link = self.storage_dir / "outside-link.pdf"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("This environment does not permit creating symlinks")

        result = self.adapter.adapt(self.make_output([
            self.make_resource(storage_path=str(link))
        ]))

        self.assertEqual(
            result.resources[0].storage_path_status,
            "outside_storage_root",
        )

    def test_null_and_missing_fields_are_distinguished(self):
        resource = self.make_resource()
        del resource["final_url"]
        result = self.adapter.adapt(self.make_output([resource]))

        self.assertIn("resource[0].final_url is missing",
                      result.resources[0].validation_errors)
        self.assertIsNone(result.resources[0].data["final_url"])
        self.assertNotIn("resource[0].storage_path is missing",
                         result.resources[0].validation_errors)
        self.assertIsNone(result.resources[0].data["storage_path"])


if __name__ == "__main__":
    unittest.main()
