import unittest
from inspect import isabstract
from typing import Any
from uuid import uuid4

from osint.processing.models import (
    CollectionInput,
    ParserInfo,
    RawExtraction,
    RawExtractionSource,
)
from osint.processing.parsers import (
    Parser,
    ParserConflictError,
    ParserInputError,
    ParserMetadataError,
    ParserNotFoundError,
    ParserOutputError,
    ParserRegistrationError,
    ParserRegistry,
    ResourceNotEligibleError,
)


RESOURCE_ID = "2f1c1d57-3c22-4efb-8ec2-4e51b063c095"


class DummyParser(Parser):
    parser_name: str = "dummy"
    parser_version: str = "1.0"
    resource_types: tuple[str, ...] = ("pdf",)
    mime_types: tuple[str, ...] = ("application/pdf",)
    output_source_id: str | None = None
    output_name: str | None = None
    output_version: str | None = None
    output_value: Any = None
    mutate_resource: bool = False

    @property
    def name(self):
        return self.parser_name

    @property
    def version(self):
        return self.parser_version

    @property
    def supported_resource_types(self):
        return self.resource_types

    @property
    def supported_mime_types(self):
        return self.mime_types

    def _parse_resource(self, resource, *, resource_id):
        self.parse_calls += 1
        if self.mutate_resource:
            resource.raw_record["mutated"] = True
        if self.output_value is not None:
            return self.output_value
        return RawExtraction(
            source=RawExtractionSource(
                resource_id=self.output_source_id or resource_id,
                file_type="pdf",
                mime_type="application/pdf",
            ),
            parser=ParserInfo(
                name=self.output_name or self.name,
                version=self.output_version or self.version,
            ),
            extraction_status="success",
        )

    def __init__(self):
        self.parse_calls = 0


class MissingMethodParser(Parser):
    @property
    def name(self):
        return "missing-method"

    @property
    def version(self):
        return "1"

    @property
    def supported_resource_types(self):
        return ("pdf",)

    @property
    def supported_mime_types(self):
        return ("application/pdf",)


class ParserRegistryTests(unittest.TestCase):
    def make_parser(
        self,
        *,
        name: str = "dummy",
        version: str = "1.0",
        resource_types: tuple[str, ...] = ("pdf",),
        mime_types: tuple[str, ...] = ("application/pdf",),
    ):
        return type(
            f"{name.title().replace('-', '')}Parser",
            (DummyParser,),
            {
                "parser_name": name,
                "parser_version": version,
                "resource_types": resource_types,
                "mime_types": mime_types,
            },
        )()

    def make_resource(
        self,
        *,
        resource_type: str | None = "pdf",
        content_type: str | None = "application/pdf",
        file_name="report.pdf",
        eligible=True,
        collection_status="success",
        validation_errors=None,
    ):
        return CollectionInput(
            source_url="https://example.test/report",
            final_url="https://example.test/report",
            discovered_from=None,
            discovery_method="seed",
            discovery_input="discovery.json",
            collected_at="2026-10-31T10:37:01+00:00",
            file_name=file_name,
            storage_path="output/collected/report.pdf",
            content_type=content_type,
            resource_type=resource_type,
            file_size=123,
            http_status=200 if collection_status == "success" else 404,
            content_length=123,
            collection_status=collection_status,
            validation_errors=validation_errors or [],
            storage_path_status="accessible" if eligible else "not_required",
            eligible_for_processing=eligible,
            ineligibility_reasons=[] if eligible else ["not_eligible"],
            raw_record={"source_url": "https://example.test/report"},
        )

    def test_dummy_parser_implements_interface_and_returns_raw_extraction(self):
        parser = DummyParser()

        result = parser.parse(self.make_resource(), resource_id=RESOURCE_ID)

        self.assertIsInstance(result, RawExtraction)
        self.assertEqual(result.source.resource_id, RESOURCE_ID)
        self.assertEqual(result.parser.name, parser.name)
        self.assertEqual(result.parser.version, parser.version)

    def test_parser_missing_required_method_is_abstract(self):
        self.assertTrue(isabstract(MissingMethodParser))

    def test_parser_missing_name_or_version_is_rejected(self):
        cases = (("", "1.0"), ("dummy", ""))
        for name, version in cases:
            with self.subTest(name=name, version=version):
                registry = ParserRegistry()
                with self.assertRaises(ParserMetadataError):
                    registry.register(self.make_parser(name=name, version=version))

    def test_invalid_resource_type_or_mime_metadata_is_rejected(self):
        invalid_metadata: tuple[dict[str, Any], ...] = (
            {"resource_types": ()},
            {"resource_types": ("",)},
            {"resource_types": ("bad/type",)},
            {"mime_types": ()},
            {"mime_types": ("application",)},
            {"mime_types": ("application/pdf; charset=utf-8",)},
        )
        for metadata in invalid_metadata:
            with self.subTest(metadata=metadata):
                registry = ParserRegistry()
                with self.assertRaises(ParserMetadataError):
                    registry.register(self.make_parser(
                        resource_types=metadata.get("resource_types", ("pdf",)),
                        mime_types=metadata.get(
                            "mime_types",
                            ("application/pdf",),
                        ),
                    ))

    def test_non_parser_object_is_rejected(self):
        non_parser: Any = object()
        with self.assertRaisesRegex(ParserRegistrationError, "Parser interface"):
            ParserRegistry().register(non_parser)

    def test_parser_returning_wrong_type_is_rejected(self):
        parser = DummyParser()
        parser.output_value = {"not": "a RawExtraction"}

        with self.assertRaises(ParserOutputError):
            parser.parse(self.make_resource(), resource_id=RESOURCE_ID)

    def test_parser_name_or_version_mismatch_is_rejected(self):
        for attribute, value in (("output_name", "other"), ("output_version", "2.0")):
            parser = DummyParser()
            setattr(parser, attribute, value)
            with self.subTest(attribute=attribute):
                with self.assertRaises(ParserOutputError):
                    parser.parse(self.make_resource(), resource_id=RESOURCE_ID)

    def test_raw_extraction_resource_id_mismatch_is_rejected(self):
        parser = DummyParser()
        parser.output_source_id = str(uuid4())

        with self.assertRaisesRegex(
            ParserOutputError,
            "source.resource_id must match resource_id",
        ):
            parser.parse(self.make_resource(), resource_id=RESOURCE_ID)

    def test_parser_cannot_mutate_the_caller_collection_input(self):
        parser = DummyParser()
        parser.mutate_resource = True
        resource = self.make_resource()

        parser.parse(resource, resource_id=RESOURCE_ID)

        self.assertNotIn("mutated", resource.raw_record)

    def test_ineligible_resource_is_rejected_before_parser_runs(self):
        parser = DummyParser()
        resource = self.make_resource(
            eligible=False,
            collection_status="failed",
        )

        with self.assertRaises(ResourceNotEligibleError):
            parser.parse(resource, resource_id=RESOURCE_ID)
        self.assertEqual(parser.parse_calls, 0)

    def test_parse_requires_valid_processor_assigned_uuid(self):
        with self.assertRaises(ParserInputError):
            DummyParser().parse(self.make_resource(), resource_id="not-a-uuid")

    def test_register_and_get_parser_by_name(self):
        parser = DummyParser()
        registry = ParserRegistry()

        registry.register(parser)

        self.assertIs(registry.get_parser("dummy"), parser)
        self.assertIs(registry.get_parser("DUMMY"), parser)

    def test_duplicate_parser_name_is_rejected_case_insensitively(self):
        registry = ParserRegistry()
        registry.register(DummyParser())

        with self.assertRaises(ParserConflictError):
            registry.register(self.make_parser(name="DUMMY"))

    def test_resource_type_conflict_is_rejected(self):
        registry = ParserRegistry()
        registry.register(DummyParser())

        with self.assertRaisesRegex(ParserConflictError, "resource types"):
            registry.register(self.make_parser(
                name="other",
                resource_types=("pdf",),
                mime_types=("application/x-other",),
            ))

    def test_mime_type_overlap_is_allowed_for_distinct_resource_types(self):
        registry = ParserRegistry()
        registry.register(DummyParser())

        other = self.make_parser(
            name="other",
            resource_types=("document",),
            mime_types=("application/pdf",),
        )
        registry.register(other)

        selection = registry.select(self.make_resource(
            resource_type="document",
            content_type="application/pdf",
        ))

        self.assertTrue(selection.selected)
        self.assertIs(selection.parser, other)

    def test_ambiguous_mime_only_selection_is_not_arbitrary(self):
        registry = ParserRegistry()
        registry.register(DummyParser())
        registry.register(self.make_parser(
            name="other",
            resource_types=("document",),
            mime_types=("application/pdf",),
        ))

        selection = registry.select(self.make_resource(
            resource_type=None,
            content_type="application/pdf",
        ))

        self.assertFalse(selection.selected)
        self.assertIsNone(selection.parser)
        self.assertEqual(selection.status, "unsupported")
        self.assertIn("multiple parsers", selection.reason)

    def test_unregister_parser(self):
        registry = ParserRegistry()
        parser = DummyParser()
        registry.register(parser)

        removed = registry.unregister("dummy")

        self.assertIs(removed, parser)
        self.assertEqual(registry.list_parsers(), ())

    def test_unregister_unknown_parser_raises_clear_error(self):
        with self.assertRaisesRegex(ParserNotFoundError, "not registered"):
            ParserRegistry().unregister("missing")

    def test_list_parsers_returns_registered_parsers(self):
        registry = ParserRegistry()
        first = DummyParser()
        second = self.make_parser(
            name="text",
            resource_types=("text",),
            mime_types=("text/plain",),
        )
        registry.register(first)
        registry.register(second)

        self.assertEqual(registry.list_parsers(), (first, second))

    def test_selects_parser_by_resource_type_and_confirms_mime(self):
        registry = ParserRegistry()
        parser = DummyParser()
        registry.register(parser)

        selection = registry.select(self.make_resource())

        self.assertTrue(selection.selected)
        self.assertIs(selection.parser, parser)
        self.assertEqual(selection.status, "selected")
        self.assertIn("resource_type", selection.reason)

    def test_selects_by_mime_when_no_resource_type_matches(self):
        registry = ParserRegistry()
        parser = DummyParser()
        registry.register(parser)

        selection = registry.select(self.make_resource(resource_type="unknown"))

        self.assertIs(selection.parser, parser)
        self.assertIn("MIME type", selection.reason)

    def test_mime_matching_ignores_case_and_parameters(self):
        registry = ParserRegistry()
        parser = DummyParser()
        registry.register(parser)

        selection = registry.select(self.make_resource(
            resource_type=None,
            content_type="Application/PDF; charset=UTF-8",
        ))

        self.assertIs(selection.parser, parser)

    def test_resource_type_and_mime_mismatch_is_not_silently_selected(self):
        registry = ParserRegistry()
        pdf_parser = DummyParser()
        text_parser = self.make_parser(
            name="text",
            resource_types=("text",),
            mime_types=("text/plain",),
        )
        registry.register(pdf_parser)
        registry.register(text_parser)

        selection = registry.select(self.make_resource(content_type="text/plain"))

        self.assertFalse(selection.selected)
        self.assertIsNone(selection.parser)
        self.assertEqual(selection.status, "inconsistent")

    def test_resource_type_parser_rejects_unrecognized_mime_type(self):
        registry = ParserRegistry()
        registry.register(DummyParser())

        selection = registry.select(
            self.make_resource(content_type="application/octet-stream")
        )

        self.assertFalse(selection.selected)
        self.assertEqual(selection.status, "inconsistent")

    def test_no_matching_parser_returns_structured_unsupported_result(self):
        selection = ParserRegistry().select(
            self.make_resource(resource_type="unknown", content_type="text/plain")
        )

        self.assertFalse(selection.selected)
        self.assertIsNone(selection.parser)
        self.assertEqual(selection.status, "unsupported")
        self.assertTrue(selection.reason)

    def test_file_extension_is_not_used_for_selection(self):
        registry = ParserRegistry()
        registry.register(DummyParser())

        selection = registry.select(self.make_resource(
            resource_type=None,
            content_type=None,
            file_name="report.pdf",
        ))

        self.assertFalse(selection.selected)
        self.assertEqual(selection.status, "unsupported")

    def test_known_unimplemented_format_is_unsupported(self):
        registry = ParserRegistry()
        registry.register(DummyParser())

        selection = registry.select(self.make_resource(
            resource_type="image",
            content_type="image/png",
            file_name="image.png",
        ))

        self.assertFalse(selection.selected)
        self.assertEqual(selection.status, "unsupported")
        self.assertIn("No parser supports resource_type 'image'", selection.reason)

    def test_unknown_extension_does_not_infer_a_parser(self):
        registry = ParserRegistry()
        registry.register(DummyParser())

        selection = registry.select(self.make_resource(
            resource_type=None,
            content_type=None,
            file_name="payload.unknown",
        ))

        self.assertFalse(selection.selected)
        self.assertEqual(selection.status, "unsupported")
        self.assertIn("file extensions are not used", selection.reason)

    def test_unmatched_and_missing_mime_are_unsupported(self):
        registry = ParserRegistry()
        registry.register(DummyParser())

        for content_type in ("application/x-unknown", None):
            with self.subTest(content_type=content_type):
                selection = registry.select(self.make_resource(
                    resource_type=None,
                    content_type=content_type,
                ))
                self.assertFalse(selection.selected)
                self.assertIsNone(selection.parser)
                self.assertEqual(selection.status, "unsupported")

    def test_ineligible_resource_is_not_selected(self):
        registry = ParserRegistry()
        registry.register(DummyParser())

        selection = registry.select(self.make_resource(
            eligible=False,
            collection_status="failed",
        ))

        self.assertFalse(selection.selected)
        self.assertIsNone(selection.parser)
        self.assertEqual(selection.status, "ineligible")

    def test_selection_rejects_resource_mutated_after_p08_validation(self):
        registry = ParserRegistry()
        registry.register(DummyParser())
        resource = self.make_resource()
        resource.http_status = 404

        selection = registry.select(resource)

        self.assertFalse(selection.selected)
        self.assertEqual(selection.status, "ineligible")
        self.assertIn("P08 data contract", selection.reason)

    def test_parse_rejects_resource_mutated_after_p08_validation(self):
        parser = DummyParser()
        resource = self.make_resource()
        resource.file_size = None

        with self.assertRaisesRegex(ParserInputError, "P08 data contract"):
            parser.parse(resource, resource_id=RESOURCE_ID)
        self.assertEqual(parser.parse_calls, 0)

    def test_metadata_change_after_registration_is_rejected(self):
        parser = DummyParser()
        registry = ParserRegistry()
        registry.register(parser)
        parser.parser_version = "2.0"

        with self.assertRaises(ParserMetadataError):
            registry.select(self.make_resource())


if __name__ == "__main__":
    unittest.main()
