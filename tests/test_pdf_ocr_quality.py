"""Real-Tesseract quality test for the TC11 collected PDF fixture."""

from __future__ import annotations

import json
from pathlib import Path
import unittest
from urllib.parse import urlparse
from unittest import mock
from uuid import UUID, uuid4

from osint.input_adapter import CollectionInputAdapter
from osint.processing.models import CollectionInput, RawExtraction
from osint.processing.parsers import PDFParser, ParserRegistry


PROJECT_ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH_PATH = PROJECT_ROOT / "tests" / "fixtures" / "pdf_ocr_ground_truth.json"
COLLECTION_OUTPUT_PATH = PROJECT_ROOT / "output" / "collection_results.json"
RAW_EXTRACTIONS_DIR = PROJECT_ROOT / "output" / "processing" / "raw_extractions"
FIXTURE_URL_PATH = "/documents/Vietnamese_OCR_Test.pdf"


def _normalized_text(value: str) -> str:
    return " ".join(value.split())


def _save_raw_extraction(
    extraction: RawExtraction,
    resource_id: str,
) -> Path:
    try:
        UUID(resource_id)
    except (ValueError, AttributeError) as exc:
        raise ValueError("resource_id must be a UUID string") from exc
    RAW_EXTRACTIONS_DIR.mkdir(parents=True, exist_ok=True)
    output_path = RAW_EXTRACTIONS_DIR / f"{resource_id}.json"
    output_path.write_text(extraction.to_json(indent=2), encoding="utf-8")
    return output_path


class PDFOcrQualityTests(unittest.TestCase):
    def test_raw_extraction_is_saved_when_ocr_is_unavailable(self):
        fixture_path = PROJECT_ROOT / "osint_test_site" / "site" / "documents" / "Vietnamese_OCR_Test.pdf"
        resource_id = str(uuid4())
        resource = CollectionInput(
            source_url="http://127.0.0.1:8000/documents/Vietnamese_OCR_Test.pdf",
            final_url="http://127.0.0.1:8000/documents/Vietnamese_OCR_Test.pdf",
            discovered_from="http://127.0.0.1:8000/",
            discovery_method="html_link",
            discovery_input="TC11 fixture",
            collected_at="2026-11-04T00:00:00+00:00",
            file_name=fixture_path.name,
            storage_path=str(fixture_path),
            content_type="application/pdf",
            resource_type="pdf",
            file_size=fixture_path.stat().st_size,
            http_status=200,
            content_length=fixture_path.stat().st_size,
            collection_status="success",
            validation_errors=[],
            storage_path_status="accessible",
            eligible_for_processing=True,
            ineligibility_reasons=[],
            raw_record={},
        )
        parser = PDFParser(base_dir=PROJECT_ROOT)
        with mock.patch.object(
            parser,
            "_prepare_ocr",
            return_value=(
                None,
                (
                    "PDF_OCR_EXECUTABLE_MISSING",
                    "Tesseract is not installed or is not available on PATH",
                ),
            ),
        ):
            extraction = parser.parse(resource, resource_id=resource_id)

        self.assertEqual(extraction.ocr.status, "unavailable")
        output_path = _save_raw_extraction(extraction, resource_id)
        self.assertEqual(
            output_path,
            RAW_EXTRACTIONS_DIR / f"{resource_id}.json",
        )
        restored = RawExtraction.from_json(output_path.read_text(encoding="utf-8"))
        self.assertEqual(restored.to_dict(), extraction.to_dict())
        self.assertIn("Nguyễn Thị Minh Anh", output_path.read_text(encoding="utf-8"))

    def test_collected_pdf_matches_vietnamese_ground_truth(self):
        if not COLLECTION_OUTPUT_PATH.is_file():
            self.skipTest(
                "Run Discovery and Collection first; "
                "output/collection_results.json is missing"
            )

        ground_truth = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
        adapter = CollectionInputAdapter.from_config(
            PROJECT_ROOT / "config" / "collection_config.json",
            base_dir=PROJECT_ROOT,
        )
        adapted = adapter.load(COLLECTION_OUTPUT_PATH)
        candidates = [
            item for item in adapted.resources
            if isinstance(item.data.get("source_url"), str)
            and urlparse(item.data["source_url"]).path == FIXTURE_URL_PATH
        ]
        if not candidates:
            self.skipTest(
                "Run Discovery and Collection after adding the TC11 PDF; "
                "the current Collection Output does not contain it"
            )
        self.assertEqual(len(candidates), 1, "TC11 PDF must occur once in Collection")
        adapted_resource = candidates[0]
        self.assertTrue(
            adapted_resource.eligible_for_processing,
            msg=f"TC11 PDF is not eligible: {adapted_resource.ineligibility_reasons}",
        )
        resource = CollectionInput.from_adapter_resource(
            adapted_resource,
            discovery_input=adapted.collection_metadata.get("discovery_input"),
        )

        registry = ParserRegistry()
        parser = PDFParser(base_dir=PROJECT_ROOT)
        registry.register(parser)
        selection = registry.select(resource)
        self.assertTrue(selection.selected, selection.reason)
        resource_id = str(uuid4())
        extraction = selection.parser.parse(resource, resource_id=resource_id)
        output_path = _save_raw_extraction(extraction, resource_id)
        restored = RawExtraction.from_json(output_path.read_text(encoding="utf-8"))
        self.assertEqual(restored.to_dict(), extraction.to_dict())

        if extraction.ocr.status == "unavailable":
            unavailable_details = [
                artifact.get("error_code", artifact["status"])
                for artifact in extraction.ocr.artifacts
                if artifact["status"] == "unavailable"
            ]
            self.skipTest(
                "RawExtraction was saved, but real OCR is unavailable: "
                + ", ".join(unavailable_details)
            )

        self.assertEqual(extraction.extraction_status, "success")
        self.assertEqual(extraction.ocr.status, "success")
        self.assertEqual(extraction.ocr.engine, "tesseract")
        self.assertEqual(extraction.ocr.language_hints, ground_truth["language_hints"])
        self.assertEqual(len(extraction.documents), 3)
        self.assertEqual(
            {artifact["page"] for artifact in extraction.ocr.artifacts},
            {2, 3},
        )

        for expected in ground_truth["pages"]:
            with self.subTest(page=expected["page"]):
                document = extraction.documents[expected["page"] - 1]
                extracted_text = document.text or ""
                normalized_extracted = _normalized_text(extracted_text)

                self.assertIn(
                    _normalized_text(expected["expected_text"]),
                    normalized_extracted,
                )
                if expected["text_layer"]:
                    self.assertIn(
                        _normalized_text(expected["text_layer"]),
                        normalized_extracted,
                    )
                    layer_blocks = [
                        block for block in document.blocks
                        if block.get("source") == "text_layer"
                    ]
                    self.assertEqual(len(layer_blocks), 1)
                    block = layer_blocks[0]
                    self.assertEqual(
                        extracted_text[block["start"]:block["end"]],
                        document.text[:block["end"]],
                    )
                else:
                    self.assertFalse(any(
                        block.get("source") == "text_layer"
                        for block in document.blocks
                    ))

                if expected["image_text"]:
                    self.assertIn(
                        _normalized_text(expected["image_text"]),
                        normalized_extracted,
                    )
                    ocr_blocks = [
                        block for block in document.blocks
                        if block.get("source") == "ocr"
                    ]
                    self.assertEqual(len(ocr_blocks), 1)
                    block = ocr_blocks[0]
                    self.assertEqual(
                        extracted_text[block["start"]:block["end"]].strip(),
                        extracted_text[block["start"]:block["end"]],
                    )
                    self.assertLessEqual(block["end"], len(extracted_text))
                    self.assertEqual(block["engine"], "tesseract")

                self.assertIn("Nguyễn Thị Minh Anh", extracted_text)
                self.assertIn("0987654321", extracted_text)
                self.assertIn("minhanh@example.vn", extracted_text)
                self.assertIn("12 phố Trần Hưng Đạo, Hà Nội", extracted_text)

        mixed_page = extraction.documents[2].text or ""
        self.assertEqual(mixed_page.count("Nguyễn Thị Minh Anh"), 1)
        self.assertEqual(mixed_page.count("minhanh@example.vn"), 1)

if __name__ == "__main__":
    unittest.main()
