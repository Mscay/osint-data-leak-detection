import tempfile
import unittest
from pathlib import Path
from unittest import mock
from uuid import uuid4

import pymupdf
import pytesseract

from osint.processing.models import (
    CollectionInput,
    RawExtraction,
)
from osint.processing.parsers import (
    PDFParser,
    Parser,
    ParserRegistry,
    ResourceNotEligibleError,
)


class PDFParserTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.base_dir = Path(self.temp_dir.name)
        self.parser = PDFParser(base_dir=self.base_dir)
        self.resource_id = str(uuid4())

    def make_resource(
        self,
        path: Path,
        *,
        resource_type="pdf",
        content_type="application/pdf",
        eligible=True,
        collection_status="success",
    ):
        return CollectionInput(
            source_url="https://example.test/document.pdf",
            final_url="https://example.test/document.pdf",
            discovered_from="https://example.test/",
            discovery_method="html_link",
            discovery_input="discovery.json",
            collected_at="2026-11-03T00:00:00+00:00",
            file_name=path.name,
            storage_path=str(path),
            content_type=content_type,
            resource_type=resource_type,
            file_size=path.stat().st_size if path.is_file() else 0,
            http_status=200 if collection_status == "success" else 404,
            content_length=None,
            collection_status=collection_status,
            validation_errors=[],
            storage_path_status="accessible" if eligible else "not_required",
            eligible_for_processing=eligible,
            ineligibility_reasons=[] if eligible else ["not_eligible"],
            raw_record={"source_url": "https://example.test/document.pdf"},
        )

    def create_pdf(
        self,
        name="sample.pdf",
        *,
        pages=("First page text",),
        metadata=None,
        encryption=False,
    ):
        path = self.base_dir / name
        document = pymupdf.open()
        for text in pages:
            page = document.new_page()
            if text is not None:
                page.insert_text((72, 72), text)
        if metadata is not None:
            document.set_metadata(metadata)
        save_options = {}
        if encryption:
            save_options.update(
                encryption=pymupdf.PDF_ENCRYPT_AES_256,
                owner_pw="owner",
                user_pw="user",
            )
        document.save(path, **save_options)
        document.close()
        return path

    def create_pdf_with_images(self, name, pages):
        path = self.base_dir / name
        image_pixmap = pymupdf.Pixmap(
            pymupdf.csRGB,
            pymupdf.IRect(0, 0, 200, 100),
            0,
        )
        image_pixmap.clear_with(255)
        image_bytes = image_pixmap.tobytes("png")
        document = pymupdf.open()
        for text, include_image in pages:
            page = document.new_page()
            if text is not None:
                page.insert_text((72, 72), text)
            if include_image:
                page.insert_image(page.rect, stream=image_bytes)
        document.save(path)
        document.close()
        return path

    def parse(self, path, **resource_kwargs):
        return self.parser.parse(
            self.make_resource(path, **resource_kwargs),
            resource_id=self.resource_id,
        )

    def test_parser_implements_interface_and_declares_metadata(self):
        self.assertIsInstance(self.parser, Parser)
        self.assertEqual(self.parser.name, "pdf")
        self.assertEqual(self.parser.version, "1.1.0")
        self.assertEqual(self.parser.supported_resource_types, ("pdf",))
        self.assertEqual(self.parser.supported_mime_types, ("application/pdf",))

    def test_parser_registers_and_registry_selects_by_collection_metadata(self):
        registry = ParserRegistry()
        registry.register(self.parser)
        path = self.create_pdf()

        selection = registry.select(self.make_resource(path))

        self.assertTrue(selection.selected)
        self.assertIs(selection.parser, self.parser)

    def test_extracts_single_page_text_as_raw_extraction(self):
        path = self.create_pdf(pages=("Hello PDF",))

        result = self.parse(path)

        self.assertIsInstance(result, RawExtraction)
        self.assertEqual(result.source.resource_id, self.resource_id)
        self.assertEqual(result.parser.name, self.parser.name)
        self.assertEqual(result.parser.version, self.parser.version)
        self.assertEqual(result.extraction_status, "success")
        self.assertEqual(len(result.documents), 1)
        self.assertEqual(result.documents[0].text, "Hello PDF\n")
        self.assertEqual(result.documents[0].kind, "pdf_page")
        self.assertEqual(result.documents[0].ordinal, 1)
        self.assertEqual(result.documents[0].locator, {"page": 1})
        self.assertEqual(result.documents[0].blocks[0]["end"],
                         len(result.documents[0].text))

    def test_extracts_multiple_pages_in_original_order(self):
        path = self.create_pdf(pages=("First page", "Second page", "Third page"))

        result = self.parse(path)

        self.assertEqual(
            [page.ordinal for page in result.documents],
            [1, 2, 3],
        )
        self.assertEqual(
            [page.locator for page in result.documents],
            [{"page": 1}, {"page": 2}, {"page": 3}],
        )
        self.assertEqual(
            [page.text.strip() for page in result.documents],
            ["First page", "Second page", "Third page"],
        )
        self.assertEqual(
            len({page.document_id for page in result.documents}),
            3,
        )

    def test_extracts_available_pdf_metadata_without_inference(self):
        path = self.create_pdf(metadata={
            "title": "Sample report",
            "author": "Test author",
            "subject": "PDF parser tests",
        })

        result = self.parse(path)

        pdf_metadata = result.metadata["pdf"]
        self.assertEqual(pdf_metadata["title"], "Sample report")
        self.assertEqual(pdf_metadata["author"], "Test author")
        self.assertEqual(pdf_metadata["subject"], "PDF parser tests")
        self.assertIn("pdf_version", pdf_metadata)
        self.assertEqual(pdf_metadata["page_count"], 1)
        self.assertFalse(pdf_metadata["is_encrypted"])
        self.assertNotIn("creator", pdf_metadata)
        self.assertNotIn("producer", pdf_metadata)

    def test_text_only_page_does_not_run_ocr(self):
        path = self.create_pdf(pages=("Text layer only",))

        with mock.patch.object(self.parser, "_prepare_ocr") as prepare_ocr:
            result = self.parse(path)

        prepare_ocr.assert_not_called()
        self.assertEqual(result.ocr.status, "not_requested")
        self.assertEqual(result.documents[0].text, "Text layer only\n")
        self.assertEqual(result.documents[0].blocks[0]["source"], "text_layer")

    def test_page_without_text_is_retained_when_ocr_returns_no_text(self):
        path = self.create_pdf(pages=(None,))
        self.parser = PDFParser(
            base_dir=self.base_dir,
            ocr_engine=mock.Mock(return_value=""),
        )

        result = self.parse(path)

        self.assertEqual(result.extraction_status, "success")
        self.assertEqual(len(result.documents), 1)
        self.assertEqual(result.documents[0].text, "")
        self.assertEqual(result.documents[0].blocks, [])
        self.assertEqual(result.ocr.status, "success")
        self.assertEqual(result.ocr.artifacts[0]["recognized_characters"], 0)
        self.assertIn("PDF_OCR_NO_TEXT", [error.error_code for error in result.errors])
        text_layer_error = next(
            error for error in result.errors
            if error.error_code == "PDF_TEXT_LAYER_NOT_FOUND"
        )
        self.assertEqual(text_layer_error.severity, "warning")
        self.assertTrue(text_layer_error.recoverable)
        self.assertEqual(text_layer_error.locator, {"page": 1})

    def test_scanned_page_adds_ocr_text_and_provenance(self):
        path = self.create_pdf_with_images("scan.pdf", [(None, True)])
        self.parser = PDFParser(
            base_dir=self.base_dir,
            ocr_engine=mock.Mock(return_value="Recognized scan text"),
        )

        result = self.parse(path)

        page = result.documents[0]
        self.assertEqual(page.text, "Recognized scan text")
        self.assertEqual(result.extraction_status, "success")
        self.assertEqual(page.blocks[0]["kind"], "ocr_text")
        self.assertEqual(page.blocks[0]["source"], "ocr")
        self.assertEqual((page.blocks[0]["start"], page.blocks[0]["end"]), (0, len(page.text)))
        self.assertEqual(result.ocr.status, "success")
        self.assertEqual(result.ocr.engine, "tesseract")
        self.assertEqual(result.ocr.language_hints, ["vie", "eng"])
        self.assertEqual(result.ocr.artifacts[0]["page"], 1)
        text_layer_error = next(
            error for error in result.errors
            if error.error_code == "PDF_TEXT_LAYER_NOT_FOUND"
        )
        self.assertEqual(text_layer_error.severity, "warning")
        self.assertTrue(text_layer_error.recoverable)
        self.assertEqual(text_layer_error.locator, {"page": 1})

    def test_mixed_page_keeps_text_layer_and_adds_image_ocr(self):
        path = self.create_pdf_with_images(
            "mixed.pdf",
            [("Text layer sentence.", True)],
        )
        self.parser = PDFParser(
            base_dir=self.base_dir,
            ocr_engine=mock.Mock(return_value="Text from scanned image."),
        )

        result = self.parse(path)

        page = result.documents[0]
        self.assertTrue(page.text.startswith("Text layer sentence.\n"))
        self.assertIn("Text from scanned image.", page.text)
        self.assertEqual(
            [block["source"] for block in page.blocks],
            ["text_layer", "ocr"],
        )
        self.assertEqual(page.blocks[0]["end"], len("Text layer sentence.\n"))
        self.assertEqual(page.blocks[1]["start"], page.text.index("Text from scanned image."))
        self.assertEqual(page.blocks[1]["end"], len(page.text))

    def test_mixed_pages_run_ocr_only_where_needed(self):
        path = self.create_pdf_with_images(
            "mixed-pages.pdf",
            [("Text only", False), (None, True), ("Text with image", True)],
        )
        ocr_engine = mock.Mock(side_effect=["Scan page OCR", "Image OCR"])
        self.parser = PDFParser(base_dir=self.base_dir, ocr_engine=ocr_engine)

        result = self.parse(path)

        self.assertEqual(ocr_engine.call_count, 2)
        self.assertEqual(result.documents[0].text.strip(), "Text only")
        self.assertEqual(result.documents[1].text, "Scan page OCR")
        self.assertIn("Image OCR", result.documents[2].text)
        self.assertEqual([item["page"] for item in result.ocr.artifacts], [2, 3])
        self.assertEqual(result.ocr.status, "success")

    def test_ocr_failure_on_one_page_does_not_stop_later_pages(self):
        path = self.create_pdf_with_images(
            "ocr-failure.pdf",
            [(None, True), (None, True)],
        )
        ocr_engine = mock.Mock(
            side_effect=[RuntimeError("simulated OCR failure"), "Second page OCR"]
        )
        self.parser = PDFParser(base_dir=self.base_dir, ocr_engine=ocr_engine)

        result = self.parse(path)

        self.assertEqual(result.ocr.status, "partial_success")
        self.assertEqual(result.documents[0].text, "")
        self.assertEqual(result.documents[1].text, "Second page OCR")
        errors = [error for error in result.errors if error.error_code == "PDF_OCR_FAILED"]
        self.assertEqual(errors[0].locator, {"page": 1})

    def test_missing_tesseract_is_recorded_as_unavailable(self):
        path = self.create_pdf(pages=(None,))
        self.parser = PDFParser(base_dir=self.base_dir)
        with mock.patch(
            "pytesseract.get_languages",
            side_effect=pytesseract.TesseractNotFoundError(),
        ):
            result = self.parse(path)

        self.assertEqual(result.ocr.status, "unavailable")
        self.assertEqual(result.ocr.artifacts[0]["status"], "unavailable")
        self.assertIn(
            "PDF_OCR_EXECUTABLE_MISSING",
            [error.error_code for error in result.errors],
        )

    def test_missing_language_data_is_recorded_as_unavailable(self):
        path = self.create_pdf(pages=(None,))
        self.parser = PDFParser(base_dir=self.base_dir)
        with mock.patch("pytesseract.get_languages", return_value=["eng"]):
            result = self.parse(path)

        self.assertEqual(result.ocr.status, "unavailable")
        self.assertEqual(
            result.ocr.artifacts[0]["error_code"],
            "PDF_OCR_LANGUAGE_DATA_MISSING",
        )

    def test_duplicate_ocr_of_text_layer_is_suppressed(self):
        path = self.create_pdf_with_images(
            "duplicate.pdf",
            [("Same text content is already present.", True)],
        )
        self.parser = PDFParser(
            base_dir=self.base_dir,
            ocr_engine=mock.Mock(
                return_value="Same text content is already present."
            ),
        )

        result = self.parse(path)

        page = result.documents[0]
        self.assertEqual(page.text, "Same text content is already present.\n")
        self.assertEqual(len(page.blocks), 1)
        self.assertEqual(
            result.ocr.artifacts[0]["suppressed_duplicate_lines"],
            1,
        )

    def test_uncertain_ocr_overlap_is_retained_and_reported(self):
        path = self.create_pdf_with_images(
            "uncertain-duplicate.pdf",
            [("Government", True)],
        )
        self.parser = PDFParser(
            base_dir=self.base_dir,
            ocr_engine=mock.Mock(return_value="Governrnent"),
        )

        result = self.parse(path)

        self.assertIn("Governrnent", result.documents[0].text)
        self.assertEqual(result.ocr.artifacts[0]["uncertain_lines_retained"], 1)

    def test_ocr_round_trip_preserves_artifacts_and_block_offsets(self):
        path = self.create_pdf_with_images(
            "round-trip-ocr.pdf",
            [("Layer text.", True)],
        )
        self.parser = PDFParser(
            base_dir=self.base_dir,
            ocr_engine=mock.Mock(return_value="Additional OCR text."),
        )

        result = self.parse(path)
        restored = RawExtraction.from_json(result.to_json())

        self.assertEqual(restored.to_dict(), result.to_dict())
        page = restored.documents[0]
        ocr_block = page.blocks[1]
        self.assertEqual(
            page.text[ocr_block["start"]:ocr_block["end"]],
            "Additional OCR text.",
        )

    def test_ocr_render_failure_keeps_text_layer(self):
        path = self.create_pdf_with_images(
            "render-failure.pdf",
            [("Preserved layer text.", True)],
        )
        self.parser = PDFParser(
            base_dir=self.base_dir,
            ocr_engine=mock.Mock(return_value="unused"),
        )
        with mock.patch.object(
            pymupdf.Page,
            "get_pixmap",
            side_effect=RuntimeError("simulated render failure"),
        ):
            result = self.parse(path)

        self.assertIn("Preserved layer text.", result.documents[0].text)
        self.assertEqual(result.ocr.status, "failed")
        self.assertIn(
            "PDF_OCR_RENDER_FAILED",
            [error.error_code for error in result.errors],
        )

    def test_relative_storage_path_resolves_from_configured_base_dir(self):
        path = self.create_pdf()
        resource = self.make_resource(path.relative_to(self.base_dir))

        result = self.parser.parse(resource, resource_id=self.resource_id)

        self.assertEqual(result.extraction_status, "success")

    def test_missing_file_returns_structured_failure(self):
        path = self.base_dir / "missing.pdf"

        result = self.parse(path)

        self.assertEqual(result.extraction_status, "failed")
        self.assertEqual(result.errors[0].error_code, "PDF_FILE_NOT_FOUND")

    def test_directory_path_returns_structured_access_failure(self):
        result = self.parse(self.base_dir)

        self.assertEqual(result.extraction_status, "failed")
        self.assertEqual(result.errors[0].error_code, "PDF_FILE_ACCESS_DENIED")

    def test_empty_file_returns_structured_failure(self):
        path = self.base_dir / "empty.pdf"
        path.write_bytes(b"")

        result = self.parse(path)

        self.assertEqual(result.extraction_status, "failed")
        self.assertEqual(result.errors[0].error_code, "PDF_EMPTY_FILE")

    def test_unreadable_file_returns_access_denied(self):
        path = self.create_pdf()
        with mock.patch(
            "osint.processing.parsers.pdf.fitz.open",
            side_effect=PermissionError,
        ):
            result = self.parse(path)

        self.assertEqual(result.extraction_status, "failed")
        self.assertEqual(result.errors[0].error_code, "PDF_FILE_ACCESS_DENIED")

    def test_non_pdf_file_returns_invalid_format(self):
        path = self.base_dir / "not-pdf.pdf"
        path.write_bytes(b"not a PDF document")

        result = self.parse(path)

        self.assertEqual(result.extraction_status, "failed")
        self.assertEqual(result.errors[0].error_code, "PDF_INVALID_FORMAT")

    def test_corrupt_pdf_returns_corrupted_error(self):
        path = self.base_dir / "corrupt.pdf"
        path.write_bytes(b"%PDF-1.7\nnot a valid PDF body")

        result = self.parse(path)

        self.assertEqual(result.extraction_status, "failed")
        self.assertEqual(result.errors[0].error_code, "PDF_CORRUPTED")

    def test_non_pdf_document_supported_by_library_is_rejected(self):
        path = self.base_dir / "other-format.pdf"
        path.write_bytes(b"not used by the mocked PDF reader")
        document = mock.MagicMock()
        document.is_pdf = False

        with mock.patch(
            "osint.processing.parsers.pdf.fitz.open",
            return_value=document,
        ):
            result = self.parse(path)

        self.assertEqual(result.extraction_status, "failed")
        self.assertEqual(result.errors[0].error_code, "PDF_INVALID_FORMAT")
        document.close.assert_called_once_with()

    def test_encrypted_pdf_is_not_opened_with_a_guessed_password(self):
        path = self.create_pdf(encryption=True)

        result = self.parse(path)

        self.assertEqual(result.extraction_status, "failed")
        self.assertEqual(result.errors[0].error_code, "PDF_ENCRYPTED")
        self.assertTrue(result.metadata["pdf"]["is_encrypted"])

    def test_zero_page_pdf_returns_explicit_failure(self):
        path = self.base_dir / "zero-pages.pdf"
        objects = (
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
            b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n",
        )
        pdf = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for item in objects:
            offsets.append(len(pdf))
            pdf.extend(item)
        xref_offset = len(pdf)
        pdf.extend(b"xref\n0 3\n")
        pdf.extend(b"0000000000 65535 f \n")
        for offset in offsets[1:]:
            pdf.extend(f"{offset:010} 00000 n \n".encode("ascii"))
        pdf.extend(
            b"trailer\n<< /Size 3 /Root 1 0 R >>\n"
            + f"startxref\n{xref_offset}\n".encode("ascii")
            + b"%%EOF\n"
        )
        path.write_bytes(pdf)

        result = self.parse(path)

        self.assertEqual(result.extraction_status, "failed")
        self.assertEqual(result.metadata["pdf"]["page_count"], 0)
        self.assertEqual(result.errors[0].error_code, "PDF_NO_PAGES")

    def test_page_extraction_failure_keeps_other_pages(self):
        path = self.create_pdf(pages=("First page", "Second page"))
        original_get_text = pymupdf.Page.get_text

        def fail_first_page(page, *args, **kwargs):
            if page.number == 0:
                raise RuntimeError("simulated page failure")
            return original_get_text(page, *args, **kwargs)

        with mock.patch.object(
            pymupdf.Page,
            "get_text",
            new=fail_first_page,
        ):
            result = self.parse(path)

        self.assertEqual(result.extraction_status, "partial_success")
        self.assertEqual(len(result.documents), 2)
        self.assertEqual(result.documents[0].text, "")
        self.assertIn("Second page", result.documents[1].text)
        page_errors = [
            error for error in result.errors
            if error.error_code == "PDF_PAGE_EXTRACTION_FAILED"
        ]
        self.assertEqual(page_errors[0].locator, {"page": 1})

    def test_page_failures_on_entire_document_return_failed_with_pages(self):
        path = self.create_pdf(pages=("First page",))
        with mock.patch.object(
            pymupdf.Page,
            "get_text",
            side_effect=RuntimeError("simulated page failure"),
        ):
            result = self.parse(path)

        self.assertEqual(result.extraction_status, "failed")
        self.assertEqual(len(result.documents), 1)
        self.assertIn("PDF_PAGE_EXTRACTION_FAILED",
                      [error.error_code for error in result.errors])

    def test_uneligible_resource_is_rejected_before_file_read(self):
        path = self.base_dir / "missing.pdf"
        resource = self.make_resource(
            path,
            eligible=False,
            collection_status="failed",
        )

        with mock.patch("osint.processing.parsers.pdf.fitz.open") as open_pdf:
            with self.assertRaises(ResourceNotEligibleError):
                self.parser.parse(resource, resource_id=self.resource_id)

        open_pdf.assert_not_called()

    def test_mismatched_collection_metadata_returns_unsupported(self):
        path = self.create_pdf()

        result = self.parse(path, content_type="text/plain")

        self.assertEqual(result.extraction_status, "unsupported")
        self.assertEqual(result.errors[0].error_code, "PDF_UNSUPPORTED_MIME_TYPE")

    def test_registry_mime_fallback_and_resource_type_normalization(self):
        path = self.create_pdf()
        registry = ParserRegistry()
        registry.register(self.parser)

        for resource_type in ("unknown", " PDF ", "pdf"):
            with self.subTest(resource_type=resource_type):
                resource = self.make_resource(
                    path,
                    resource_type=resource_type,
                )
                selection = registry.select(resource)

                self.assertTrue(selection.selected)
                self.assertIs(selection.parser, self.parser)
                result = self.parser.parse(resource, resource_id=self.resource_id)
                self.assertEqual(result.extraction_status, "success")

    def test_registry_still_rejects_conflicting_pdf_metadata(self):
        path = self.create_pdf()
        registry = ParserRegistry()
        registry.register(self.parser)
        resource = self.make_resource(
            path,
            resource_type="pdf",
            content_type="text/plain",
        )

        selection = registry.select(resource)

        self.assertFalse(selection.selected)
        self.assertEqual(selection.status, "inconsistent")

    def test_parser_does_not_change_input_or_original_pdf(self):
        path = self.create_pdf_with_images(
            "unmodified-source.pdf",
            [("Unmodified source", True)],
        )
        self.parser = PDFParser(
            base_dir=self.base_dir,
            ocr_engine=mock.Mock(return_value="OCR result"),
        )
        original_bytes = path.read_bytes()
        resource = self.make_resource(path)
        original_record = dict(resource.raw_record)

        self.parser.parse(resource, resource_id=self.resource_id)

        self.assertEqual(resource.raw_record, original_record)
        self.assertEqual(path.read_bytes(), original_bytes)

    def test_raw_extraction_json_roundtrip_preserves_page_data(self):
        path = self.create_pdf(pages=("Round trip",))

        result = self.parse(path)
        restored = RawExtraction.from_json(result.to_json())

        self.assertEqual(restored.to_dict(), result.to_dict())

    def test_error_objects_follow_p08_contract(self):
        path = self.base_dir / "missing.pdf"

        result = self.parse(path)
        error = result.errors[0]

        self.assertEqual(error.stage, "parser")
        self.assertEqual(error.severity, "error")
        self.assertIsInstance(error.recoverable, bool)
        self.assertIsNone(error.locator)


if __name__ == "__main__":
    unittest.main()
