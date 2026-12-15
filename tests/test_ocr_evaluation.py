"""Tests for CER/WER evaluation of TC11 RawExtraction output."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from scripts.evaluate_ocr import (
    build_report,
    evaluate_text,
    levenshtein_alignment,
    normalize_text,
)


class OcrEvaluationTests(unittest.TestCase):
    def test_identical_strings_have_zero_cer_and_wer(self):
        metrics = evaluate_text("Hà Nội 123", "Hà Nội 123")

        self.assertEqual(metrics["cer"], 0)
        self.assertEqual(metrics["wer"], 0)
        self.assertEqual(metrics["character_errors"]["distance"], 0)
        self.assertEqual(metrics["word_errors"]["distance"], 0)

    def test_one_character_substitution_is_counted(self):
        metrics = evaluate_text("cat", "cut")

        self.assertAlmostEqual(metrics["cer"], 1 / 3)
        self.assertEqual(metrics["character_errors"]["substitutions"], 1)
        self.assertEqual(metrics["character_errors"]["deletions"], 0)
        self.assertEqual(metrics["character_errors"]["insertions"], 0)

    def test_one_word_substitution_is_counted(self):
        metrics = evaluate_text("mot hai ba", "mot bon ba")

        self.assertAlmostEqual(metrics["wer"], 1 / 3)
        self.assertEqual(metrics["word_errors"]["substitutions"], 1)

    def test_missing_character_is_a_deletion(self):
        metrics = evaluate_text("abc", "ac")

        self.assertEqual(metrics["character_errors"]["deletions"], 1)
        self.assertEqual(metrics["character_errors"]["insertions"], 0)

    def test_extra_character_is_an_insertion(self):
        metrics = evaluate_text("ac", "abc")

        self.assertEqual(metrics["character_errors"]["insertions"], 1)
        self.assertEqual(metrics["character_errors"]["deletions"], 0)

    def test_empty_ocr_text_is_reported_without_division_by_zero(self):
        metrics = evaluate_text("Vietnamese text", "")

        self.assertTrue(metrics["no_hypothesis_text"])
        self.assertEqual(metrics["cer"], 1)
        self.assertEqual(metrics["wer"], 1)
        self.assertEqual(metrics["character_errors"]["deletions"], len("Vietnamese text"))
        self.assertEqual(metrics["word_errors"]["deletions"], 2)

    def test_nfc_and_whitespace_are_normalized_but_case_and_accents_remain(self):
        self.assertEqual(normalize_text("  Cafe\u0301\nViệt  "), "Café Việt")
        self.assertNotEqual(
            evaluate_text("Việt", "viet")["cer"],
            0,
        )
        self.assertNotEqual(
            evaluate_text("Hello", "hello")["wer"],
            0,
        )

    def test_alignment_distance_equals_substitution_deletion_insertion_sum(self):
        alignment = levenshtein_alignment(list("kitten"), list("sitting"))

        self.assertEqual(alignment["distance"], 3)
        self.assertEqual(
            alignment["distance"],
            alignment["substitutions"]
            + alignment["deletions"]
            + alignment["insertions"],
        )

    def test_pages_match_document_ids_and_missing_pages_are_reported(self):
        ground_truth = {
            "pages": [
                {"page": 1, "text_layer": "page one"},
                {"page": 2, "image_text": "page two"},
                {"page": 3, "expected_text": "page three"},
            ]
        }
        raw = {
            "source": {"resource_id": "test-id"},
            "extraction_status": "partial_success",
            "documents": [
                {"document_id": "page-2", "ordinal": 2, "text": "page too", "blocks": []},
                {"document_id": "page-1", "ordinal": 1, "text": "page one", "blocks": []},
            ],
        }

        report = build_report(
            ground_truth,
            raw,
            ground_truth_path="truth.json",
            raw_extraction_path="raw.json",
            evaluated_at="2026-01-01T00:00:00+00:00",
        )

        self.assertEqual([page["document_id"] for page in report["pages"]], [
            "page-1", "page-2", None,
        ])
        self.assertEqual(report["pages"][2]["status"], "missing_page")
        self.assertEqual(report["pages"][1]["source"], "ocr")
        self.assertEqual(report["ocr_only_page_2"]["wer"], 0.5)
        self.assertTrue(report["interpretation"]["document_total_is_not_ocr_only"])

    def test_empty_reference_and_empty_hypothesis_have_zero_error_rates(self):
        metrics = evaluate_text("", "")

        self.assertEqual(metrics["cer"], 0)
        self.assertEqual(metrics["wer"], 0)
        self.assertTrue(metrics["no_hypothesis_text"])

    def test_cli_report_can_be_serialized_as_utf8_json(self):
        report = build_report(
            {"pages": [{"page": 1, "text_layer": "Nguyễn Thị Minh Anh"}]},
            {
                "source": {"resource_id": "test-id"},
                "documents": [{
                    "document_id": "page-1",
                    "ordinal": 1,
                    "text": "Nguyễn Thị Minh Anh",
                    "blocks": [{"source": "text_layer"}],
                }],
            },
            ground_truth_path="dữ liệu.json",
            raw_extraction_path="raw.json",
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "metrics.json"
            path.write_text(
                json.dumps(report, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            restored = json.loads(path.read_text(encoding="utf-8"))
            serialized_text = path.read_text(encoding="utf-8")

        self.assertEqual(restored["pages"][0]["cer"], 0)
        self.assertIn("dữ liệu.json", serialized_text)


if __name__ == "__main__":
    unittest.main()
