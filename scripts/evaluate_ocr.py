"""Evaluate TC11 PDF extraction with Unicode-preserving CER and WER metrics."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import unicodedata
from pathlib import Path
import sys
from typing import Any, Sequence


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_GROUND_TRUTH = PROJECT_ROOT / "tests" / "fixtures" / "pdf_ocr_ground_truth.json"
DEFAULT_RAW_DIR = PROJECT_ROOT / "output" / "processing" / "raw_extractions"
DEFAULT_REPORT = PROJECT_ROOT / "output" / "processing" / "ocr_evaluation" / "tc11_ocr_metrics.json"


def normalize_text(value: str) -> str:
    """Apply NFC and whitespace normalization without changing case or accents."""
    return " ".join(unicodedata.normalize("NFC", value).split())


def levenshtein_alignment(
    reference: Sequence[str],
    hypothesis: Sequence[str],
) -> dict[str, int]:
    """Return edit distance and substitution/deletion/insertion counts."""
    rows = len(reference) + 1
    columns = len(hypothesis) + 1
    distance = [[0] * columns for _ in range(rows)]
    operation = [[""] * columns for _ in range(rows)]

    for row in range(1, rows):
        distance[row][0] = row
        operation[row][0] = "D"
    for column in range(1, columns):
        distance[0][column] = column
        operation[0][column] = "I"

    for row in range(1, rows):
        for column in range(1, columns):
            if reference[row - 1] == hypothesis[column - 1]:
                distance[row][column] = distance[row - 1][column - 1]
                operation[row][column] = "M"
                continue
            choices = (
                (distance[row - 1][column - 1] + 1, "S"),
                (distance[row - 1][column] + 1, "D"),
                (distance[row][column - 1] + 1, "I"),
            )
            distance[row][column], operation[row][column] = min(
                choices,
                key=lambda choice: (
                    choice[0],
                    {"S": 0, "D": 1, "I": 2}[choice[1]],
                ),
            )

    substitutions = deletions = insertions = 0
    row, column = len(reference), len(hypothesis)
    while row or column:
        step = operation[row][column]
        if step == "M":
            row -= 1
            column -= 1
        elif step == "S":
            substitutions += 1
            row -= 1
            column -= 1
        elif step == "D":
            deletions += 1
            row -= 1
        elif step == "I":
            insertions += 1
            column -= 1
        else:
            raise RuntimeError("Levenshtein alignment is incomplete")

    return {
        "distance": distance[-1][-1],
        "substitutions": substitutions,
        "deletions": deletions,
        "insertions": insertions,
    }


def evaluate_text(reference: str, hypothesis: str | None) -> dict[str, Any]:
    normalized_reference = normalize_text(reference)
    normalized_hypothesis = normalize_text(hypothesis or "")
    reference_characters = list(normalized_reference)
    hypothesis_characters = list(normalized_hypothesis)
    reference_words = normalized_reference.split() if normalized_reference else []
    hypothesis_words = normalized_hypothesis.split() if normalized_hypothesis else []

    character_alignment = levenshtein_alignment(
        reference_characters,
        hypothesis_characters,
    )
    word_alignment = levenshtein_alignment(reference_words, hypothesis_words)

    def rate(errors: int, total: int) -> float | None:
        if total:
            return errors / total
        return 0.0 if errors == 0 else None

    return {
        "cer": rate(character_alignment["distance"], len(reference_characters)),
        "wer": rate(word_alignment["distance"], len(reference_words)),
        "reference_characters": len(reference_characters),
        "hypothesis_characters": len(hypothesis_characters),
        "reference_words": len(reference_words),
        "hypothesis_words": len(hypothesis_words),
        "character_errors": character_alignment,
        "word_errors": word_alignment,
        "no_hypothesis_text": not normalized_hypothesis,
    }


def _page_number(document: dict[str, Any]) -> int | None:
    document_id = document.get("document_id")
    if isinstance(document_id, str) and document_id.startswith("page-"):
        suffix = document_id.removeprefix("page-")
        if suffix.isdigit():
            return int(suffix)
    locator = document.get("locator")
    if isinstance(locator, dict) and type(locator.get("page")) is int:
        return locator["page"]
    ordinal = document.get("ordinal")
    if type(ordinal) is int:
        return ordinal
    return None


def _page_sources(page: dict[str, Any]) -> list[str]:
    sources: list[str] = []
    for block in page.get("blocks", []):
        if not isinstance(block, dict):
            continue
        source = block.get("source")
        if source in {"text_layer", "ocr"} and source not in sources:
            sources.append(source)
    return sources


def _combined_metrics(page_metrics: list[dict[str, Any]]) -> dict[str, Any]:
    reference_characters = sum(item["reference_characters"] for item in page_metrics)
    reference_words = sum(item["reference_words"] for item in page_metrics)
    character_errors = {
        key: sum(item["character_errors"][key] for item in page_metrics)
        for key in ("distance", "substitutions", "deletions", "insertions")
    }
    word_errors = {
        key: sum(item["word_errors"][key] for item in page_metrics)
        for key in ("distance", "substitutions", "deletions", "insertions")
    }
    return {
        "cer": (
            character_errors["distance"] / reference_characters
            if reference_characters else 0.0
        ),
        "wer": word_errors["distance"] / reference_words if reference_words else 0.0,
        "reference_characters": reference_characters,
        "hypothesis_characters": sum(
            item["hypothesis_characters"] for item in page_metrics
        ),
        "reference_words": reference_words,
        "hypothesis_words": sum(item["hypothesis_words"] for item in page_metrics),
        "character_errors": character_errors,
        "word_errors": word_errors,
        "no_hypothesis_text": any(item["no_hypothesis_text"] for item in page_metrics),
    }


def build_report(
    ground_truth: dict[str, Any],
    raw_extraction: dict[str, Any],
    *,
    ground_truth_path: str | Path,
    raw_extraction_path: str | Path,
    evaluated_at: str | None = None,
) -> dict[str, Any]:
    documents = raw_extraction.get("documents")
    if not isinstance(documents, list):
        raise ValueError("RawExtraction documents must be an array")
    pages_by_number: dict[int, dict[str, Any]] = {}
    for document in documents:
        if not isinstance(document, dict):
            continue
        number = _page_number(document)
        if number is not None:
            pages_by_number[number] = document

    expected_pages = ground_truth.get("pages")
    if not isinstance(expected_pages, list):
        raise ValueError("Ground truth pages must be an array")

    page_results: list[dict[str, Any]] = []
    page_metrics: list[dict[str, Any]] = []
    for expected in expected_pages:
        if not isinstance(expected, dict) or type(expected.get("page")) is not int:
            raise ValueError("Each ground truth page requires an integer page number")
        number = expected["page"]
        document = pages_by_number.get(number)
        hypothesis = document.get("text") if document else None
        if not isinstance(hypothesis, str):
            hypothesis = ""

        if number == 1:
            expected_text = expected.get("text_layer", expected.get("expected_text", ""))
            source = "text_layer"
        elif number == 2:
            expected_text = expected.get("image_text", expected.get("expected_text", ""))
            source = "ocr"
        else:
            expected_text = expected.get("expected_text", "")
            source = "text_layer+ocr"

        metrics = evaluate_text(expected_text, hypothesis)
        page_metrics.append(metrics)
        page_results.append({
            "page": number,
            "document_id": document.get("document_id") if document else None,
            "source": source,
            "extraction_sources": _page_sources(document) if document else [],
            "status": "missing_page" if document is None else (
                "no_text" if metrics["no_hypothesis_text"] else "evaluated"
            ),
            **metrics,
        })

    total = _combined_metrics(page_metrics)
    ocr_page = next((page for page in page_results if page["page"] == 2), None)
    return {
        "ground_truth_file": str(ground_truth_path),
        "raw_extraction_file": str(raw_extraction_path),
        "evaluated_at": evaluated_at or datetime.now(timezone.utc).isoformat(),
        "resource_id": raw_extraction.get("source", {}).get("resource_id"),
        "extraction_status": raw_extraction.get("extraction_status"),
        "normalization": {
            "unicode": "NFC",
            "whitespace": "consecutive whitespace collapsed to one space",
            "case_sensitive": True,
            "diacritics_preserved": True,
        },
        "pages": page_results,
        "ocr_only_page_2": ocr_page,
        "document_total": total,
        "interpretation": {
            "ocr_quality_metric": "ocr_only_page_2",
            "document_total_is_not_ocr_only": True,
        },
    }


def _resolve_raw_extraction(path_argument: str | None) -> Path:
    if path_argument:
        path = Path(path_argument)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        if not path.is_file():
            raise FileNotFoundError(f"RawExtraction JSON not found: {path}")
        return path
    candidates = sorted(
        DEFAULT_RAW_DIR.glob("*.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    if not candidates:
        raise FileNotFoundError(
            "No RawExtraction JSON found; specify --raw-extraction or save one under "
            f"{DEFAULT_RAW_DIR}"
        )
    return candidates[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate TC11 RawExtraction with CER and WER."
    )
    parser.add_argument(
        "--ground-truth",
        default=str(DEFAULT_GROUND_TRUTH),
        help="Ground truth JSON path",
    )
    parser.add_argument(
        "--raw-extraction",
        help="RawExtraction JSON path; defaults to the newest JSON in the raw extraction folder",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_REPORT),
        help="Metrics JSON output path",
    )
    args = parser.parse_args(argv)

    ground_truth_path = Path(args.ground_truth)
    if not ground_truth_path.is_absolute():
        ground_truth_path = PROJECT_ROOT / ground_truth_path
    raw_path = _resolve_raw_extraction(args.raw_extraction)
    output_path = Path(args.output)
    if not output_path.is_absolute():
        output_path = PROJECT_ROOT / output_path

    ground_truth = json.loads(ground_truth_path.read_text(encoding="utf-8"))
    raw_extraction = json.loads(raw_path.read_text(encoding="utf-8"))
    report = build_report(
        ground_truth,
        raw_extraction,
        ground_truth_path=ground_truth_path,
        raw_extraction_path=raw_path,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False))
    print(f"\nMetrics written to: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
