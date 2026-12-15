"""Benchmark TC11 page-2 OCR configurations without changing PDFParser."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import time
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.evaluate_ocr import evaluate_text


PDF_PATH = PROJECT_ROOT / "osint_test_site" / "site" / "documents" / "Vietnamese_OCR_Test.pdf"
GROUND_TRUTH_PATH = PROJECT_ROOT / "tests" / "fixtures" / "pdf_ocr_ground_truth.json"
DEFAULT_OUTPUT_PATH = PROJECT_ROOT / "output" / "processing" / "ocr_evaluation" / "benchmark_results.json"
DEFAULT_TEXT_DIR = PROJECT_ROOT / "output" / "processing" / "ocr_evaluation" / "benchmark_text"
LANGUAGES = "vie+eng"
PAGE_NUMBER = 2
BASELINE_DPI = 300


def _find_tesseract(explicit_path: str | None) -> Path | None:
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    path_command = os.environ.get("TESSERACT_CMD")
    if path_command:
        candidates.append(Path(path_command))
    candidates.append(Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe"))
    candidates.append(Path(r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"))

    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def _run_tesseract(executable: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(executable), *arguments],
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _installed_tessdata_dir(executable: Path) -> Path | None:
    result = _run_tesseract(executable, "--list-langs")
    match = re.search(r'in "([^"]+)"', result.stdout + result.stderr)
    if not match:
        return None
    directory = Path(match.group(1))
    return directory if directory.is_dir() else None


def _model_metadata(
    executable: Path,
    tessdata_dir: Path | None,
    languages: tuple[str, ...],
) -> dict[str, Any]:
    models: dict[str, Any] = {}
    combine_tessdata = executable.with_name("combine_tessdata.exe")
    for language in languages:
        model_path = (
            tessdata_dir / f"{language}.traineddata"
            if tessdata_dir is not None
            else None
        )
        item: dict[str, Any] = {
            "path": str(model_path) if model_path else None,
            "present": bool(model_path and model_path.is_file()),
        }
        if model_path and model_path.is_file():
            item["size_bytes"] = model_path.stat().st_size
            item["sha256"] = hashlib.sha256(model_path.read_bytes()).hexdigest()
            item["modified_at"] = datetime.fromtimestamp(
                model_path.stat().st_mtime,
                tz=timezone.utc,
            ).isoformat()
            if combine_tessdata.is_file():
                details = subprocess.run(
                    [str(combine_tessdata), "-d", str(model_path)],
                    capture_output=True,
                    check=False,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                version_line = next(
                    (
                        line.strip()
                        for line in (details.stdout + details.stderr).splitlines()
                        if line.startswith("Version:")
                    ),
                    None,
                )
                item["embedded_version"] = version_line
        models[language] = item
    return models


def _find_tessdata_best(explicit_path: str | None, current_dir: Path | None) -> Path | None:
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    environment_path = os.environ.get("TESSDATA_BEST_DIR")
    if environment_path:
        candidates.append(Path(environment_path))
    if current_dir is not None:
        candidates.append(current_dir.parent / "tessdata_best")
    candidates.extend((
        Path(r"C:\Program Files\Tesseract-OCR\tessdata_best"),
        PROJECT_ROOT / "tessdata_best",
        PROJECT_ROOT / "models" / "tessdata_best",
    ))
    for candidate in candidates:
        if candidate.is_dir() and all(
            (candidate / f"{language}.traineddata").is_file()
            for language in ("vie", "eng")
        ):
            return candidate.resolve()
    return None


def _render_page(pdf_path: Path, page_number: int, dpi: int):
    import pymupdf
    from PIL import Image

    document = pymupdf.open(pdf_path)
    try:
        if page_number < 1 or page_number > document.page_count:
            raise ValueError(f"PDF has no page {page_number}")
        page = document.load_page(page_number - 1)
        if page.get_text("text").strip():
            raise ValueError(
                f"TC11 benchmark page {page_number} is expected to be OCR-only"
            )
        pixmap = page.get_pixmap(
            dpi=dpi,
            colorspace=pymupdf.csRGB,
            alpha=False,
        )
        image = Image.frombytes(
            "RGB",
            (pixmap.width, pixmap.height),
            pixmap.samples,
        )
        return image, {
            "page": page_number,
            "dpi": dpi,
            "width": pixmap.width,
            "height": pixmap.height,
            "colorspace": "RGB",
        }
    finally:
        document.close()


def _prepare_image(image, preprocessing: str):
    from PIL import ImageChops, ImageFilter, ImageOps

    if preprocessing == "rgb":
        return image
    grayscale = ImageOps.grayscale(image)
    if preprocessing == "grayscale":
        return grayscale
    if preprocessing == "adaptive_threshold":
        local_mean = grayscale.filter(ImageFilter.BoxBlur(radius=24))
        darkness = ImageChops.subtract(local_mean, grayscale)
        return Image.eval(darkness, lambda value: 255 if value > 10 else 0)
    raise ValueError(f"Unknown preprocessing: {preprocessing}")


def _confidence(
    pytesseract,
    image,
    *,
    languages: str,
    config: str,
) -> dict[str, Any]:
    try:
        from pytesseract import Output

        data = pytesseract.image_to_data(
            image,
            lang=languages,
            config=config,
            output_type=Output.DICT,
        )
    except Exception as exc:
        return {
            "average": None,
            "tokens": 0,
            "status": f"unavailable: {type(exc).__name__}",
        }
    confidences = [
        float(confidence)
        for text, confidence in zip(data.get("text", []), data.get("conf", []))
        if text.strip() and float(confidence) >= 0
    ]
    return {
        "average": statistics.mean(confidences) if confidences else None,
        "tokens": len(confidences),
        "status": "available" if confidences else "no_confidence_tokens",
    }


def _experiment(
    *,
    experiment_id: str,
    label: str,
    model: str,
    tessdata_dir: Path | None,
    dpi: int,
    preprocessing: str,
    psm: int,
    oem: int | None,
) -> dict[str, Any]:
    return {
        "id": experiment_id,
        "label": label,
        "model": model,
        "tessdata_dir": tessdata_dir,
        "dpi": dpi,
        "preprocessing": preprocessing,
        "psm": psm,
        "oem": oem,
    }


def _run_experiment(
    spec: dict[str, Any],
    *,
    executable: Path,
    ground_truth: str,
    text_dir: Path,
    page_number: int,
) -> dict[str, Any]:
    import pytesseract

    image, rendering = _render_page(PDF_PATH, page_number, spec["dpi"])
    image = _prepare_image(image, spec["preprocessing"])
    config_parts: list[str] = []
    if spec["tessdata_dir"] is not None:
        config_parts.extend((
            "--tessdata-dir",
            f'"{str(spec["tessdata_dir"]).replace(chr(92), "/")}"',
        ))
    if spec["oem"] is not None:
        config_parts.extend(("--oem", str(spec["oem"])))
    config_parts.extend(("--psm", str(spec["psm"])))
    config = " ".join(config_parts)

    original_executable = pytesseract.pytesseract.tesseract_cmd
    pytesseract.pytesseract.tesseract_cmd = str(executable)
    try:
        started = time.perf_counter()
        recognized_text = pytesseract.image_to_string(
            image,
            lang=LANGUAGES,
            config=config,
        )
        elapsed = time.perf_counter() - started
        confidence = _confidence(
            pytesseract,
            image,
            languages=LANGUAGES,
            config=config,
        )
    finally:
        pytesseract.pytesseract.tesseract_cmd = original_executable

    metrics = evaluate_text(ground_truth, recognized_text)
    text_dir.mkdir(parents=True, exist_ok=True)
    text_path = text_dir / f"{spec['id']}.txt"
    text_path.write_text(recognized_text, encoding="utf-8")
    return {
        "id": spec["id"],
        "label": spec["label"],
        "status": "completed",
        "model": spec["model"],
        "model_path": str(spec["tessdata_dir"]) if spec["tessdata_dir"] else None,
        "rendering": rendering,
        "preprocessing": spec["preprocessing"],
        "languages": LANGUAGES,
        "oem": spec["oem"] if spec["oem"] is not None else "tesseract_default",
        "psm": spec["psm"],
        "tesseract_config": config or "(default)",
        "ocr_seconds": elapsed,
        "confidence": confidence,
        "recognized_text": recognized_text,
        "recognized_text_file": str(text_path),
        "metrics": metrics,
    }


def _skipped_experiment(spec: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        "id": spec["id"],
        "label": spec["label"],
        "status": "skipped",
        "model": spec["model"],
        "languages": LANGUAGES,
        "dpi": spec["dpi"],
        "preprocessing": spec["preprocessing"],
        "oem": spec["oem"],
        "psm": spec["psm"],
        "reason": reason,
        "recognized_text": None,
        "recognized_text_file": None,
        "metrics": None,
        "ocr_seconds": None,
        "confidence": None,
    }


def _print_table(results: list[dict[str, Any]]) -> None:
    headings = ("ID", "Status", "CER", "WER", "OCR seconds")
    rows = []
    for result in results:
        metrics = result.get("metrics")
        rows.append((
            result["id"],
            result["status"],
            f"{metrics['cer']:.4%}" if metrics else "N/A",
            f"{metrics['wer']:.4%}" if metrics else "N/A",
            f"{result['ocr_seconds']:.3f}" if result["ocr_seconds"] is not None else "N/A",
        ))
    widths = [
        max(len(headings[index]), *(len(row[index]) for row in rows))
        for index in range(len(headings))
    ]
    print(" | ".join(headings[index].ljust(widths[index]) for index in range(len(headings))))
    print("-+-".join("-" * width for width in widths))
    for row in rows:
        print(" | ".join(row[index].ljust(widths[index]) for index in range(len(row))))


def run_benchmark(
    *,
    executable_path: str | None = None,
    tessdata_best_path: str | None = None,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    text_dir: Path = DEFAULT_TEXT_DIR,
) -> dict[str, Any]:
    import pytesseract

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    if not PDF_PATH.is_file():
        raise FileNotFoundError(f"TC11 PDF is missing: {PDF_PATH}")
    if not GROUND_TRUTH_PATH.is_file():
        raise FileNotFoundError(f"TC11 ground truth is missing: {GROUND_TRUTH_PATH}")
    ground_truth_data = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    page_truth = next(
        page for page in ground_truth_data["pages"]
        if page.get("page") == PAGE_NUMBER
    )
    ground_truth = page_truth.get("image_text") or page_truth.get("expected_text", "")

    executable = _find_tesseract(executable_path)
    if executable is None:
        raise FileNotFoundError(
            "Tesseract executable not found. Set TESSERACT_CMD or pass --tesseract-exe."
        )
    version_result = _run_tesseract(executable, "--version")
    version = next(
        (line.strip() for line in version_result.stdout.splitlines() if line.strip()),
        "unknown",
    )
    tessdata_dir = _installed_tessdata_dir(executable)
    if tessdata_dir is None:
        raise RuntimeError("Could not determine Tesseract's active tessdata directory")
    installed_languages_result = _run_tesseract(executable, "--list-langs")
    installed_languages = set(
        line.strip()
        for line in installed_languages_result.stdout.splitlines()
        if line.strip() not in {"List of available languages in"}
        and not line.startswith("List of available languages")
        and not line.startswith("Found ")
    )
    missing = set(LANGUAGES.split("+")) - installed_languages
    if missing:
        raise RuntimeError(
            "Current Tesseract model is missing required languages: "
            + ", ".join(sorted(missing))
        )

    best_dir = _find_tessdata_best(tessdata_best_path, tessdata_dir)
    model_info = _model_metadata(executable, tessdata_dir, ("vie", "eng"))
    experiments = [
        _experiment(
            experiment_id="BASELINE",
            label="Installed model, RGB 300 DPI, default OEM, PSM 3",
            model="current_installed",
            tessdata_dir=None,
            dpi=BASELINE_DPI,
            preprocessing="rgb",
            psm=3,
            oem=None,
        ),
    ]
    for experiment_id, label, dpi, preprocessing, psm in (
        ("EXP01", "tessdata_best, 300 DPI, PSM 3", 300, "rgb", 3),
        ("EXP02", "tessdata_best, 400 DPI, PSM 3", 400, "rgb", 3),
        ("EXP03", "tessdata_best, grayscale, PSM 3", 300, "grayscale", 3),
        ("EXP04", "tessdata_best, adaptive threshold, PSM 3", 300, "adaptive_threshold", 3),
        ("EXP05", "tessdata_best, 300 DPI, PSM 4", 300, "rgb", 4),
        ("EXP06", "tessdata_best, 300 DPI, PSM 6", 300, "rgb", 6),
    ):
        experiments.append(_experiment(
            experiment_id=experiment_id,
            label=label,
            model="tessdata_best",
            tessdata_dir=best_dir,
            dpi=dpi,
            preprocessing=preprocessing,
            psm=psm,
            oem=1,
        ))

    original_command = pytesseract.pytesseract.tesseract_cmd
    pytesseract.pytesseract.tesseract_cmd = str(executable)
    try:
        try:
            pytesseract_version = str(pytesseract.get_tesseract_version())
        except Exception as exc:
            pytesseract_version = f"unavailable: {type(exc).__name__}"
    finally:
        pytesseract.pytesseract.tesseract_cmd = original_command

    results: list[dict[str, Any]] = []
    skip_reason = (
        "tessdata_best directory with vie.traineddata and eng.traineddata was not found; "
        "no model was downloaded or modified"
    )
    for spec in experiments:
        if spec["model"] == "tessdata_best" and best_dir is None:
            results.append(_skipped_experiment(spec, skip_reason))
            continue
        if spec["model"] == "tessdata_best":
            best_languages = {
                path.stem
                for path in best_dir.glob("*.traineddata")
            }
            required_languages = set(LANGUAGES.split("+"))
            if not required_languages.issubset(best_languages):
                results.append(_skipped_experiment(
                    spec,
                    "tessdata_best is missing: "
                    + ", ".join(sorted(required_languages - best_languages)),
                ))
                continue
        results.append(_run_experiment(
            spec,
            executable=executable,
            ground_truth=ground_truth,
            text_dir=text_dir,
            page_number=PAGE_NUMBER,
        ))

    completed = [item for item in results if item["status"] == "completed"]
    best_result = min(
        completed,
        key=lambda item: (
            item["metrics"]["cer"],
            item["metrics"]["wer"],
            item["ocr_seconds"],
        ),
    ) if len(completed) > 1 else None
    output_path.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "benchmark": "TC11 OCR-only page 2",
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "input": {
            "pdf": str(PDF_PATH),
            "ground_truth": str(GROUND_TRUTH_PATH),
            "page": PAGE_NUMBER,
            "languages": LANGUAGES,
            "ground_truth_characters": len(ground_truth),
        },
        "runtime": {
            "tesseract_executable": str(executable),
            "tesseract_version": version,
            "pytesseract_version": pytesseract.__version__,
            "pytesseract_config": pytesseract_version,
            "active_tessdata_dir": str(tessdata_dir),
            "current_models": model_info,
            "tessdata_best_dir": str(best_dir) if best_dir else None,
            "tessdata_best_available": best_dir is not None,
            "traineddata_source_note": (
                "The installed files' embedded model labels, SHA256 and timestamps "
                "are recorded, but the upstream download source cannot be established "
                "from local file metadata alone."
            ),
        },
        "normalization": {
            "unicode": "NFC",
            "whitespace": "consecutive whitespace collapsed to one space",
            "case_sensitive": True,
            "diacritics_preserved": True,
        },
        "baseline_configuration": {
            "model": "current installed model",
            "render_dpi": BASELINE_DPI,
            "render_colorspace": "RGB",
            "languages": LANGUAGES,
            "oem": "not specified; Tesseract default",
            "psm": 3,
        },
        "measurement_notes": {
            "ocr_seconds": (
                "Times the image_to_string OCR invocation only; confidence is "
                "measured in a separate image_to_data pass."
            ),
            "confidence": (
                "Mean Tesseract word confidence for non-empty tokens with confidence >= 0."
            ),
        },
        "results": results,
        "best_configuration": (
            {
                "id": best_result["id"],
                "metrics": best_result["metrics"],
                "ocr_seconds": best_result["ocr_seconds"],
            }
            if best_result else None
        ),
        "best_configuration_note": (
            "A best configuration is reported only when at least two configurations "
            "completed; otherwise there is no comparative conclusion."
        ),
        "output_files": {
            "report": str(output_path),
            "recognized_text_directory": str(text_dir),
        },
    }
    output_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    print(f"Tesseract: {version} ({executable})")
    print(f"Active tessdata: {tessdata_dir}")
    print(f"tessdata_best: {best_dir or 'not found; EXP01-EXP06 skipped'}")
    _print_table(results)
    print(f"\nReport: {output_path}")
    print(f"OCR text files: {text_dir}")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark OCR configurations on the TC11 scanned PDF page."
    )
    parser.add_argument(
        "--tesseract-exe",
        help="Path to tesseract.exe; otherwise TESSERACT_CMD and common install paths are checked",
    )
    parser.add_argument(
        "--tessdata-best",
        help="Existing tessdata_best folder; this script never downloads or overwrites models",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_PATH),
        help="Benchmark JSON output path",
    )
    parser.add_argument(
        "--text-dir",
        default=str(DEFAULT_TEXT_DIR),
        help="Directory for individual OCR text outputs",
    )
    args = parser.parse_args(argv)
    output_path = Path(args.output)
    text_dir = Path(args.text_dir)
    if not output_path.is_absolute():
        output_path = PROJECT_ROOT / output_path
    if not text_dir.is_absolute():
        text_dir = PROJECT_ROOT / text_dir
    run_benchmark(
        executable_path=args.tesseract_exe,
        tessdata_best_path=args.tessdata_best,
        output_path=output_path,
        text_dir=text_dir,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
