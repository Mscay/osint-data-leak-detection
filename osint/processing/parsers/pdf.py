"""PDF text and document-metadata extraction using PyMuPDF."""

from __future__ import annotations

from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Callable

import pymupdf as fitz

from osint.processing.models import (
    CollectionInput,
    ErrorInfo,
    OcrResult,
    ParserInfo,
    RawExtraction,
    RawExtractionDocument,
    RawExtractionSource,
)
from osint.processing.parsers.base import (
    Parser,
    known_resource_type_conflicts,
    parser_metadata_matches,
)


_PDF_VERSION = "1.1.0"
_PDF_MIME_TYPE = "application/pdf"
_DEFAULT_OCR_LANGUAGES = ("vie", "eng")
_DEFAULT_OCR_DPI = 300
_PDF_METADATA_FIELDS = {
    "title": "title",
    "author": "author",
    "subject": "subject",
    "creator": "creator",
    "producer": "producer",
    "creation_date": "creationDate",
    "modification_date": "modDate",
}


class PDFParser(Parser):
    """Extract raw text per page and document-supplied metadata from a PDF."""

    @property
    def name(self) -> str:
        return "pdf"

    @property
    def version(self) -> str:
        return _PDF_VERSION

    @property
    def supported_resource_types(self) -> tuple[str, ...]:
        return ("pdf",)

    @property
    def supported_mime_types(self) -> tuple[str, ...]:
        return (_PDF_MIME_TYPE,)

    def __init__(
        self,
        base_dir: str | Path | None = None,
        *,
        ocr_languages: tuple[str, ...] = _DEFAULT_OCR_LANGUAGES,
        ocr_dpi: int = _DEFAULT_OCR_DPI,
        ocr_engine: Callable[[Any], str] | None = None,
    ) -> None:
        self.base_dir = Path(base_dir) if base_dir is not None else Path.cwd()
        if not self.base_dir.is_absolute():
            raise ValueError("base_dir must be an absolute path")
        self.base_dir = self.base_dir.resolve()
        if (
            not isinstance(ocr_languages, tuple)
            or not ocr_languages
            or any(not isinstance(language, str) or not language.strip()
                   for language in ocr_languages)
        ):
            raise ValueError("ocr_languages must be a non-empty tuple of names")
        if type(ocr_dpi) is not int or ocr_dpi < 1:
            raise ValueError("ocr_dpi must be a positive integer")
        if ocr_engine is not None and not callable(ocr_engine):
            raise ValueError("ocr_engine must be callable or None")
        self.ocr_languages = tuple(language.strip() for language in ocr_languages)
        self.ocr_dpi = ocr_dpi
        self._ocr_engine = ocr_engine

    def _parse_resource(
        self,
        resource: CollectionInput,
        *,
        resource_id: str,
    ) -> RawExtraction:
        source = self._source(resource, resource_id)
        type_matches, mime_matches = parser_metadata_matches(
            resource,
            ("pdf",),
            (_PDF_MIME_TYPE,),
        )
        if (
            resource.resource_type is not None
            and not type_matches
            and (
                not mime_matches
                or known_resource_type_conflicts(resource.resource_type, ("pdf",))
            )
        ):
            return self._result(
                source,
                status="unsupported",
                errors=[self._error(
                    "PDF_UNSUPPORTED_RESOURCE_TYPE",
                    "Collection resource_type is not pdf",
                    severity="error",
                    recoverable=False,
                )],
            )
        if resource.content_type is not None and not mime_matches:
            return self._result(
                source,
                status="unsupported",
                errors=[self._error(
                    "PDF_UNSUPPORTED_MIME_TYPE",
                    "Collection content_type is not application/pdf",
                    severity="error",
                    recoverable=False,
                )],
            )

        assert resource.storage_path is not None
        path = Path(resource.storage_path)
        if not path.is_absolute():
            path = self.base_dir / path
        try:
            path = path.resolve(strict=True)
            file_stat = path.stat()
        except FileNotFoundError:
            return self._failed(
                source,
                "PDF_FILE_NOT_FOUND",
                "The collected PDF file does not exist",
                recoverable=True,
            )
        except PermissionError:
            return self._failed(
                source,
                "PDF_FILE_ACCESS_DENIED",
                "The collected PDF file cannot be accessed",
                recoverable=True,
            )
        except (OSError, RuntimeError, ValueError):
            return self._failed(
                source,
                "PDF_FILE_ACCESS_DENIED",
                "The collected PDF path cannot be resolved or accessed",
                recoverable=True,
            )

        if not path.is_file():
            return self._failed(
                source,
                "PDF_FILE_ACCESS_DENIED",
                "The collected PDF path is not a regular file",
                recoverable=False,
            )
        if file_stat.st_size == 0:
            return self._failed(
                source,
                "PDF_EMPTY_FILE",
                "The collected PDF file is empty",
                recoverable=False,
            )

        try:
            document = fitz.open(str(path))
        except FileNotFoundError:
            return self._failed(
                source,
                "PDF_FILE_NOT_FOUND",
                "The collected PDF file does not exist",
                recoverable=True,
            )
        except PermissionError:
            return self._failed(
                source,
                "PDF_FILE_ACCESS_DENIED",
                "The collected PDF file cannot be read",
                recoverable=True,
            )
        except fitz.FileDataError:
            return self._open_failure(source, path)
        except fitz.EmptyFileError:
            return self._failed(
                source,
                "PDF_EMPTY_FILE",
                "The collected PDF file is empty",
                recoverable=False,
            )
        except OSError:
            return self._failed(
                source,
                "PDF_FILE_ACCESS_DENIED",
                "The PDF library could not access the collected file",
                recoverable=True,
            )
        except RuntimeError:
            return self._open_failure(source, path)

        try:
            if not document.is_pdf:
                return self._failed(
                    source,
                    "PDF_INVALID_FORMAT",
                    "The collected file is not a PDF document",
                    recoverable=False,
                )
            return self._extract_open_document(document, source)
        except (fitz.FileDataError, fitz.EmptyFileError, OSError, RuntimeError, ValueError):
            return self._failed(
                source,
                "PDF_CORRUPTED",
                "The PDF document could not be read safely",
                recoverable=True,
            )
        finally:
            document.close()

    def _extract_open_document(
        self,
        document: Any,
        source: RawExtractionSource,
    ) -> RawExtraction:
        metadata: dict[str, Any] = {}
        pdf_metadata = document.metadata or {}
        for output_name, source_name in _PDF_METADATA_FIELDS.items():
            value = pdf_metadata.get(source_name)
            if isinstance(value, str) and value.strip():
                metadata[output_name] = value
        pdf_format = pdf_metadata.get("format")
        if isinstance(pdf_format, str) and pdf_format.strip():
            metadata["pdf_version"] = pdf_format

        is_encrypted = bool(document.is_encrypted or document.needs_pass)
        metadata["is_encrypted"] = is_encrypted
        if is_encrypted:
            return self._result(
                source,
                status="failed",
                metadata=metadata,
                errors=[self._error(
                    "PDF_ENCRYPTED",
                    "The PDF is password-protected and no password was provided",
                    severity="error",
                    recoverable=False,
                )],
            )

        page_count = document.page_count
        metadata["page_count"] = page_count
        if page_count == 0:
            return self._result(
                source,
                status="failed",
                metadata=metadata,
                errors=[self._error(
                    "PDF_NO_PAGES",
                    "The PDF contains no pages",
                    severity="error",
                    recoverable=False,
                )],
            )

        pages: list[RawExtractionDocument] = []
        errors: list[ErrorInfo] = []
        successful_pages = 0
        ocr_artifacts: list[dict[str, Any]] = []
        ocr_attempted = False
        ocr_successes = 0
        ocr_failures = 0
        ocr_unavailable = False
        ocr_backend: Callable[[Any], str] | None = self._ocr_engine
        ocr_setup_error: tuple[str, str] | None = None

        for page_index in range(page_count):
            page_number = page_index + 1
            locator = {"page": page_number}
            page_text = ""
            page = None
            text_extraction_succeeded = False
            try:
                page = document.load_page(page_index)
                page_text = page.get_text("text")
                if not isinstance(page_text, str):
                    raise TypeError("PDF text extractor returned a non-string value")
                text_extraction_succeeded = True
            except (RuntimeError, ValueError, TypeError):
                errors.append(self._error(
                    "PDF_PAGE_EXTRACTION_FAILED",
                    f"Text extraction failed for PDF page {page_number}",
                    severity="error",
                    recoverable=True,
                    locator=locator,
                ))

            blocks: list[dict[str, Any]] = []
            if page_text:
                blocks.append({
                    "block_id": f"page-{page_number}-text",
                    "kind": "page_text",
                    "start": 0,
                    "end": len(page_text),
                    "source": "text_layer",
                })
            if not page_text.strip():
                errors.append(self._error(
                    "PDF_TEXT_LAYER_NOT_FOUND",
                    f"No extractable text layer was found on PDF page {page_number}",
                    severity="warning",
                    recoverable=True,
                    locator=locator,
                ))

            image_count: int | None = None
            image_detection_failed = False
            page_ocr_succeeded = False
            if page is not None:
                try:
                    image_count = len(page.get_image_info(xrefs=True))
                except (RuntimeError, ValueError, TypeError):
                    image_detection_failed = True
                    errors.append(self._error(
                        "PDF_IMAGE_DETECTION_FAILED",
                        f"Image detection failed for PDF page {page_number}",
                        severity="warning",
                        recoverable=True,
                        locator=locator,
                    ))

            should_ocr = (
                not page_text.strip()
                or (image_count is not None and image_count > 0)
                or image_detection_failed
            )
            if should_ocr:
                ocr_attempted = True
                if ocr_backend is None and ocr_setup_error is None:
                    ocr_backend, ocr_setup_error = self._prepare_ocr()
                if ocr_setup_error is not None:
                    error_code, message = ocr_setup_error
                    ocr_unavailable = True
                    ocr_failures += 1
                    ocr_artifacts.append(self._ocr_artifact(
                        page_number,
                        status="unavailable",
                        image_count=image_count,
                        error_code=error_code,
                    ))
                    errors.append(self._error(
                        error_code,
                        message,
                        severity="warning",
                        recoverable=True,
                        locator=locator,
                    ))
                else:
                    try:
                        if page is None:
                            raise RuntimeError("PDF page is unavailable for rendering")
                        pixmap = page.get_pixmap(
                            dpi=self.ocr_dpi,
                            colorspace=fitz.csRGB,
                            alpha=False,
                        )
                    except (RuntimeError, OSError, ValueError) as exc:
                        ocr_failures += 1
                        ocr_artifacts.append(self._ocr_artifact(
                            page_number,
                            status="failed",
                            image_count=image_count,
                            error_code="PDF_OCR_RENDER_FAILED",
                        ))
                        errors.append(self._error(
                            "PDF_OCR_RENDER_FAILED",
                            f"Rendering PDF page {page_number} for OCR failed "
                            f"({type(exc).__name__})",
                            severity="warning",
                            recoverable=True,
                            locator=locator,
                        ))
                    else:
                        try:
                            from PIL import Image

                            image = Image.frombytes(
                                "RGB",
                                (pixmap.width, pixmap.height),
                                pixmap.samples,
                            )
                            ocr_text = ocr_backend(image)
                            if not isinstance(ocr_text, str):
                                raise TypeError(
                                    "OCR engine returned a non-string value"
                                )
                        except Exception as exc:
                            error_code = (
                                "PDF_OCR_EXECUTABLE_MISSING"
                                if self._is_tesseract_missing(exc)
                                else "PDF_OCR_FAILED"
                            )
                            ocr_failures += 1
                            ocr_artifacts.append(self._ocr_artifact(
                                page_number,
                                status="failed",
                                image_count=image_count,
                                error_code=error_code,
                            ))
                            errors.append(self._error(
                                error_code,
                                f"OCR failed for PDF page {page_number} "
                                f"({type(exc).__name__})",
                                severity="warning",
                                recoverable=True,
                                locator=locator,
                            ))
                        else:
                            ocr_successes += 1
                            page_ocr_succeeded = True
                            merged_text, ocr_block, merge_details = (
                                self._merge_ocr_text(
                                    page_text,
                                    ocr_text,
                                    page_number,
                                    self.ocr_languages,
                                )
                            )
                            if ocr_block is not None:
                                blocks.append(ocr_block)
                            page_text = merged_text
                            ocr_artifacts.append(self._ocr_artifact(
                                page_number,
                                status="success",
                                image_count=image_count,
                                recognized_characters=len(ocr_text.strip()),
                                **merge_details,
                            ))
                            if not ocr_text.strip():
                                errors.append(self._error(
                                    "PDF_OCR_NO_TEXT",
                                    f"OCR returned no text for PDF page {page_number}",
                                    severity="warning",
                                    recoverable=True,
                                    locator=locator,
                                ))

            if text_extraction_succeeded or page_ocr_succeeded:
                successful_pages += 1

            pages.append(RawExtractionDocument(
                document_id=f"page-{page_number}",
                kind="pdf_page",
                ordinal=page_number,
                locator=locator,
                text=page_text,
                blocks=blocks,
                tables=[],
                links=[],
                structured_data=[],
            ))

        if ocr_attempted:
            if ocr_unavailable and ocr_successes == 0:
                ocr_status = "unavailable"
            elif ocr_failures and ocr_successes:
                ocr_status = "partial_success"
            elif ocr_failures:
                ocr_status = "failed"
            else:
                ocr_status = "success"
            ocr_result = OcrResult(
                status=ocr_status,
                engine="tesseract",
                language_hints=list(self.ocr_languages),
                artifacts=ocr_artifacts,
            )
        else:
            ocr_result = OcrResult(status="not_requested")

        if successful_pages == 0:
            status = "failed"
        elif successful_pages < page_count:
            status = "partial_success"
        else:
            status = "success"
        return self._result(
            source,
            status=status,
            documents=pages,
            metadata=metadata,
            errors=errors,
            ocr=ocr_result,
        )

    def _prepare_ocr(self) -> tuple[Callable[[Any], str] | None, tuple[str, str] | None]:
        try:
            import pytesseract
        except ImportError:
            return None, (
                "PDF_OCR_DEPENDENCY_MISSING",
                "Install the pytesseract Python package to enable PDF OCR",
            )

        try:
            installed_languages = set(pytesseract.get_languages(config=""))
        except pytesseract.TesseractNotFoundError:
            return None, (
                "PDF_OCR_EXECUTABLE_MISSING",
                "Tesseract is not installed or is not available on PATH",
            )
        except pytesseract.TesseractError:
            return None, (
                "PDF_OCR_CONFIGURATION_FAILED",
                "Tesseract could not report its installed language data",
            )

        missing_languages = [
            language for language in self.ocr_languages
            if language not in installed_languages
        ]
        if missing_languages:
            return None, (
                "PDF_OCR_LANGUAGE_DATA_MISSING",
                "Tesseract language data is missing: "
                + ", ".join(missing_languages),
            )
        return (
            lambda image: pytesseract.image_to_string(
                image,
                lang="+".join(self.ocr_languages),
            ),
            None,
        )

    @staticmethod
    def _is_tesseract_missing(error: Exception) -> bool:
        try:
            import pytesseract
        except ImportError:
            return False
        return isinstance(error, pytesseract.TesseractNotFoundError)

    @staticmethod
    def _normalized_comparison_text(value: str) -> str:
        return "".join(character for character in value.casefold()
                       if character.isalnum())

    @classmethod
    def _merge_ocr_text(
        cls,
        text_layer: str,
        ocr_text: str,
        page_number: int,
        language_hints: tuple[str, ...],
    ) -> tuple[str, dict[str, Any] | None, dict[str, Any]]:
        candidate = ocr_text.strip()
        if not candidate:
            return text_layer, None, {
                "suppressed_duplicate_lines": 0,
                "uncertain_lines_retained": 0,
                "deduplication": "normalized_line_comparison",
            }

        layer_normalized = cls._normalized_comparison_text(text_layer)
        candidate_normalized = cls._normalized_comparison_text(candidate)
        if layer_normalized and candidate_normalized:
            whole_page_similarity = SequenceMatcher(
                None,
                layer_normalized,
                candidate_normalized,
                autojunk=False,
            ).ratio()
            if (
                len(candidate_normalized) >= 20
                and whole_page_similarity >= 0.92
            ):
                return text_layer, None, {
                    "suppressed_duplicate_lines": len(candidate.splitlines()) or 1,
                    "uncertain_lines_retained": 0,
                    "deduplication": "high_confidence_whole_page_match",
                }

        layer_lines = [
            cls._normalized_comparison_text(line)
            for line in text_layer.splitlines()
            if cls._normalized_comparison_text(line)
        ]
        unique_lines: list[str] = []
        suppressed_lines = 0
        uncertain_lines = 0
        for line in candidate.splitlines():
            retained_line = line.strip()
            if not retained_line:
                continue
            normalized_line = cls._normalized_comparison_text(line)
            if not normalized_line:
                if layer_normalized:
                    uncertain_lines += 1
                unique_lines.append(retained_line)
                continue
            if normalized_line in layer_lines or (
                len(normalized_line) >= 8
                and normalized_line in layer_normalized
            ):
                suppressed_lines += 1
                continue
            similarity = max(
                (
                    SequenceMatcher(
                        None,
                        normalized_line,
                        layer_line,
                        autojunk=False,
                    ).ratio()
                    for layer_line in layer_lines
                ),
                default=0.0,
            )
            if len(normalized_line) >= 8 and similarity >= 0.92:
                suppressed_lines += 1
                continue
            if similarity >= 0.65:
                uncertain_lines += 1
            unique_lines.append(retained_line)

        addition = "\n".join(unique_lines)
        if not addition:
            return text_layer, None, {
                "suppressed_duplicate_lines": suppressed_lines,
                "uncertain_lines_retained": uncertain_lines,
                "deduplication": "normalized_line_comparison",
            }

        separator = (
            ""
            if not text_layer or text_layer[-1].isspace()
            else "\n"
        )
        start = len(text_layer) + len(separator)
        merged_text = text_layer + separator + addition
        block = {
            "block_id": f"page-{page_number}-ocr",
            "kind": "ocr_text",
            "start": start,
            "end": len(merged_text),
            "source": "ocr",
            "engine": "tesseract",
            "language_hints": list(language_hints),
        }
        return merged_text, block, {
            "suppressed_duplicate_lines": suppressed_lines,
            "uncertain_lines_retained": uncertain_lines,
            "deduplication": "normalized_line_comparison",
        }

    @staticmethod
    def _ocr_artifact(
        page_number: int,
        *,
        status: str,
        image_count: int | None,
        error_code: str | None = None,
        recognized_characters: int = 0,
        suppressed_duplicate_lines: int = 0,
        uncertain_lines_retained: int = 0,
        deduplication: str = "normalized_line_comparison",
    ) -> dict[str, Any]:
        artifact: dict[str, Any] = {
            "page": page_number,
            "status": status,
            "source": "full_page_render",
            "image_count": image_count,
            "recognized_characters": recognized_characters,
            "suppressed_duplicate_lines": suppressed_duplicate_lines,
            "uncertain_lines_retained": uncertain_lines_retained,
            "deduplication": deduplication,
        }
        if error_code is not None:
            artifact["error_code"] = error_code
        return artifact

    def _open_failure(
        self,
        source: RawExtractionSource,
        path: Path,
    ) -> RawExtraction:
        try:
            with path.open("rb") as file_handle:
                header = file_handle.read(1024)
        except FileNotFoundError:
            return self._failed(
                source,
                "PDF_FILE_NOT_FOUND",
                "The collected PDF file does not exist",
                recoverable=True,
            )
        except PermissionError:
            return self._failed(
                source,
                "PDF_FILE_ACCESS_DENIED",
                "The collected PDF file cannot be read",
                recoverable=True,
            )
        except OSError:
            return self._failed(
                source,
                "PDF_FILE_ACCESS_DENIED",
                "The collected PDF file cannot be read",
                recoverable=True,
            )
        if b"%PDF-" not in header:
            code = "PDF_INVALID_FORMAT"
            message = "The collected file does not contain a PDF header"
        else:
            code = "PDF_CORRUPTED"
            message = "The PDF file is damaged or could not be opened"
        return self._failed(
            source,
            code,
            message,
            recoverable=True,
        )

    def _failed(
        self,
        source: RawExtractionSource,
        code: str,
        message: str,
        *,
        recoverable: bool,
    ) -> RawExtraction:
        return self._result(
            source,
            status="failed",
            errors=[self._error(
                code,
                message,
                severity="error",
                recoverable=recoverable,
            )],
        )

    @staticmethod
    def _source(resource: CollectionInput, resource_id: str) -> RawExtractionSource:
        return RawExtractionSource(
            resource_id=resource_id,
            file_type=resource.resource_type or "pdf",
            mime_type=resource.content_type or _PDF_MIME_TYPE,
        )

    @staticmethod
    def _error(
        code: str,
        message: str,
        *,
        severity: str,
        recoverable: bool,
        locator: dict[str, Any] | None = None,
    ) -> ErrorInfo:
        return ErrorInfo(
            error_code=code,
            message=message,
            stage="parser",
            severity=severity,
            recoverable=recoverable,
            locator=locator,
        )

    @staticmethod
    def _result(
        source: RawExtractionSource,
        *,
        status: str,
        documents: list[RawExtractionDocument] | None = None,
        metadata: dict[str, Any] | None = None,
        errors: list[ErrorInfo] | None = None,
        ocr: OcrResult | None = None,
    ) -> RawExtraction:
        return RawExtraction(
            source=source,
            parser=ParserInfo(name="pdf", version=_PDF_VERSION),
            extraction_status=status,
            documents=documents or [],
            metadata={"pdf": metadata or {}},
            errors=errors or [],
            ocr=ocr or OcrResult(status="not_requested"),
        )


__all__ = ["PDFParser"]
