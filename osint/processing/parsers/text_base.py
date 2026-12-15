"""Shared local-file handling for text-based parsers."""

from __future__ import annotations

from abc import abstractmethod
from pathlib import Path
from typing import Any

from osint.processing.models import (
    CollectionInput,
    ErrorInfo,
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
from osint.processing.parsers.decoder import Decoder, DecodingError


MAX_TEXT_FILE_BYTES = 20_000_000


class TextFileParser(Parser):
    """Read bounded text resources and build parser-contract results."""

    def __init__(self, base_dir: str | Path | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir is not None else Path.cwd()
        if not self.base_dir.is_absolute():
            raise ValueError("base_dir must be an absolute path")
        self.base_dir = self.base_dir.resolve()

    def _parse_resource(
        self,
        resource: CollectionInput,
        *,
        resource_id: str,
    ) -> RawExtraction:
        source = self._source(resource, resource_id)
        metadata_error = self._metadata_error(resource)
        if metadata_error is not None:
            return self._result(
                source,
                status="unsupported",
                errors=[self._error(
                    f"{self.name.upper()}_UNSUPPORTED_RESOURCE_METADATA",
                    metadata_error,
                    severity="error",
                    recoverable=False,
                )],
            )

        if resource.storage_path is None:
            return self._failed(
                source,
                "FILE_NOT_FOUND",
                "The collected text file has no storage path",
                recoverable=True,
            )

        path = Path(resource.storage_path)
        if not path.is_absolute():
            path = self.base_dir / path
        try:
            path = path.resolve(strict=True)
            if not path.is_file():
                return self._failed(
                    source,
                    "FILE_ACCESS_DENIED",
                    "The collected text path is not a regular file",
                    recoverable=False,
                )
            with path.open("rb") as file:
                content = file.read(MAX_TEXT_FILE_BYTES + 1)
        except FileNotFoundError:
            return self._failed(
                source,
                "FILE_NOT_FOUND",
                "The collected text file does not exist",
                recoverable=True,
            )
        except PermissionError:
            return self._failed(
                source,
                "FILE_ACCESS_DENIED",
                "The collected text file cannot be read",
                recoverable=True,
            )
        except (OSError, RuntimeError, ValueError):
            return self._failed(
                source,
                "FILE_ACCESS_ERROR",
                "The collected text path cannot be resolved or read",
                recoverable=True,
            )

        if len(content) > MAX_TEXT_FILE_BYTES:
            return self._failed(
                source,
                "RESOURCE_LIMIT_EXCEEDED",
                f"The collected text file exceeds {MAX_TEXT_FILE_BYTES} bytes",
                recoverable=False,
            )
        try:
            decoded = Decoder.decode(
                content,
                content_type=resource.content_type,
            )
        except DecodingError as exc:
            suffix = {
                "invalid_charset_metadata": "INVALID_CHARSET_METADATA",
                "unsupported_encoding": "UNSUPPORTED_ENCODING",
                "invalid_encoding": "INVALID_ENCODING",
                "binary_content": "BINARY_CONTENT",
            }[exc.code]
            return self._failed(
                source,
                suffix,
                str(exc),
                recoverable=False,
            )
        result = self._parse_text(source, decoded.text)
        result.metadata[self.name]["encoding"] = decoded.encoding
        result.metadata[self.name]["encoding_source"] = decoded.encoding_source
        return result

    @abstractmethod
    def _parse_text(
        self,
        source: RawExtractionSource,
        text: str,
    ) -> RawExtraction:
        """Parse decoded text into a format-specific result."""
        raise NotImplementedError

    def _metadata_error(self, resource: CollectionInput) -> str | None:
        type_matches, mime_matches = parser_metadata_matches(
            resource,
            self.supported_resource_types,
            self.supported_mime_types,
        )
        if (
            resource.resource_type is not None
            and not type_matches
            and (
                not mime_matches
                or known_resource_type_conflicts(
                    resource.resource_type, self.supported_resource_types
                )
            )
        ):
            return (
                "Collection resource_type is not supported by "
                f"the {self.name} parser"
            )
        if resource.content_type is not None and not mime_matches:
            return (
                "Collection content_type is not supported by "
                f"the {self.name} parser"
            )
        return None

    def _source(
        self,
        resource: CollectionInput,
        resource_id: str,
    ) -> RawExtractionSource:
        mime_type = resource.content_type
        if mime_type is None:
            mime_type = self.supported_mime_types[0]
        return RawExtractionSource(
            resource_id=resource_id,
            file_type=resource.resource_type or self.name,
            mime_type=mime_type,
        )

    def _error(
        self,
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

    def _failed(
        self,
        source: RawExtractionSource,
        suffix: str,
        message: str,
        *,
        recoverable: bool,
    ) -> RawExtraction:
        return self._result(
            source,
            status="failed",
            errors=[self._error(
                f"{self.name.upper()}_{suffix}",
                message,
                severity="error",
                recoverable=recoverable,
            )],
        )

    def _result(
        self,
        source: RawExtractionSource,
        *,
        status: str,
        documents: list[RawExtractionDocument] | None = None,
        metadata: dict[str, Any] | None = None,
        errors: list[ErrorInfo] | None = None,
    ) -> RawExtraction:
        return RawExtraction(
            source=source,
            parser=ParserInfo(name=self.name, version=self.version),
            extraction_status=status,
            documents=documents or [],
            metadata={self.name: metadata or {}},
            errors=errors or [],
        )
