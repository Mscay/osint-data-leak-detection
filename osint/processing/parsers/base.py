"""Common, format-independent interface and contract checks for parsers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import re
from typing import Any, Iterable
from uuid import UUID

from osint.processing.models import (
    CollectionInput,
    RawExtraction,
)


_RESOURCE_TYPE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.+-]*$")
_MIME_TYPE_PATTERN = re.compile(
    r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$"
)
_KNOWN_RESOURCE_TYPES = frozenset({
    "html", "htm", "pdf", "docx", "xlsx", "csv", "json", "txt", "image",
})


class ParserError(Exception):
    """Base class for explicit parser interface and registry errors."""


class ParserMetadataError(ParserError):
    """Raised when a parser declares invalid or changing metadata."""


class ParserInputError(ParserError):
    """Raised when a resource or parse context does not meet the contract."""


class ResourceNotEligibleError(ParserInputError):
    """Raised when parsing is requested for an ineligible Collection input."""


class ParserOutputError(ParserError):
    """Raised when parser output violates the RawExtraction contract."""


def validated_collection_input(resource: Any) -> CollectionInput:
    if not isinstance(resource, CollectionInput):
        raise ParserInputError("resource must be a CollectionInput")
    try:
        return CollectionInput.from_dict(resource.to_dict())
    except (TypeError, ValueError) as exc:
        raise ParserInputError(
            "CollectionInput no longer satisfies its P08 data contract"
        ) from exc


@dataclass(frozen=True)
class ParserMetadata:
    name: str
    version: str
    supported_resource_types: frozenset[str]
    supported_mime_types: frozenset[str]


def normalize_mime_type(value: str) -> str:
    """Normalize MIME type casing and ignore parameters after the first ';'."""
    media_type = value.split(";", 1)[0].strip().lower()
    if not _MIME_TYPE_PATTERN.fullmatch(media_type):
        raise ValueError(f"Invalid MIME type: {value!r}")
    return media_type


def known_resource_type_conflicts(
    resource_type: str | None,
    supported_resource_types: Iterable[str],
) -> bool:
    """Identify built-in or Collection types belonging to a different format."""
    if resource_type is None:
        return False
    normalized = resource_type.strip().lower()
    return (
        normalized in _KNOWN_RESOURCE_TYPES
        and normalized not in {value.strip().lower() for value in supported_resource_types}
    )


def parser_metadata_matches(
    resource: CollectionInput,
    supported_resource_types: tuple[str, ...] | list[str],
    supported_mime_types: tuple[str, ...] | list[str],
) -> tuple[bool, bool]:
    """Return whether resource type and MIME independently match a parser."""
    resource_type = (
        resource.resource_type.strip().lower()
        if resource.resource_type is not None
        else None
    )
    supported_types = {value.strip().lower() for value in supported_resource_types}
    type_matches = resource_type is not None and resource_type in supported_types

    mime_matches = False
    if resource.content_type is not None:
        try:
            mime_type = normalize_mime_type(resource.content_type)
        except ValueError:
            pass
        else:
            supported_mimes = {
                normalize_mime_type(value) for value in supported_mime_types
            }
            mime_matches = mime_type in supported_mimes
    return type_matches, mime_matches


def validate_parser_metadata(parser: "Parser") -> ParserMetadata:
    """Read and validate declared parser metadata; do not infer it from class name."""
    name = parser.name
    version = parser.version
    resource_types = parser.supported_resource_types
    mime_types = parser.supported_mime_types

    if not isinstance(name, str) or not name.strip():
        raise ParserMetadataError("Parser name must be a non-empty string")
    if not isinstance(version, str) or not version.strip():
        raise ParserMetadataError("Parser version must be a non-empty string")

    normalized_resource_types = _normalize_supported_values(
        resource_types,
        label="supported_resource_types",
        pattern=_RESOURCE_TYPE_PATTERN,
    )
    normalized_mime_types = _normalize_supported_values(
        mime_types,
        label="supported_mime_types",
        pattern=_MIME_TYPE_PATTERN,
    )
    return ParserMetadata(
        name=name.strip(),
        version=version.strip(),
        supported_resource_types=normalized_resource_types,
        supported_mime_types=normalized_mime_types,
    )


def _normalize_supported_values(
    values: Any,
    *,
    label: str,
    pattern: re.Pattern[str],
) -> frozenset[str]:
    if not isinstance(values, (list, tuple)) or not values:
        raise ParserMetadataError(f"{label} must be a non-empty list or tuple")
    normalized: set[str] = set()
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ParserMetadataError(
                f"{label} entries must be non-empty strings"
            )
        item = value.strip().lower()
        if not pattern.fullmatch(item):
            raise ParserMetadataError(f"Invalid {label} entry: {value!r}")
        if item in normalized:
            raise ParserMetadataError(
                f"{label} contains duplicate entry {value!r}"
            )
        normalized.add(item)
    return frozenset(normalized)


class Parser(ABC):
    """Template interface shared by concrete format parsers.

    Callers provide the Processor-assigned resource UUID separately because
    P08's CollectionInput contract intentionally has no resource identity yet.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Explicit stable parser name."""

    @property
    @abstractmethod
    def version(self) -> str:
        """Explicit parser implementation version."""

    @property
    @abstractmethod
    def supported_resource_types(self) -> list[str] | tuple[str, ...]:
        """Collection resource_type values this parser accepts."""

    @property
    @abstractmethod
    def supported_mime_types(self) -> list[str] | tuple[str, ...]:
        """MIME types this parser accepts."""

    def parse(
        self,
        resource: CollectionInput,
        *,
        resource_id: str,
    ) -> RawExtraction:
        """Validate input/output and parse without exposing mutable caller state."""
        resource = validated_collection_input(resource)
        metadata = validate_parser_metadata(self)
        if not resource.eligible_for_processing:
            raise ResourceNotEligibleError(
                "Collection resource is not eligible for processing"
            )
        if (
            resource.collection_status != "success"
            or resource.validation_errors
            or resource.storage_path_status != "accessible"
            or resource.http_status is None
            or not 200 <= resource.http_status < 300
            or resource.file_size is None
            or resource.file_size < 0
        ):
            raise ResourceNotEligibleError(
                "Collection resource does not meet parser input requirements"
            )
        if not isinstance(resource_id, str):
            raise ParserInputError("resource_id must be a UUID string")
        try:
            UUID(resource_id)
        except ValueError as exc:
            raise ParserInputError("resource_id must be a valid UUID") from exc

        result = self._parse_resource(resource, resource_id=resource_id)
        if not isinstance(result, RawExtraction):
            raise ParserOutputError(
                "Parser must return a RawExtraction instance"
            )
        try:
            result = RawExtraction.from_dict(result.to_dict())
        except (TypeError, ValueError) as exc:
            raise ParserOutputError(
                "Parser returned a RawExtraction that violates the P08 contract"
            ) from exc
        if result.source.resource_id != resource_id:
            raise ParserOutputError(
                "RawExtraction.source.resource_id must match resource_id"
            )
        if result.parser.name != metadata.name:
            raise ParserOutputError(
                "RawExtraction.parser.name must match parser metadata"
            )
        if result.parser.version != metadata.version:
            raise ParserOutputError(
                "RawExtraction.parser.version must match parser metadata"
            )
        if result.extraction_status not in {
            "success",
            "partial_success",
            "failed",
            "unsupported",
        }:
            raise ParserOutputError(
                "RawExtraction has an invalid extraction_status"
            )
        return result

    @abstractmethod
    def _parse_resource(
        self,
        resource: CollectionInput,
        *,
        resource_id: str,
    ) -> RawExtraction:
        """Implement format-specific parsing; P09 provides no concrete parser."""


__all__ = [
    "Parser",
    "ParserError",
    "ParserInputError",
    "ParserMetadata",
    "ParserMetadataError",
    "ParserOutputError",
    "ResourceNotEligibleError",
    "normalize_mime_type",
    "parser_metadata_matches",
    "validated_collection_input",
    "validate_parser_metadata",
]
