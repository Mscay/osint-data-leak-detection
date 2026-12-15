"""Deterministic parser registration, lookup and selection."""

from __future__ import annotations

from dataclasses import dataclass

from osint.processing.models import CollectionInput
from osint.processing.parsers.base import (
    Parser,
    ParserInputError,
    ParserMetadata,
    ParserMetadataError,
    known_resource_type_conflicts,
    normalize_mime_type,
    validated_collection_input,
    validate_parser_metadata,
)


class ParserRegistrationError(Exception):
    """Raised when an object cannot be safely registered as a parser."""


class ParserConflictError(ParserRegistrationError):
    """Raised when a parser name, resource type or MIME type conflicts."""


class ParserNotFoundError(Exception):
    """Raised when a named parser is not registered."""


@dataclass(frozen=True)
class ParserSelection:
    selected: bool
    parser: Parser | None
    status: str
    reason: str


@dataclass(frozen=True)
class _RegisteredParser:
    parser: Parser
    metadata: ParserMetadata


class ParserRegistry:
    """Manage parsers and select by resource_type before MIME type."""

    def __init__(self) -> None:
        self._parsers: dict[str, _RegisteredParser] = {}

    def register(self, parser: Parser) -> None:
        if not isinstance(parser, Parser):
            raise ParserRegistrationError(
                "Registered parser must implement the Parser interface"
            )
        if type(parser).parse is not Parser.parse:
            raise ParserRegistrationError(
                "Parser.parse must use the shared interface validation"
            )
        metadata = validate_parser_metadata(parser)

        key = metadata.name.casefold()
        if key in self._parsers:
            raise ParserConflictError(
                f"Parser name {metadata.name!r} is already registered"
            )

        for registered in self._parsers.values():
            existing = registered.metadata
            resource_overlap = (
                metadata.supported_resource_types
                & existing.supported_resource_types
            )
            if resource_overlap:
                raise ParserConflictError(
                    f"Parser {metadata.name!r} conflicts with "
                    f"{existing.name!r} on resource types "
                    f"{sorted(resource_overlap)!r}"
                )

        self._parsers[key] = _RegisteredParser(parser, metadata)

    def unregister(self, name: str) -> Parser:
        if not isinstance(name, str) or not name.strip():
            raise ParserNotFoundError("Parser name must be a non-empty string")
        key = name.casefold()
        registered = self._parsers.pop(key, None)
        if registered is None:
            raise ParserNotFoundError(f"Parser {name!r} is not registered")
        return registered.parser

    def get_parser(self, name: str) -> Parser:
        if not isinstance(name, str) or not name.strip():
            raise ParserNotFoundError("Parser name must be a non-empty string")
        registered = self._parsers.get(name.casefold())
        if registered is None:
            raise ParserNotFoundError(f"Parser {name!r} is not registered")
        self._ensure_metadata_unchanged(registered)
        return registered.parser

    def list_parsers(self) -> tuple[Parser, ...]:
        for registered in self._parsers.values():
            self._ensure_metadata_unchanged(registered)
        return tuple(
            registered.parser for registered in self._parsers.values()
        )

    def select(self, resource: CollectionInput) -> ParserSelection:
        if not isinstance(resource, CollectionInput):
            raise TypeError("resource must be a CollectionInput")
        try:
            resource = validated_collection_input(resource)
        except ParserInputError as exc:
            return ParserSelection(
                selected=False,
                parser=None,
                status="ineligible",
                reason=str(exc),
            )
        if not resource.eligible_for_processing:
            return ParserSelection(
                selected=False,
                parser=None,
                status="ineligible",
                reason="Collection resource is not eligible for processing",
            )
        if resource.collection_status != "success" or resource.validation_errors:
            return ParserSelection(
                selected=False,
                parser=None,
                status="ineligible",
                reason="Collection status or resource validation prevents parsing",
            )

        registered_parsers = tuple(self._parsers.values())
        for registered in registered_parsers:
            self._ensure_metadata_unchanged(registered)

        resource_type = (
            resource.resource_type.strip().lower()
            if resource.resource_type is not None
            else None
        )
        mime_type: str | None = None
        mime_error: str | None = None
        if resource.content_type is not None:
            try:
                mime_type = normalize_mime_type(resource.content_type)
            except ValueError as exc:
                mime_error = str(exc)

        type_matches = [
            registered
            for registered in registered_parsers
            if resource_type
            and resource_type in registered.metadata.supported_resource_types
        ]
        mime_matches = [
            registered
            for registered in registered_parsers
            if mime_type
            and mime_type in registered.metadata.supported_mime_types
        ]

        if type_matches:
            type_parser = type_matches[0]
            if mime_type is None:
                if mime_error:
                    return ParserSelection(
                        False,
                        None,
                        "inconsistent",
                        f"resource_type matched {type_parser.metadata.name!r}, "
                        f"but content_type is invalid: {mime_error}",
                    )
                return self._selected(
                    type_parser,
                    "Selected by resource_type; no MIME type was provided",
                )
            if type_parser in mime_matches:
                return self._selected(
                    type_parser,
                    "Selected by resource_type and confirmed by MIME type",
                )
            if len(mime_matches) > 1:
                return ParserSelection(
                    selected=False,
                    parser=None,
                    status="unsupported",
                    reason=(
                        f"MIME type {mime_type!r} matches multiple parsers; "
                        "provide a supported resource_type"
                    ),
                )
            if mime_matches:
                return ParserSelection(
                    selected=False,
                    parser=None,
                    status="inconsistent",
                    reason=(
                        f"resource_type matches {type_parser.metadata.name!r}, "
                        f"but MIME type matches "
                        f"{mime_matches[0].metadata.name!r}"
                    ),
                )
            return ParserSelection(
                selected=False,
                parser=None,
                status="inconsistent",
                reason=(
                    f"resource_type matches {type_parser.metadata.name!r}, "
                    f"which does not support MIME type {mime_type!r}"
                ),
            )

        if mime_matches:
            if len(mime_matches) > 1:
                return ParserSelection(
                    selected=False,
                    parser=None,
                    status="unsupported",
                    reason=(
                        f"MIME type {mime_type!r} matches multiple parsers; "
                        "provide a supported resource_type"
                    ),
                )
            if known_resource_type_conflicts(
                resource_type, mime_matches[0].metadata.supported_resource_types
            ):
                return ParserSelection(
                    selected=False,
                    parser=None,
                    status="inconsistent",
                    reason=(
                        f"Known resource_type {resource_type!r} conflicts with "
                        f"MIME type {mime_type!r} matching "
                        f"{mime_matches[0].metadata.name!r}"
                    ),
                )
            reason = (
                f"Selected by MIME type {mime_type!r}; no registered parser "
                f"matches resource_type {resource_type!r}"
            )
            return self._selected(mime_matches[0], reason)

        if mime_error:
            return ParserSelection(
                selected=False,
                parser=None,
                status="unsupported",
                reason=f"No parser matched; {mime_error}",
            )
        if resource_type:
            return ParserSelection(
                selected=False,
                parser=None,
                status="unsupported",
                reason=(
                    f"No parser supports resource_type {resource_type!r}"
                    + (
                        f" or MIME type {mime_type!r}"
                        if mime_type
                        else " and no MIME type was provided"
                    )
                ),
            )
        return ParserSelection(
            selected=False,
            parser=None,
            status="unsupported",
            reason=(
                "No parser matched the provided resource_type or MIME type; "
                "file extensions are not used for selection"
            ),
        )

    @staticmethod
    def _selected(
        registered: _RegisteredParser,
        reason: str,
    ) -> ParserSelection:
        return ParserSelection(
            selected=True,
            parser=registered.parser,
            status="selected",
            reason=reason,
        )

    @staticmethod
    def _ensure_metadata_unchanged(registered: _RegisteredParser) -> None:
        try:
            current = validate_parser_metadata(registered.parser)
        except ParserMetadataError as exc:
            raise ParserMetadataError(
                f"Registered parser {registered.metadata.name!r} now has "
                f"invalid metadata: {exc}"
            ) from exc
        if current != registered.metadata:
            raise ParserMetadataError(
                f"Registered parser {registered.metadata.name!r} changed "
                "metadata after registration"
            )


__all__ = [
    "ParserConflictError",
    "ParserNotFoundError",
    "ParserRegistrationError",
    "ParserRegistry",
    "ParserSelection",
]
