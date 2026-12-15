"""Aggregate existing Collection and parser metadata without reading files."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from osint.processing.models import CollectionInput, ErrorInfo, Metadata, RawExtraction


_TEXT_FIELDS = {"encoding": str, "encoding_source": str}
_OFFICE_TEXT_FIELDS = (
    "title", "subject", "category", "identifier", "keywords", "language",
    "last_modified_by", "created", "modified",
)
_DOCX_PROPERTIES = {
    **{key: str for key in _OFFICE_TEXT_FIELDS},
    "author": str,
    "comments": str,
    "revision": int,
}
_XLSX_PROPERTIES = {
    **{key: str for key in _OFFICE_TEXT_FIELDS},
    "creator": str,
    "description": str,
    "worksheets": [{"name": str, "state": str}],
}
_DOCUMENT_FIELDS: dict[str, dict[str, Any]] = {
    "html": {
        "title": str,
        "title_locator": ({"element": str, "index": int}, type(None)),
        **_TEXT_FIELDS,
        "encoding_confidence": str,
    },
    "pdf": {
        **{key: str for key in (
            "title", "author", "subject", "creator", "producer", "creation_date",
            "modification_date", "pdf_version",
        )},
        "is_encrypted": bool,
        "page_count": int,
    },
    "docx": {"core_properties": _DOCX_PROPERTIES, "unsupported_parts": [str]},
    "xlsx": _XLSX_PROPERTIES,
    "csv": {"delimiter": str, "has_header": bool, **_TEXT_FIELDS},
    "json": dict(_TEXT_FIELDS),
    "txt": dict(_TEXT_FIELDS),
}


@dataclass(frozen=True)
class MetadataExtractionResult:
    metadata: Metadata
    errors: list[ErrorInfo]


def _error(code: str, message: str, path: list[str]) -> ErrorInfo:
    return ErrorInfo(
        error_code=code,
        message=message,
        stage="metadata",
        severity="error" if code in {"METADATA_INVALID_TYPE", "METADATA_CONFLICT"} else "warning",
        recoverable=True,
        locator={"path": path},
    )


def _same_value(left: Any, right: Any) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _same_value(left[key], right[key]) for key in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _same_value(a, b) for a, b in zip(left, right)
        )
    return left == right


def _validate_value(
    value: Any, schema: Any, path: list[str], errors: list[ErrorInfo]
) -> bool:
    if isinstance(schema, tuple):
        if value is None and type(None) in schema:
            return True
        for option in schema:
            if option is not type(None):
                return _validate_value(value, option, path, errors)
    if isinstance(schema, dict):
        if isinstance(value, dict):
            valid = True
            for key in schema:
                if key not in value:
                    errors.append(_error("METADATA_INVALID_TYPE", "Missing metadata field", [*path, key]))
                    valid = False
                elif not _validate_value(value[key], schema[key], [*path, key], errors):
                    valid = False
            for key in value:
                if key not in schema:
                    errors.append(_error("METADATA_UNSUPPORTED_FIELD", "Unsupported metadata field", path))
                    valid = False
            return valid
    elif isinstance(schema, list):
        if isinstance(value, list):
            valid = True
            for index, item in enumerate(value):
                if not _validate_value(item, schema[0], [*path, str(index)], errors):
                    valid = False
            return valid
    elif type(value) is schema:
        return True
    errors.append(_error("METADATA_INVALID_TYPE", "Invalid metadata field type", path))
    return False


def _merge_field(
    destination: dict[str, Any],
    key: str,
    value: Any,
    path: list[str],
    errors: list[ErrorInfo],
) -> None:
    if key not in destination:
        destination[key] = deepcopy(value)
    elif not _same_value(destination[key], value):
        errors.append(_error("METADATA_CONFLICT", "Existing metadata differs from source", path))


def _merge_object(
    destination: dict[str, Any],
    source: dict[str, Any],
    schema: dict[str, Any],
    path: list[str],
    errors: list[ErrorInfo],
) -> None:
    for key in sorted(source, key=lambda item: (not isinstance(item, str), str(item))):
        if not isinstance(key, str) or key not in schema:
            errors.append(_error(
                "METADATA_UNSUPPORTED_FIELD", "Unsupported metadata field", path
            ))
            continue
        value = source[key]
        rule = schema[key]
        field_path = [*path, key]
        if isinstance(rule, dict):
            if not isinstance(value, dict):
                errors.append(_error("METADATA_INVALID_TYPE", "Invalid metadata field type", field_path))
                continue
            nested: dict[str, Any] = {}
            _merge_object(nested, value, rule, field_path, errors)
            if nested or not value:
                if key in destination and not isinstance(destination[key], dict):
                    errors.append(_error("METADATA_CONFLICT", "Existing metadata differs from source", field_path))
                    continue
                target = destination.setdefault(key, {})
                _merge_object_values(target, nested, field_path, errors)
        elif _validate_value(value, rule, field_path, errors):
            _merge_field(destination, key, value, field_path, errors)


def _merge_object_values(
    destination: dict[str, Any],
    source: dict[str, Any],
    path: list[str],
    errors: list[ErrorInfo],
) -> None:
    for key, value in source.items():
        field_path = [*path, key]
        if isinstance(value, dict) and key in destination and isinstance(destination[key], dict):
            _merge_object_values(destination[key], value, field_path, errors)
        else:
            _merge_field(destination, key, value, field_path, errors)


def extract_metadata(
    collection: CollectionInput,
    raw_extraction: RawExtraction | None,
    *,
    existing: Metadata,
) -> MetadataExtractionResult:
    """Return a merged copy and per-field errors, leaving all inputs untouched."""
    if not isinstance(collection, CollectionInput):
        raise TypeError("collection must be CollectionInput")
    if raw_extraction is not None and not isinstance(raw_extraction, RawExtraction):
        raise TypeError("raw_extraction must be RawExtraction or None")
    if not isinstance(existing, Metadata):
        raise TypeError("existing must be Metadata")

    metadata = Metadata.from_dict(existing.to_dict())
    errors: list[ErrorInfo] = []
    for key, expected in (("content_type", str), ("content_length", int), ("http_status", int)):
        value = getattr(collection, key)
        if value is None:
            continue
        valid = type(value) is expected
        if valid and expected is str:
            valid = bool(value.strip())
        elif valid and expected is int:
            valid = value >= 0
        if not valid:
            errors.append(_error("METADATA_INVALID_TYPE", "Invalid HTTP metadata value", ["http", key]))
            continue
        _merge_field(metadata.http, key, value, ["http", key], errors)

    if raw_extraction is not None:
        source = raw_extraction.metadata
        if not isinstance(source, dict):
            errors.append(_error("METADATA_INVALID_TYPE", "Invalid parser metadata object", ["document"]))
        else:
            for namespace in sorted(source, key=lambda item: (not isinstance(item, str), str(item))):
                if not isinstance(namespace, str) or namespace not in _DOCUMENT_FIELDS:
                    errors.append(_error(
                        "METADATA_UNSUPPORTED_NAMESPACE", "Unsupported parser metadata namespace",
                        ["document"],
                    ))
                    continue
                value = source[namespace]
                path = ["document", namespace]
                if not isinstance(value, dict):
                    errors.append(_error("METADATA_INVALID_TYPE", "Invalid parser metadata namespace type", path))
                    continue
                candidate: dict[str, Any] = {}
                _merge_object(candidate, value, _DOCUMENT_FIELDS[namespace], path, errors)
                if candidate or not value:
                    if namespace in metadata.document and not isinstance(metadata.document[namespace], dict):
                        errors.append(_error("METADATA_CONFLICT", "Existing metadata differs from source", path))
                        continue
                    target = metadata.document.setdefault(namespace, {})
                    _merge_object_values(target, candidate, path, errors)
    return MetadataExtractionResult(metadata=metadata, errors=errors)


__all__ = ["MetadataExtractionResult", "extract_metadata"]
