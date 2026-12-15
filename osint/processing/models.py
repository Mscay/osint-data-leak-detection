"""Typed, validated and JSON-serializable Processing data contracts."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field, fields
from typing import Any, ClassVar
from uuid import UUID


RAW_EXTRACTION_STATUSES = frozenset(
    {"success", "partial_success", "failed", "unsupported"}
)
COLLECTION_STATUSES = frozenset(
    {"success", "failed", "skipped", "too_large", "redirect_rejected"}
)
DEDUPLICATION_STATUSES = frozenset({"success", "failed", "skipped"})
CONTENT_UNIT_FIELDS = (
    "content_id",
    "kind",
    "text",
    "data",
    "locator",
    "source_document_id",
)


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise TypeError(f"{label} must be an object with string keys")
    return value


def _required(data: dict[str, Any], key: str, label: str | None = None) -> Any:
    if key not in data:
        raise ValueError(f"{label or key} is required")
    return data[key]


def _string(value: Any, label: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")


def _nullable_string(value: Any, label: str) -> None:
    _string(value, label, nullable=True)


def _integer(value: Any, label: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if type(value) is not int:
        raise ValueError(f"{label} must be an integer" + (" or null" if nullable else ""))
    if value < 0:
        raise ValueError(f"{label} must not be negative")


def _uuid(value: Any, label: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a UUID string")
    try:
        UUID(value)
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"{label} must be a valid UUID") from exc


def _json_value(value: Any, label: str) -> None:
    def validate(item: Any) -> None:
        if item is None or isinstance(item, (str, bool, int)):
            return
        if isinstance(item, float):
            if not math.isfinite(item):
                raise TypeError
            return
        if isinstance(item, list):
            for child in item:
                validate(child)
            return
        if isinstance(item, dict):
            if any(not isinstance(key, str) for key in item):
                raise TypeError
            for child in item.values():
                validate(child)
            return
        raise TypeError

    try:
        validate(value)
    except TypeError as exc:
        raise TypeError(f"{label} must contain only JSON-compatible values") from exc


def _json_object(value: Any, label: str) -> dict[str, Any]:
    result = _object(value, label)
    _json_value(result, label)
    return result


def _json_array(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise TypeError(f"{label} must be an array")
    _json_value(value, label)
    return value


def _json_copy(value: Any) -> Any:
    return json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False))


@dataclass
class JsonModel:
    """Small shared serialization API implemented without runtime dependencies."""

    def to_dict(self) -> dict[str, Any]:
        return {
            item.name: _json_copy(getattr(self, item.name))
            for item in fields(self)
            if not item.name.startswith("_")
        }

    def to_json(self, *, indent: int | None = None) -> str:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            allow_nan=False,
            indent=indent,
        )


@dataclass
class CollectionInput(JsonModel):
    """P07 resource plus validation state, retaining the original Collection record."""

    source_url: str | None
    final_url: str | None
    discovered_from: str | None
    discovery_method: str | None
    discovery_input: str | None
    collected_at: str | None
    file_name: str | None
    storage_path: str | None
    content_type: str | None
    resource_type: str | None
    file_size: int | None
    http_status: int | None
    content_length: int | None
    collection_status: str | None
    validation_errors: list[str]
    storage_path_status: str
    eligible_for_processing: bool
    ineligibility_reasons: list[str] = field(default_factory=list)
    raw_record: Any = field(default_factory=dict)

    def __post_init__(self) -> None:
        _nullable_string(self.source_url, "source_url")
        for name in (
            "final_url", "discovered_from", "discovery_method",
            "discovery_input", "file_name", "storage_path", "content_type",
            "resource_type",
        ):
            _nullable_string(getattr(self, name), name)
        _nullable_string(self.collected_at, "collected_at")
        _nullable_string(self.collection_status, "collection_status")
        for name in ("file_size", "http_status", "content_length"):
            _integer(getattr(self, name), name, nullable=True)
        self.validation_errors = self._string_list(
            self.validation_errors, "validation_errors"
        )
        self.ineligibility_reasons = self._string_list(
            self.ineligibility_reasons, "ineligibility_reasons"
        )
        _string(self.storage_path_status, "storage_path_status")
        if type(self.eligible_for_processing) is not bool:
            raise ValueError("eligible_for_processing must be a boolean")
        _json_value(self.raw_record, "raw_record")
        if self.collection_status not in COLLECTION_STATUSES and not self.validation_errors:
            raise ValueError(
                "Unknown or missing collection_status requires validation_errors"
            )
        if (
            (self.source_url is None or self.collected_at is None)
            and not self.validation_errors
        ):
            raise ValueError(
                "Missing source_url or collected_at requires validation_errors"
            )
        if self.eligible_for_processing:
            if self.collection_status != "success":
                raise ValueError(
                    "Only a successful Collection resource can be eligible "
                    "for processing"
                )
            if type(self.http_status) is not int or not 200 <= self.http_status < 300:
                raise ValueError(
                    "Eligible resources require an HTTP status from 200 to 299"
                )
            if type(self.file_size) is not int or self.file_size < 0:
                raise ValueError(
                    "Eligible resources require a non-negative integer file_size"
                )
            if self.validation_errors:
                raise ValueError(
                    "Resources with validation_errors cannot be eligible "
                    "for processing"
                )
            if (
                self.storage_path_status != "accessible"
                or self.storage_path is None
            ):
                raise ValueError(
                    "Eligible resources require an accessible storage_path"
                )

    @staticmethod
    def _string_list(values: Any, label: str) -> list[str]:
        if not isinstance(values, list) or any(
            not isinstance(value, str) for value in values
        ):
            raise ValueError(f"{label} must be a list of strings")
        return list(values)

    @classmethod
    def from_dict(cls, value: Any) -> "CollectionInput":
        data = _object(value, "CollectionInput")
        names = {item.name for item in fields(cls)}
        kwargs = {name: _required(data, name) for name in names if name in data}
        for name in names - {"ineligibility_reasons", "raw_record"}:
            _required(data, name)
        kwargs.setdefault("ineligibility_reasons", [])
        kwargs.setdefault("raw_record", {})
        return cls(**kwargs)

    @classmethod
    def from_adapter_resource(
        cls,
        adapted_resource: Any,
        *,
        discovery_input: str | None,
    ) -> "CollectionInput":
        """Create this contract from P07's AdaptedResource without changing P07."""
        try:
            data = dict(adapted_resource.data)
            raw_record = adapted_resource.raw
            return cls(
                source_url=data.get("source_url"),
                final_url=data.get("final_url"),
                discovered_from=data.get("discovered_from"),
                discovery_method=data.get("discovery_method"),
                discovery_input=discovery_input,
                collected_at=data.get("collected_at"),
                file_name=data.get("file_name"),
                storage_path=data.get("storage_path"),
                content_type=data.get("content_type"),
                resource_type=data.get("resource_type"),
                file_size=data.get("file_size"),
                http_status=data.get("http_status"),
                content_length=data.get("content_length"),
                collection_status=adapted_resource.collection_status,
                validation_errors=list(adapted_resource.validation_errors),
                storage_path_status=adapted_resource.storage_path_status,
                eligible_for_processing=adapted_resource.eligible_for_processing,
                ineligibility_reasons=list(adapted_resource.ineligibility_reasons),
                raw_record=raw_record,
            )
        except (AttributeError, KeyError, TypeError) as exc:
            raise ValueError("adapted_resource does not match the P07 API") from exc

    @classmethod
    def from_json(cls, value: str | bytes | bytearray) -> "CollectionInput":
        try:
            data = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as exc:
            raise ValueError("CollectionInput JSON is invalid") from exc
        return cls.from_dict(data)


@dataclass
class RawExtractionSource(JsonModel):
    resource_id: str
    file_type: str
    mime_type: str

    def __post_init__(self) -> None:
        _uuid(self.resource_id, "source.resource_id")
        _string(self.file_type, "source.file_type")
        _string(self.mime_type, "source.mime_type")

    @classmethod
    def from_dict(cls, value: Any) -> "RawExtractionSource":
        data = _object(value, "source")
        return cls(
            resource_id=_required(data, "resource_id"),
            file_type=_required(data, "file_type"),
            mime_type=_required(data, "mime_type"),
        )


@dataclass
class ParserInfo(JsonModel):
    name: str
    version: str

    def __post_init__(self) -> None:
        _string(self.name, "parser.name")
        _string(self.version, "parser.version")

    @classmethod
    def from_dict(cls, value: Any) -> "ParserInfo":
        data = _object(value, "parser")
        return cls(
            name=_required(data, "name"),
            version=_required(data, "version"),
        )


@dataclass
class RawExtractionDocument(JsonModel):
    document_id: str
    kind: str
    ordinal: int
    locator: dict[str, Any] | None
    text: str | None
    blocks: list[dict[str, Any]] = field(default_factory=list)
    tables: list[dict[str, Any]] = field(default_factory=list)
    links: list[dict[str, Any]] = field(default_factory=list)
    structured_data: list[dict[str, Any]] = field(default_factory=list)
    _extra: dict[str, Any] = field(default_factory=dict, repr=False)

    _FIELDS: ClassVar[tuple[str, ...]] = (
        "document_id", "kind", "ordinal", "locator", "text",
        "blocks", "tables", "links", "structured_data",
    )

    def __post_init__(self) -> None:
        _string(self.document_id, "document_id")
        _string(self.kind, "document.kind")
        if type(self.ordinal) is not int or self.ordinal < 1:
            raise ValueError("document.ordinal must be a positive integer")
        if self.locator is not None:
            self.locator = _json_object(self.locator, "document.locator")
        if self.text is not None and not isinstance(self.text, str):
            raise ValueError("document.text must be a string or null")
        for name in ("blocks", "tables", "links", "structured_data"):
            values = _json_array(getattr(self, name), f"document.{name}")
            if any(not isinstance(item, dict) for item in values):
                raise TypeError(f"document.{name} entries must be objects")
        self._extra = _json_object(self._extra, "document extensions")
        for index, block in enumerate(self.blocks):
            has_start = "start" in block
            has_end = "end" in block
            if has_start != has_end:
                raise ValueError(f"blocks[{index}] must provide both start and end")
            if has_start:
                start = block["start"]
                end = block["end"]
                if type(start) is not int or type(end) is not int:
                    raise ValueError(f"blocks[{index}] offsets must be integers")
                if start < 0 or start > end:
                    raise ValueError(f"blocks[{index}] offsets are out of order")
                if self.text is not None and end > len(self.text):
                    raise ValueError(f"blocks[{index}] end exceeds document text length")

    def to_dict(self) -> dict[str, Any]:
        data = {
            name: _json_copy(getattr(self, name))
            for name in self._FIELDS
        }
        data.update(_json_copy(self._extra))
        return data

    @classmethod
    def from_dict(cls, value: Any) -> "RawExtractionDocument":
        data = _object(value, "document")
        kwargs = {
            name: _required(data, name, f"document.{name}")
            for name in cls._FIELDS
        }
        kwargs["_extra"] = {
            key: item for key, item in data.items() if key not in set(cls._FIELDS)
        }
        return cls(**kwargs)


@dataclass
class ErrorInfo(JsonModel):
    error_code: str
    message: str
    stage: str
    severity: str
    recoverable: bool
    locator: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        for name in ("error_code", "message", "stage", "severity"):
            _string(getattr(self, name), name)
        if type(self.recoverable) is not bool:
            raise ValueError("recoverable must be a boolean")
        if self.locator is not None:
            self.locator = _json_object(self.locator, "error.locator")

    @classmethod
    def from_dict(cls, value: Any) -> "ErrorInfo":
        data = _object(value, "error")
        return cls(
            error_code=_required(data, "error_code"),
            message=_required(data, "message"),
            stage=_required(data, "stage"),
            severity=_required(data, "severity"),
            recoverable=_required(data, "recoverable"),
            locator=data.get("locator"),
        )


@dataclass
class OcrResult(JsonModel):
    status: str
    engine: str | None = None
    language_hints: list[str] = field(default_factory=list)
    artifacts: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        _string(self.status, "ocr.status")
        _nullable_string(self.engine, "ocr.engine")
        if not isinstance(self.language_hints, list) or any(
            not isinstance(item, str) for item in self.language_hints
        ):
            raise ValueError("ocr.language_hints must be a list of strings")
        _json_array(self.artifacts, "ocr.artifacts")
        if any(not isinstance(item, dict) for item in self.artifacts):
            raise TypeError("ocr.artifacts entries must be objects")

    @classmethod
    def from_dict(cls, value: Any) -> "OcrResult":
        data = _object(value, "ocr")
        return cls(
            status=_required(data, "status"),
            engine=_required(data, "engine"),
            language_hints=_required(data, "language_hints"),
            artifacts=_required(data, "artifacts"),
        )


@dataclass
class RawExtraction(JsonModel):
    source: RawExtractionSource
    parser: ParserInfo
    extraction_status: str
    documents: list[RawExtractionDocument] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    errors: list[ErrorInfo] = field(default_factory=list)
    ocr: OcrResult = field(default_factory=lambda: OcrResult("not_requested"))
    schema_version: str = "1.0"

    def __post_init__(self) -> None:
        if not isinstance(self.source, RawExtractionSource):
            raise TypeError("source must be RawExtractionSource")
        if not isinstance(self.parser, ParserInfo):
            raise TypeError("parser must be ParserInfo")
        _string(self.schema_version, "schema_version")
        _string(self.extraction_status, "extraction_status")
        if self.extraction_status not in RAW_EXTRACTION_STATUSES:
            raise ValueError("extraction_status is not a Parser result status")
        if any(not isinstance(item, RawExtractionDocument) for item in self.documents):
            raise TypeError("documents must contain RawExtractionDocument values")
        document_ids = [document.document_id for document in self.documents]
        if len(set(document_ids)) != len(document_ids):
            raise ValueError("document_id values must be unique")
        self.metadata = _json_object(self.metadata, "metadata")
        if any(not isinstance(item, ErrorInfo) for item in self.errors):
            raise TypeError("errors must contain ErrorInfo values")
        if not isinstance(self.ocr, OcrResult):
            raise TypeError("ocr must be OcrResult")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "source": self.source.to_dict(),
            "parser": self.parser.to_dict(),
            "extraction_status": self.extraction_status,
            "documents": [item.to_dict() for item in self.documents],
            "metadata": _json_copy(self.metadata),
            "errors": [item.to_dict() for item in self.errors],
            "ocr": self.ocr.to_dict(),
        }

    @classmethod
    def from_dict(cls, value: Any) -> "RawExtraction":
        data = _object(value, "RawExtraction")
        return cls(
            schema_version=_required(data, "schema_version"),
            source=RawExtractionSource.from_dict(_required(data, "source")),
            parser=ParserInfo.from_dict(_required(data, "parser")),
            extraction_status=_required(data, "extraction_status"),
            documents=[
                RawExtractionDocument.from_dict(item)
                for item in _required(data, "documents")
            ],
            metadata=_required(data, "metadata"),
            errors=[ErrorInfo.from_dict(item) for item in _required(data, "errors")],
            ocr=OcrResult.from_dict(_required(data, "ocr")),
        )

    @classmethod
    def from_json(cls, value: str | bytes | bytearray) -> "RawExtraction":
        try:
            data = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as exc:
            raise ValueError("RawExtraction JSON is invalid") from exc
        return cls.from_dict(data)


@dataclass
class SourceInfo(JsonModel):
    source_url: str | None
    final_url: str | None
    discovery_input: str | None
    discovered_from: str | None
    discovery_method: str | None
    collection_run_id: str | None
    collected_at: str | None

    def __post_init__(self) -> None:
        for item in fields(self):
            _nullable_string(getattr(self, item.name), f"source.{item.name}")

    @classmethod
    def from_dict(cls, value: Any) -> "SourceInfo":
        data = _object(value, "source")
        return cls(**{
            item.name: _required(data, item.name, f"source.{item.name}")
            for item in fields(cls)
        })


@dataclass
class FileInfo(JsonModel):
    file_name: str | None
    file_path: str | None
    file_type: str | None
    mime_type: str | None
    file_size: int | None
    http_status: int | None

    def __post_init__(self) -> None:
        for name in ("file_name", "file_path", "file_type", "mime_type"):
            _nullable_string(getattr(self, name), f"file.{name}")
        _integer(self.file_size, "file.file_size", nullable=True)
        _integer(self.http_status, "file.http_status", nullable=True)

    @classmethod
    def from_dict(cls, value: Any) -> "FileInfo":
        data = _object(value, "file")
        return cls(**{
            item.name: _required(data, item.name, f"file.{item.name}")
            for item in fields(cls)
        })


@dataclass
class HashInfo(JsonModel):
    algorithm: str | None
    value: str | None

    def __post_init__(self) -> None:
        _nullable_string(self.algorithm, "hash.algorithm")
        _nullable_string(self.value, "hash.value")
        if self.algorithm is None and self.value is not None:
            raise ValueError("hash.algorithm is required when hash.value is set")
        if (
            self.algorithm is not None
            and self.algorithm.lower() == "sha256"
            and self.value is not None
        ):
            if re.fullmatch(r"[0-9a-fA-F]{64}", self.value or "") is None:
                raise ValueError("SHA-256 hash.value must contain exactly 64 hex digits")

    @classmethod
    def from_dict(cls, value: Any) -> "HashInfo":
        data = _object(value, "hash")
        return cls(
            algorithm=_required(data, "algorithm"),
            value=_required(data, "value"),
        )


@dataclass
class DeduplicationInfo(JsonModel):
    status: str
    is_duplicate: bool | None
    duplicate_of: str | None

    def __post_init__(self) -> None:
        _string(self.status, "deduplication.status")
        if self.status not in DEDUPLICATION_STATUSES:
            raise ValueError("deduplication.status must be success, failed or skipped")
        if self.is_duplicate is not None and type(self.is_duplicate) is not bool:
            raise ValueError("deduplication.is_duplicate must be a boolean or null")
        _uuid(self.duplicate_of, "deduplication.duplicate_of", nullable=True)
        if self.is_duplicate is True and self.duplicate_of is None:
            raise ValueError("duplicate resources require duplicate_of")
        if self.is_duplicate is not True and self.duplicate_of is not None:
            raise ValueError("duplicate_of is only allowed when is_duplicate is true")

    @classmethod
    def from_dict(cls, value: Any) -> "DeduplicationInfo":
        data = _object(value, "deduplication")
        return cls(
            status=_required(data, "status"),
            is_duplicate=_required(data, "is_duplicate"),
            duplicate_of=_required(data, "duplicate_of"),
        )


@dataclass
class ProcessingProvenance(JsonModel):
    extraction_reused: bool
    reused_from_resource_id: str | None

    def __post_init__(self) -> None:
        if type(self.extraction_reused) is not bool:
            raise ValueError("extraction_reused must be a boolean")
        _uuid(
            self.reused_from_resource_id,
            "reused_from_resource_id",
            nullable=True,
        )
        if not self.extraction_reused and self.reused_from_resource_id is not None:
            raise ValueError(
                "reused_from_resource_id must be null when extraction_reused is false"
            )
        if self.extraction_reused and self.reused_from_resource_id is None:
            raise ValueError(
                "reused_from_resource_id is required when extraction_reused is true"
            )

    @classmethod
    def from_dict(cls, value: Any) -> "ProcessingProvenance":
        data = _object(value, "processing_provenance")
        return cls(
            extraction_reused=_required(data, "extraction_reused"),
            reused_from_resource_id=_required(data, "reused_from_resource_id"),
        )


@dataclass
class Metadata(JsonModel):
    http: dict[str, Any] = field(default_factory=dict)
    document: dict[str, Any] = field(default_factory=dict)
    normalized: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for item in fields(self):
            setattr(
                self,
                item.name,
                _json_object(getattr(self, item.name), f"metadata.{item.name}"),
            )

    @classmethod
    def from_dict(cls, value: Any) -> "Metadata":
        data = _object(value, "metadata")
        return cls(**{
            item.name: _required(data, item.name, f"metadata.{item.name}")
            for item in fields(cls)
        })


@dataclass
class ContentUnit(JsonModel):
    content_id: str
    kind: str
    text: str | None
    data: Any
    locator: dict[str, Any] | None
    source_document_id: str | None

    def __post_init__(self) -> None:
        _string(self.content_id, "content_id")
        _string(self.kind, "kind")
        if self.text is not None and not isinstance(self.text, str):
            raise ValueError("text must be a string or null")
        _json_value(self.data, "content data")
        if self.locator is not None:
            self.locator = _json_object(self.locator, "locator")
        _nullable_string(self.source_document_id, "source_document_id")
        if self.kind == "text":
            if self.text is None or self.data is not None:
                raise ValueError("text content units require text and data=null")
        elif self.kind in {"table", "structured_data", "metadata"}:
            if self.data is None:
                raise ValueError(f"{self.kind} content units require typed data")
        if self.source_document_id is None and (
            self.kind != "metadata" or self.locator is not None
        ):
            raise ValueError(
                "Only resource-level metadata may have a null source_document_id "
                "and locator"
            )

    def to_dict(self) -> dict[str, Any]:
        return {name: _json_copy(getattr(self, name)) for name in CONTENT_UNIT_FIELDS}

    @classmethod
    def from_dict(cls, value: Any) -> "ContentUnit":
        data = _object(value, "content unit")
        if set(data) != set(CONTENT_UNIT_FIELDS):
            raise ValueError(
                "content units must contain exactly: " + ", ".join(CONTENT_UNIT_FIELDS)
            )
        return cls(**{
            name: _required(data, name)
            for name in CONTENT_UNIT_FIELDS
        })


@dataclass
class ContentProjection(JsonModel):
    units: list[ContentUnit] = field(default_factory=list)

    def __post_init__(self) -> None:
        if any(not isinstance(item, ContentUnit) for item in self.units):
            raise TypeError("content.units must contain ContentUnit values")
        identifiers = [unit.content_id for unit in self.units]
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("content_id values must be unique within a resource")

    def to_dict(self) -> dict[str, Any]:
        return {"units": [unit.to_dict() for unit in self.units]}

    @classmethod
    def from_dict(cls, value: Any) -> "ContentProjection":
        data = _object(value, "content")
        return cls([
            ContentUnit.from_dict(item)
            for item in _required(data, "units", "content.units")
        ])


@dataclass
class ProcessStatus(JsonModel):
    processing: str
    extraction: str
    started_at: str | None
    completed_at: str | None

    def __post_init__(self) -> None:
        _string(self.processing, "status.processing")
        _string(self.extraction, "status.extraction")
        _nullable_string(self.started_at, "status.started_at")
        _nullable_string(self.completed_at, "status.completed_at")

    @classmethod
    def from_dict(cls, value: Any) -> "ProcessStatus":
        data = _object(value, "status")
        return cls(**{
            item.name: _required(data, item.name, f"status.{item.name}")
            for item in fields(cls)
        })


@dataclass
class ProcessedResource(JsonModel):
    schema_version: str
    resource_id: str
    source: SourceInfo
    file: FileInfo
    hash: HashInfo
    deduplication: DeduplicationInfo
    processing_provenance: ProcessingProvenance
    metadata: Metadata
    raw_extraction: RawExtraction | None
    content: ContentProjection
    status: ProcessStatus
    errors: list[ErrorInfo] = field(default_factory=list)

    def __post_init__(self) -> None:
        _string(self.schema_version, "schema_version")
        _uuid(self.resource_id, "resource_id")
        typed_fields = (
            ("source", SourceInfo),
            ("file", FileInfo),
            ("hash", HashInfo),
            ("deduplication", DeduplicationInfo),
            ("processing_provenance", ProcessingProvenance),
            ("metadata", Metadata),
            ("content", ContentProjection),
            ("status", ProcessStatus),
        )
        for name, expected in typed_fields:
            if not isinstance(getattr(self, name), expected):
                raise TypeError(f"{name} must be {expected.__name__}")
        if self.raw_extraction is not None and not isinstance(
            self.raw_extraction, RawExtraction
        ):
            raise TypeError("raw_extraction must be RawExtraction or null")
        if any(not isinstance(item, ErrorInfo) for item in self.errors):
            raise TypeError("errors must contain ErrorInfo values")
        if self.deduplication.duplicate_of == self.resource_id:
            raise ValueError("duplicate_of cannot reference the current resource")
        if self.processing_provenance.extraction_reused:
            if self.raw_extraction is None:
                raise ValueError(
                    "reused extraction requires a Raw Extraction payload"
                )
            reused_id = self.processing_provenance.reused_from_resource_id
            if self.raw_extraction.source.resource_id != reused_id:
                raise ValueError(
                    "raw_extraction.source.resource_id must identify the resource "
                    "that supplied reused extraction"
                )
        elif (
            self.raw_extraction is not None
            and self.raw_extraction.source.resource_id != self.resource_id
        ):
            raise ValueError(
                "raw_extraction.source.resource_id must equal resource_id "
                "when extraction is not reused"
            )
        if self.raw_extraction is None and self.content.units:
            raise ValueError("content units require a Raw Extraction")
        document_ids = (
            {document.document_id for document in self.raw_extraction.documents}
            if self.raw_extraction is not None
            else set()
        )
        for unit in self.content.units:
            if (
                unit.source_document_id is not None
                and unit.source_document_id not in document_ids
            ):
                raise ValueError(
                    f"content unit {unit.content_id!r} references an unknown document"
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "resource_id": self.resource_id,
            "source": self.source.to_dict(),
            "file": self.file.to_dict(),
            "hash": self.hash.to_dict(),
            "deduplication": self.deduplication.to_dict(),
            "processing_provenance": self.processing_provenance.to_dict(),
            "metadata": self.metadata.to_dict(),
            "raw_extraction": (
                self.raw_extraction.to_dict()
                if self.raw_extraction is not None
                else None
            ),
            "content": self.content.to_dict(),
            "status": self.status.to_dict(),
            "errors": [item.to_dict() for item in self.errors],
        }

    @classmethod
    def from_dict(cls, value: Any) -> "ProcessedResource":
        data = _object(value, "ProcessedResource")
        raw_extraction_value = _required(data, "raw_extraction")
        return cls(
            schema_version=_required(data, "schema_version"),
            resource_id=_required(data, "resource_id"),
            source=SourceInfo.from_dict(_required(data, "source")),
            file=FileInfo.from_dict(_required(data, "file")),
            hash=HashInfo.from_dict(_required(data, "hash")),
            deduplication=DeduplicationInfo.from_dict(
                _required(data, "deduplication")
            ),
            processing_provenance=ProcessingProvenance.from_dict(
                _required(data, "processing_provenance")
            ),
            metadata=Metadata.from_dict(_required(data, "metadata")),
            raw_extraction=(
                RawExtraction.from_dict(raw_extraction_value)
                if raw_extraction_value is not None
                else None
            ),
            content=ContentProjection.from_dict(_required(data, "content")),
            status=ProcessStatus.from_dict(_required(data, "status")),
            errors=[
                ErrorInfo.from_dict(item)
                for item in _required(data, "errors")
            ],
        )

    @classmethod
    def from_json(cls, value: str | bytes | bytearray) -> "ProcessedResource":
        try:
            data = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as exc:
            raise ValueError("ProcessedResource JSON is invalid") from exc
        return cls.from_dict(data)

    def to_json(self, *, indent: int | None = None) -> str:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            allow_nan=False,
            indent=indent,
        )
