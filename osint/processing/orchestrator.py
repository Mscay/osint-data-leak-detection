"""Sequential batch processing using the existing P13-P17 contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import stat
from typing import Callable
from uuid import uuid4

from osint.processing.content_extractor import ContentExtractionPolicy, extract_content
from osint.processing.deduplication import deduplicate_resources
from osint.processing.hashing import HashingError, hash_file_sha256
from osint.processing.metadata_extractor import extract_metadata
from osint.processing.models import (
    CollectionInput, ContentProjection, DeduplicationInfo, ErrorInfo, FileInfo,
    HashInfo, Metadata, ProcessedResource, ProcessingProvenance, ProcessStatus,
    SourceInfo,
)
from osint.processing.normalization import TEXT_NFC_LF_V1, normalize_projection
from osint.processing.parsers import (
    CSVParser, DOCXParser, HTMLParser, JSONParser, PDFParser, ParserError,
    ParserRegistry, TXTParser, XLSXParser,
)
from osint.processing.persistence import write_manifest, write_resource
from osint.progress import emitter_for


@dataclass(frozen=True)
class ProcessingPolicy:
    content: ContentExtractionPolicy = field(default_factory=ContentExtractionPolicy)

    def __post_init__(self) -> None:
        if not isinstance(self.content, ContentExtractionPolicy):
            raise TypeError("content must be a ContentExtractionPolicy")


@dataclass
class ProcessingBatchResult:
    batch_id: str
    status: str
    total_resources: int
    succeeded: int
    partial: int
    failed: int
    skipped: int
    duplicate_count: int
    resources: list[ProcessedResource]
    errors: list[ErrorInfo]
    created_at: str
    completed_at: str
    persisted_resource_ids: list[str]
    manifest_path: str | None = None

    def manifest(self, policy: ProcessingPolicy) -> dict:
        return {
            "batch_id": self.batch_id, "created_at": self.created_at,
            "completed_at": self.completed_at, "status": self.status,
            "resource_ids": [resource.resource_id for resource in self.resources],
            "persisted_resource_ids": list(self.persisted_resource_ids),
            "total_resources": self.total_resources, "succeeded": self.succeeded,
            "partial": self.partial, "failed": self.failed, "skipped": self.skipped,
            "duplicate_count": self.duplicate_count,
            "errors": [error.to_dict() for error in self.errors],
            "content_policy": {"name": policy.content.name, "version": policy.content.version},
            "normalization_policy": {"name": TEXT_NFC_LF_V1.name, "version": TEXT_NFC_LF_V1.version},
        }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _error(
    code: str, message: str, stage: str, *, recoverable: bool,
    resource_id: str | None = None,
) -> ErrorInfo:
    return ErrorInfo(
        error_code=code, message=message, stage=stage, severity="error",
        recoverable=recoverable, locator={"resource_id": resource_id} if resource_id else None,
    )


def _registry(base_dir: Path) -> ParserRegistry:
    registry = ParserRegistry()
    for parser_type in (HTMLParser, PDFParser, DOCXParser, XLSXParser, CSVParser, JSONParser, TXTParser):
        registry.register(parser_type(base_dir=base_dir))
    return registry


def _empty_resource(collection: CollectionInput | None, resource_id: str) -> ProcessedResource:
    def value(name: str):
        return getattr(collection, name) if collection is not None else None

    return ProcessedResource(
        schema_version="1.0", resource_id=resource_id,
        source=SourceInfo(value("source_url"), value("final_url"), value("discovery_input"),
                          value("discovered_from"), value("discovery_method"), None, value("collected_at")),
        file=FileInfo(value("file_name"), value("storage_path"), value("resource_type"),
                      value("content_type"), value("file_size"), value("http_status")),
        hash=HashInfo(None, None), deduplication=DeduplicationInfo("skipped", None, None),
        processing_provenance=ProcessingProvenance(False, None), metadata=Metadata(),
        raw_extraction=None, content=ContentProjection(),
        status=ProcessStatus("failed", "skipped", _now(), None), errors=[],
    )


def _signature(path: Path, root: Path) -> tuple[Path, int, int, int, int]:
    resolved = path.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise HashingError("HASH_OUTSIDE_STORAGE_ROOT", "File is outside storage_dir") from exc
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode):
        raise HashingError("HASH_NOT_REGULAR_FILE", "Path is not a regular file")
    return resolved, info.st_size, info.st_mtime_ns, info.st_dev, info.st_ino


def _process(
    item: object, resource_id: str, *, root: Path, base: Path,
    registry: ParserRegistry, policy: ProcessingPolicy,
) -> ProcessedResource:
    try:
        if not isinstance(item, CollectionInput):
            raise TypeError("input must be a CollectionInput")
        collection = CollectionInput.from_dict(item.to_dict())
    except (TypeError, ValueError, AttributeError) as exc:
        result = _empty_resource(None, resource_id)
        result.errors.append(_error("PROCESSING_INVALID_INPUT", str(exc), "intake", recoverable=False))
        result.status.completed_at = _now()
        return result

    result = _empty_resource(collection, resource_id)
    raw = None
    incomplete = False
    if not collection.eligible_for_processing or collection.storage_path_status != "accessible":
        result.status.processing = "skipped"
        reason = "; ".join(collection.ineligibility_reasons or collection.validation_errors)
        result.errors.append(_error("PROCESSING_INELIGIBLE", reason or "Resource is not eligible", "intake", recoverable=False))
    else:
        assert collection.storage_path is not None
        path = Path(collection.storage_path)
        if not path.is_absolute():
            path = base / path
        try:
            before = _signature(path, root)
            result.hash = hash_file_sha256(path, storage_dir=root, base_dir=base)
            if _signature(path, root) != before:
                raise HashingError("HASH_FILE_CHANGED", "File changed after hashing")
        except HashingError as exc:
            result.hash = HashInfo(None, None)
            result.errors.append(_error(
                exc.code, str(exc), "hash",
                recoverable=exc.code in {
                    "HASH_FILE_NOT_FOUND", "HASH_ACCESS_DENIED",
                    "HASH_READ_FAILED", "HASH_FILE_CHANGED",
                },
            ))
        except OSError as exc:
            result.hash = HashInfo(None, None)
            if isinstance(exc, FileNotFoundError):
                code = "HASH_FILE_NOT_FOUND"
            elif isinstance(exc, PermissionError):
                code = "HASH_ACCESS_DENIED"
            else:
                code = "HASH_READ_FAILED"
            result.errors.append(_error(code, str(exc), "hash", recoverable=True))
        except (ValueError, RuntimeError) as exc:
            result.hash = HashInfo(None, None)
            result.errors.append(_error("HASH_INVALID_PATH", str(exc), "hash", recoverable=False))
        else:
            selection = registry.select(collection)
            if not selection.selected or selection.parser is None:
                result.status.extraction = "unsupported"
                result.errors.append(_error("PARSER_UNSUPPORTED", selection.reason, "parse", recoverable=False))
            else:
                try:
                    raw = selection.parser.parse(collection, resource_id=resource_id)
                    result.raw_extraction = raw
                    result.status.extraction = raw.extraction_status
                except (ParserError, OSError) as exc:
                    result.status.extraction = "failed"
                    result.errors.append(_error("PARSER_ERROR", str(exc), "parse", recoverable=isinstance(exc, OSError)))
                try:
                    changed = _signature(path, root) != before
                except (OSError, HashingError, ValueError, RuntimeError):
                    changed = True
                if changed:
                    result.hash = HashInfo(None, None)
                    result.errors.append(_error("PROCESSING_FILE_CHANGED", "File changed during processing", "parse", recoverable=True))
                    incomplete = True

    try:
        metadata = extract_metadata(collection, raw, existing=result.metadata)
    except (TypeError, ValueError) as exc:
        result.errors.append(_error("METADATA_EXTRACTION_ERROR", str(exc), "metadata", recoverable=False))
        incomplete = True
    else:
        result.metadata = metadata.metadata
        result.errors.extend(metadata.errors)
        incomplete = incomplete or bool(metadata.errors)
    if raw is not None:
        try:
            extracted = extract_content(raw, policy=policy.content)
        except (TypeError, ValueError) as exc:
            result.errors.extend(raw.errors)
            result.errors.append(_error("CONTENT_EXTRACTION_ERROR", str(exc), "content", recoverable=False))
            incomplete = True
        else:
            result.content = extracted.projection
            result.errors.extend(extracted.errors)
            incomplete = incomplete or extracted.status != "success"
            ids = [unit.content_id for unit in result.content.units if unit.kind == "text"]
            if ids:
                try:
                    normalized = normalize_projection(
                        result.content, content_ids=ids, policy=TEXT_NFC_LF_V1,
                    )
                except (TypeError, ValueError) as exc:
                    result.errors.append(_error("NORMALIZATION_ERROR", str(exc), "normalize", recoverable=False))
                    incomplete = True
                else:
                    result.content = normalized.projection

        if raw.extraction_status == "success":
            result.status.processing = "partial" if incomplete else "success"
        elif result.content.units:
            result.status.processing = "partial"
        else:
            result.status.processing = "failed"
    result.status.completed_at = _now()
    return ProcessedResource.from_dict(result.to_dict())


def process_batch(
    collection_inputs: list[CollectionInput], *, storage_dir: str | Path,
    output_dir: str | Path, policy: ProcessingPolicy | None = None,
    base_dir: str | Path | None = None,
    on_progress: Callable[[dict], None] | None = None,
) -> ProcessingBatchResult:
    if not isinstance(collection_inputs, list):
        raise TypeError("collection_inputs must be a list")
    if policy is None:
        policy = ProcessingPolicy()
    if not isinstance(policy, ProcessingPolicy):
        raise TypeError("policy must be a ProcessingPolicy")
    base = Path.cwd() if base_dir is None else Path(base_dir)
    if not base.is_absolute() or not base.is_dir():
        raise ValueError("base_dir must be an absolute existing directory")
    base = base.resolve(strict=True)
    root = Path(storage_dir)
    if not root.is_absolute():
        root = base / root
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("storage_dir must be an existing directory")
    output = Path(output_dir)
    if not output.is_absolute():
        output = base / output
    created_at = _now()
    batch_id = str(uuid4())
    registry = _registry(base)
    resources: list[ProcessedResource] = []
    resource_ids: set[str] = set()
    emit = emitter_for(on_progress)  # P55
    failed = 0
    for number, item in enumerate(collection_inputs):
        if emit is not None:
            emit.emit("process", done=number, total=len(collection_inputs), errors=failed)
        resource_id = str(uuid4())
        while resource_id in resource_ids:
            resource_id = str(uuid4())
        resource_ids.add(resource_id)
        processed = _process(
            item, resource_id, root=root, base=base, registry=registry, policy=policy,
        )
        if processed.status.processing == "failed":
            failed += 1
        resources.append(processed)
    dedup_results = deduplicate_resources(resources)
    for resource, dedup in zip(resources, dedup_results):
        resource.deduplication = dedup.deduplication
        if dedup.error is not None:
            resource.errors.append(dedup.error)
            if resource.status.processing == "success":
                resource.status.processing = "partial"

    errors: list[ErrorInfo] = []
    persisted: list[str] = []
    for resource in resources:
        try:
            write_resource(output, resource)
        except OSError as exc:
            error = _error("PERSISTENCE_RESOURCE_FAILED", str(exc), "persistence",
                           recoverable=not isinstance(exc, (FileExistsError, NotADirectoryError, IsADirectoryError)),
                           resource_id=resource.resource_id)
            errors.append(error)
            resource.errors.append(error)
            if resource.status.processing == "success":
                resource.status.processing = "partial"
        else:
            persisted.append(resource.resource_id)

    counts = {status: sum(r.status.processing == status for r in resources)
              for status in ("success", "partial", "failed", "skipped")}
    if errors:
        status = "partial" if persisted else "failed"
    elif not resources or counts["success"] == len(resources):
        status = "success"
    elif counts["skipped"] == len(resources):
        status = "skipped"
    elif counts["failed"] == len(resources):
        status = "failed"
    else:
        status = "partial"
    result = ProcessingBatchResult(
        batch_id=batch_id, status=status, total_resources=len(resources),
        succeeded=counts["success"], partial=counts["partial"], failed=counts["failed"],
        skipped=counts["skipped"],
        duplicate_count=sum(r.deduplication.is_duplicate is True for r in resources),
        resources=resources, errors=errors, created_at=created_at, completed_at=_now(),
        persisted_resource_ids=persisted,
    )
    try:
        manifest_path = write_manifest(output, batch_id, result.manifest(policy))
    except OSError as exc:
        result.errors.append(_error(
            "PERSISTENCE_MANIFEST_FAILED", str(exc), "persistence",
            recoverable=not isinstance(exc, (FileExistsError, NotADirectoryError, IsADirectoryError)),
        ))
        result.status = "partial" if persisted else "failed"
    else:
        result.manifest_path = str(manifest_path)
    return result


def process_one(
    collection_input: CollectionInput, *, storage_dir: str | Path,
    output_dir: str | Path, policy: ProcessingPolicy | None = None,
    base_dir: str | Path | None = None,
) -> ProcessingBatchResult:
    return process_batch(
        [collection_input], storage_dir=storage_dir, output_dir=output_dir,
        policy=policy, base_dir=base_dir,
    )
