"""P25 – Detection Input Adapter: tạo ``DetectionInput`` (view chỉ đọc) từ ``ProcessedResource``.

Chỉ chuyển dữ liệu; không áp Rule, không chạy regex, không chuẩn hóa NFC (việc của Evaluator,
P26), không cắt bớt nội dung. ``DetectionInput`` không chứa binary, ``file_path`` hay
``raw_extraction``. Mỗi đầu vào mang ``coverage`` để Engine và báo cáo phân biệt "quét xong,
sạch" với "chưa quét được".
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping

from ..processing.models import ProcessedResource

COVERAGE_COMPLETE = "complete"
COVERAGE_PARTIAL = "partial"
COVERAGE_NOT_SCANNED = "not_scanned"

REASON_NO_CONTENT_UNITS = "no_content_units"

SCANNABLE_UNIT_KINDS = ("text", "table", "structured_data")
METADATA_ROOTS = ("http", "document", "normalized")

_PROCESSING_SUCCESS = "success"
_EXTRACTION_SUCCESS = "success"
_SEVERITY_ERROR = "error"


@dataclass(frozen=True)
class DetectionUnit:
    """Một đoạn nội dung (text, table hoặc structured_data) kèm vị trí trong tài liệu gốc."""

    index: int
    kind: str
    text: str | None
    data: Any
    locator: Mapping[str, Any] | None
    source_document_id: str | None


@dataclass(frozen=True)
class DetectionInput:
    """Phiếu tóm tắt một tài nguyên cho Evaluator (bất biến)."""

    resource_id: str
    source_url: str | None
    final_url: str | None
    base_url: str | None
    local_file_name: str | None
    file_type: str | None
    mime_type: str | None
    content_hash: str | None
    coverage: str
    reasons: tuple[str, ...]
    units: tuple[DetectionUnit, ...]
    metadata: Mapping[str, Mapping[str, Any]]


def _is_limit_code(code: str) -> bool:
    return "LIMIT" in code.upper()


def _coverage(resource: ProcessedResource, unit_count: int) -> tuple[str, tuple[str, ...]]:
    processing = resource.status.processing
    extraction = resource.status.extraction
    reasons: list[str] = []
    if processing != _PROCESSING_SUCCESS:
        reasons.append(f"processing:{processing}")
    if extraction != _EXTRACTION_SUCCESS:
        reasons.append(f"extraction:{extraction}")
    flagged_errors = False
    for error in resource.errors:
        code = error.error_code
        if error.severity == _SEVERITY_ERROR or _is_limit_code(code):
            flagged_errors = True
            reasons.append(f"error:{code}")
    if unit_count == 0:
        reasons.append(REASON_NO_CONTENT_UNITS)

    ordered = tuple(dict.fromkeys(reasons))
    if unit_count == 0:
        return COVERAGE_NOT_SCANNED, ordered
    if processing == _PROCESSING_SUCCESS and extraction == _EXTRACTION_SUCCESS and not flagged_errors:
        return COVERAGE_COMPLETE, ordered
    return COVERAGE_PARTIAL, ordered


def build_detection_input(resource: ProcessedResource) -> DetectionInput:
    """Tạo ``DetectionInput`` từ ``ProcessedResource``; không sửa ``resource``.

    ``coverage``: ``complete`` (xử lý thành công, có unit, không lỗi mức ``error`` hay lỗi giới hạn),
    ``partial`` (có unit nhưng xử lý chưa trọn vẹn), ``not_scanned`` (không có unit nào để quét nội dung).
    Rule theo URL và tên file vẫn dùng được ở mọi mức.
    """
    if not isinstance(resource, ProcessedResource):
        raise TypeError("resource must be a ProcessedResource")

    units = tuple(
        DetectionUnit(
            index=position,
            kind=unit.kind,
            text=unit.text,
            data=copy.deepcopy(unit.data),
            locator=MappingProxyType(copy.deepcopy(unit.locator)) if unit.locator is not None else None,
            source_document_id=unit.source_document_id,
        )
        for position, unit in enumerate(resource.content.units)
        if unit.kind in SCANNABLE_UNIT_KINDS
    )
    coverage, reasons = _coverage(resource, len(units))

    hash_info = resource.hash
    content_hash = (
        f"{hash_info.algorithm}:{hash_info.value}"
        if hash_info.algorithm is not None and hash_info.value is not None
        else None
    )
    metadata = MappingProxyType(
        {
            "http": MappingProxyType(copy.deepcopy(resource.metadata.http)),
            "document": MappingProxyType(copy.deepcopy(resource.metadata.document)),
            "normalized": MappingProxyType(copy.deepcopy(resource.metadata.normalized)),
        }
    )
    source_url = resource.source.source_url
    final_url = resource.source.final_url
    return DetectionInput(
        resource_id=resource.resource_id,
        source_url=source_url,
        final_url=final_url,
        base_url=final_url if final_url is not None else source_url,
        local_file_name=resource.file.file_name,
        file_type=resource.file.file_type,
        mime_type=resource.file.mime_type,
        content_hash=content_hash,
        coverage=coverage,
        reasons=reasons,
        units=units,
        metadata=metadata,
    )


def resolve_metadata_field(detection_input: DetectionInput, path: str) -> tuple[str, ...]:
    """Lấy giá trị chuỗi tại ``path`` (ví dụ ``document.pdf.author``) trong metadata.

    Trả tuple rỗng nếu vắng, rỗng hoặc không phải chuỗi (danh sách chuỗi cho từng phần tử không
    rỗng). Ném ``ValueError`` nếu ``path`` sai cú pháp (phải bắt đầu bằng http, document
    hoặc normalized; không có đoạn rỗng).
    """
    if not isinstance(path, str):
        raise TypeError("path must be a string")
    segments = path.split(".")
    if segments[0] not in METADATA_ROOTS or any(not segment for segment in segments):
        raise ValueError(f"invalid metadata path: {path!r}")
    current: Any = detection_input.metadata
    for segment in segments:
        if not isinstance(current, Mapping) or segment not in current:
            return ()
        current = current[segment]
    if isinstance(current, str):
        return (current,) if current else ()
    if isinstance(current, list):
        return tuple(item for item in current if isinstance(item, str) and item)
    return ()
