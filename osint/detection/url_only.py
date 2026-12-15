"""P30c – Quét theo URL và tên tệp cho tài nguyên đã khám phá nhưng Collection không tải nội dung.

Collection bỏ qua (``collection_status = skipped``) các tệp có loại nội dung chưa hỗ trợ
(``application/octet-stream``, ``zip``...), ví dụ ``.env``, ``id_rsa``, ``.bak``, ``.git/config``. Chính
những tệp này thường là dấu hiệu lộ lọt. Module này dựng ``DetectionInput`` **không có nội dung** từ bản ghi
Collection để các Rule theo URL/tên tệp vẫn được áp dụng.

Quy ước:
- ``coverage = not_scanned`` và ``reasons = ("content_not_collected",)``: kết quả "không khớp" chỉ có nghĩa là
  tên/đường dẫn không khớp, KHÔNG có nghĩa tệp sạch. Engine báo ``fully_scanned = False``.
- Rule theo nội dung nhận kết quả ``incomplete`` (P26/P29 giữ nguyên), không bị coi là "sạch".
- Không đọc file, không dùng mạng, không đổi P25–P30. ``UrlOnlyEngine`` là lớp con của ``DetectionEngine``.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any
from urllib.parse import unquote, urlsplit

from .detection_engine import ENGINE_ERROR, DetectionEngine, ResourceOutcome
from .detection_input import COVERAGE_NOT_SCANNED, DetectionInput
from .detection_result import build_detection_results, build_error_result
from .regex_matching import match_plan
from .rule_evaluator import plan_scan
from .validators import validate_results

REASON_CONTENT_NOT_COLLECTED = "content_not_collected"
STATUS_SKIPPED = "skipped"


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def is_url_only_candidate(data: Any) -> bool:
    """Bản ghi Collection ``skipped`` và có URL: quét được theo URL/tên tệp."""
    if not isinstance(data, Mapping):
        return False
    if data.get("collection_status") != STATUS_SKIPPED:
        return False
    return _text(data.get("final_url")) is not None or _text(data.get("source_url")) is not None


def _file_name(data: Mapping[str, Any], url: str | None) -> str | None:
    name = _text(data.get("file_name"))
    if name is not None:
        return name
    if url is None:
        return None
    last = unquote(urlsplit(url).path).rsplit("/", 1)[-1]
    return last or None


def build_url_only_input(data: Mapping[str, Any], resource_id: str) -> DetectionInput:
    """Dựng ``DetectionInput`` không nội dung từ một bản ghi Collection (không sửa ``data``)."""
    if not isinstance(data, Mapping):
        raise TypeError("data must be a mapping")
    if not isinstance(resource_id, str) or not resource_id:
        raise ValueError("resource_id must be a non-empty string")
    source_url = _text(data.get("source_url"))
    final_url = _text(data.get("final_url"))
    base_url = final_url if final_url is not None else source_url
    content_type = _text(data.get("content_type"))
    mime = content_type.split(";", 1)[0].strip().lower() if content_type else None
    empty: Mapping[str, Any] = MappingProxyType({})
    return DetectionInput(
        resource_id=resource_id,
        source_url=source_url,
        final_url=final_url,
        base_url=base_url,
        local_file_name=_file_name(data, base_url),
        file_type=None,
        mime_type=mime or None,
        content_hash=None,
        coverage=COVERAGE_NOT_SCANNED,
        reasons=(REASON_CONTENT_NOT_COLLECTED,),
        units=(),
        metadata=MappingProxyType({"http": empty, "document": empty, "normalized": empty}),
    )


class UrlOnlyEngine(DetectionEngine):
    """``DetectionEngine`` có thêm ``scan_url_only`` (cùng bộ Rule, bộ đếm và ``summary()``)."""

    def scan_url_only(self, detection_input: DetectionInput) -> ResourceOutcome:
        if not isinstance(detection_input, DetectionInput):
            raise TypeError("detection_input must be a DetectionInput")
        started = self._timer()
        error_type: str | None = None
        try:
            plan = plan_scan(detection_input, self._rules)
            validation = validate_results(match_plan(plan, self._rules, self._limits), self._rules, self._registry)
            results = build_detection_results(
                detection_input,
                plan,
                validation,
                self._rules,
                policy=self._policy,
                content_ids={},
                clock=self._clock,
                id_factory=self._id_factory,
            )
        except Exception as exc:  # noqa: BLE001 - cô lập lỗi từng tài nguyên, như P30
            error_type = type(exc).__name__
            results = tuple(
                build_error_result(
                    rule, detection_input, ENGINE_ERROR, clock=self._clock, id_factory=self._id_factory
                )
                for rule in self._rules
            )
        outcome = ResourceOutcome(
            resource_id=detection_input.resource_id,
            results=results,
            coverage=detection_input.coverage,
            coverage_reasons=detection_input.reasons,
            error_type=error_type,
        )
        self._record(outcome)
        self._elapsed += max(0.0, self._timer() - started)
        return outcome
