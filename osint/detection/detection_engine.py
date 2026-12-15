"""P30 – Detection Engine: điều phối chuỗi phát hiện P25–P29 cho nhiều tài nguyên.

Engine nhận ``ProcessedResource`` đã có (không đọc/ghi file, không mạng) và trả về, với mỗi tài
nguyên, các ``DetectionResult`` của P29 cho mọi Rule của Engine. Lỗi ở một tài nguyên không làm
dừng cả lô; ``summary()`` tổng hợp và nói rõ khi chưa thể coi là đã quét đầy đủ.

Quy ước (thiết kế P30 đã duyệt):
- Ngoại lệ thường (``Exception``) ở bất kỳ bước nào của một tài nguyên → mọi Rule của Engine nhận kết quả
  ``error`` (mã ``engine_error``); chỉ ghi **tên kiểu** ngoại lệ, không ghi thông điệp (có thể chứa giá trị
  nhạy cảm). ``KeyboardInterrupt``/``SystemExit`` không bị bắt.
- Tài nguyên trùng nội dung vẫn được quét; ``fingerprint`` (P29) giúp Analyzer gộp sau.
- Chính sách validator lỗi giữ như P28 (khớp được giữ, gắn ``unvalidated``); Engine chỉ báo cáo.
- Engine không an toàn khi dùng đồng thời từ nhiều luồng (có bộ đếm cho ``summary()``).
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from ..processing.models import ProcessedResource
from .detection_input import (
    COVERAGE_COMPLETE,
    COVERAGE_NOT_SCANNED,
    COVERAGE_PARTIAL,
    DetectionInput,
    build_detection_input,
)
from .detection_result import (
    DEFAULT_POLICY,
    RESULT_STATUSES,
    STATUS_ERROR,
    STATUS_INCOMPLETE,
    DetectionResult,
    EvidencePolicy,
    build_detection_results,
    build_error_result,
)
from .regex_matching import MatchLimits, match_plan
from .rule_evaluator import plan_scan
from .rule_manager import prepare_rules
from .validators import VALIDATION_UNVALIDATED, ValidatorRegistry, unknown_validator_names, validate_results

ENGINE_ERROR = "engine_error"
REASON_INPUT_BUILD_FAILED = "input_build_failed"
_UNKNOWN_RESOURCE_ID = "unknown-resource"
_COVERAGE_VALUES = (COVERAGE_COMPLETE, COVERAGE_PARTIAL, COVERAGE_NOT_SCANNED)

Clock = Callable[[], datetime]
IdFactory = Callable[[], str]
Timer = Callable[[], float]


def _default_clock() -> datetime:
    return datetime.now(timezone.utc)


def _default_id() -> str:
    return str(uuid.uuid4())


@dataclass(frozen=True)
class ResourceOutcome:
    """Kết quả quét một tài nguyên. ``error_type`` chỉ có khi chuỗi phát hiện bị lỗi cho tài nguyên này."""

    resource_id: str
    results: tuple[DetectionResult, ...]
    coverage: str
    coverage_reasons: tuple[str, ...]
    error_type: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "results": [result.to_dict() for result in self.results],
            "coverage": self.coverage,
            "coverage_reasons": list(self.coverage_reasons),
            "error_type": self.error_type,
        }


@dataclass(frozen=True)
class DetectionRunSummary:
    """Tổng hợp một lần quét; không chứa giá trị khớp.

    ``fully_scanned`` chỉ nói rằng việc quét đã đầy đủ (không phải "không có phát hiện"): nó là ``False``
    nếu còn kết quả ``incomplete``/``error``, tài nguyên lỗi, hoặc nội dung chỉ được quét một phần/chưa quét.
    """

    rules_total: int
    selection_skipped: int | None
    resources_scanned: int
    resources_failed: int
    results_total: int
    status_counts: Mapping[str, int]
    coverage_counts: Mapping[str, int]
    skip_reason_counts: Mapping[str, int]
    unvalidated_matches: int
    rejected_matches: int
    unknown_validators: tuple[str, ...]
    elapsed_seconds: float
    fully_scanned: bool
    fully_scanned_blockers: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rules_total": self.rules_total,
            "selection_skipped": self.selection_skipped,
            "resources_scanned": self.resources_scanned,
            "resources_failed": self.resources_failed,
            "results_total": self.results_total,
            "status_counts": dict(self.status_counts),
            "coverage_counts": dict(self.coverage_counts),
            "skip_reason_counts": dict(self.skip_reason_counts),
            "unvalidated_matches": self.unvalidated_matches,
            "rejected_matches": self.rejected_matches,
            "unknown_validators": list(self.unknown_validators),
            "elapsed_seconds": self.elapsed_seconds,
            "fully_scanned": self.fully_scanned,
            "fully_scanned_blockers": list(self.fully_scanned_blockers),
        }


def _placeholder_input(resource_id: str) -> DetectionInput:
    """Phiếu tối thiểu chỉ mang định danh, dùng khi không dựng được ``DetectionInput`` thật."""
    empty: Mapping[str, Any] = MappingProxyType({})
    return DetectionInput(
        resource_id=resource_id,
        source_url=None,
        final_url=None,
        base_url=None,
        local_file_name=None,
        file_type=None,
        mime_type=None,
        content_hash=None,
        coverage=COVERAGE_NOT_SCANNED,
        reasons=(REASON_INPUT_BUILD_FAILED,),
        units=(),
        metadata=MappingProxyType({"http": empty, "document": empty, "normalized": empty}),
    )


def _content_ids(resource: ProcessedResource) -> dict[int, str]:
    """Ánh xạ vị trí đơn vị nội dung (khớp ``DetectionUnit.index``) sang ``content_id``."""
    out: dict[int, str] = {}
    for position, unit in enumerate(resource.content.units):
        content_id = getattr(unit, "content_id", None)
        if isinstance(content_id, str) and content_id:
            out[position] = content_id
    return out


class DetectionEngine:
    """Chạy chuỗi P25 → P29 cho từng tài nguyên với một bộ Rule cố định."""

    def __init__(
        self,
        rules: Sequence[Any],
        *,
        registry: ValidatorRegistry | None = None,
        limits: MatchLimits | None = None,
        policy: EvidencePolicy | None = None,
        clock: Clock = _default_clock,
        id_factory: IdFactory = _default_id,
        timer: Timer = time.monotonic,
        selection_skipped: int | None = None,
    ) -> None:
        if isinstance(rules, (str, bytes)) or not isinstance(rules, (list, tuple)):
            raise TypeError("rules must be a list or tuple of rules")
        if not rules:
            raise ValueError("rules must not be empty")
        seen: set[str] = set()
        for rule in rules:
            rule_id = getattr(rule, "rule_id", None)
            if not isinstance(rule_id, str) or not rule_id:
                raise TypeError("every rule must have a non-empty rule_id")
            if rule_id in seen:
                raise ValueError(f"duplicate rule_id: {rule_id}")
            seen.add(rule_id)
        if registry is not None and not isinstance(registry, ValidatorRegistry):
            raise TypeError("registry must be a ValidatorRegistry")
        if limits is not None and not isinstance(limits, MatchLimits):
            raise TypeError("limits must be a MatchLimits")
        if policy is not None and not isinstance(policy, EvidencePolicy):
            raise TypeError("policy must be an EvidencePolicy")
        if selection_skipped is not None and (
            isinstance(selection_skipped, bool) or not isinstance(selection_skipped, int) or selection_skipped < 0
        ):
            raise ValueError("selection_skipped must be a non-negative integer or None")
        self._rules = tuple(rules)
        self._registry = registry if registry is not None else ValidatorRegistry()
        self._limits = limits if limits is not None else MatchLimits()
        self._policy = policy if policy is not None else DEFAULT_POLICY
        self._clock = clock
        self._id_factory = id_factory
        self._timer = timer
        self._selection_skipped = selection_skipped
        self._unknown_validators = unknown_validator_names(self._rules, self._registry)
        self._reset_counters()

    @classmethod
    def from_target(
        cls,
        target: str,
        focus_lines: str | Iterable[str] | None = None,
        *,
        org_domain: str | None = None,
        root: Any = None,
        sources: Iterable[str] | None = None,
        **engine_options: Any,
    ) -> "DetectionEngine":
        """Chọn Rule bằng ``prepare_rules`` (P24) rồi tạo Engine; lỗi chọn Rule được giữ nguyên."""
        selection = prepare_rules(target, focus_lines, org_domain=org_domain, root=root, sources=sources)
        return cls(
            [item.rule for item in selection.rules],
            selection_skipped=len(selection.skipped),
            **engine_options,
        )

    @property
    def rules(self) -> tuple[Any, ...]:
        return self._rules

    def _reset_counters(self) -> None:
        self._resources_scanned = 0
        self._resources_failed = 0
        self._results_total = 0
        self._status_counts = {status: 0 for status in RESULT_STATUSES}
        self._coverage_counts = {value: 0 for value in _COVERAGE_VALUES}
        self._skip_reasons: dict[str, int] = {}
        self._unvalidated = 0
        self._rejected = 0
        self._elapsed = 0.0

    # ------------------------------------------------------------------ quét

    def scan_resource(self, resource: ProcessedResource) -> ResourceOutcome:
        """Quét một tài nguyên; ``TypeError`` nếu không phải ``ProcessedResource``. Lỗi khác được cô lập."""
        if not isinstance(resource, ProcessedResource):
            raise TypeError("resource must be a ProcessedResource")
        started = self._timer()
        error_type: str | None = None
        detection_input: DetectionInput | None = None
        try:
            detection_input = build_detection_input(resource)
            plan = plan_scan(detection_input, self._rules)
            validation = validate_results(match_plan(plan, self._rules, self._limits), self._rules, self._registry)
            results = build_detection_results(
                detection_input,
                plan,
                validation,
                self._rules,
                policy=self._policy,
                content_ids=_content_ids(resource),
                clock=self._clock,
                id_factory=self._id_factory,
            )
        except Exception as exc:  # noqa: BLE001 - cô lập lỗi từng tài nguyên (thiết kế P30 D3)
            error_type = type(exc).__name__
            if detection_input is None:
                resource_id = getattr(resource, "resource_id", None)
                detection_input = _placeholder_input(
                    resource_id if isinstance(resource_id, str) and resource_id else _UNKNOWN_RESOURCE_ID
                )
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

    def scan(self, resources: Iterable[ProcessedResource]) -> Iterator[ResourceOutcome]:
        """Quét lần lượt (sinh từng kết quả để không giữ cả lô trong bộ nhớ)."""
        if isinstance(resources, (str, bytes)):
            raise TypeError("resources must be an iterable of ProcessedResource")
        for resource in resources:
            yield self.scan_resource(resource)

    # ------------------------------------------------------------------ tổng hợp

    def _record(self, outcome: ResourceOutcome) -> None:
        self._resources_scanned += 1
        if outcome.error_type is not None:
            self._resources_failed += 1
        self._coverage_counts[outcome.coverage] += 1
        for result in outcome.results:
            self._results_total += 1
            self._status_counts[result.status] += 1
            if result.skip_reason is not None:
                self._skip_reasons[result.skip_reason] = self._skip_reasons.get(result.skip_reason, 0) + 1
            if result.scan is not None:
                self._rejected += result.scan.rejected_count
            for evidence in result.evidence:
                if evidence.validation == VALIDATION_UNVALIDATED:
                    self._unvalidated += 1

    def summary(self) -> DetectionRunSummary:
        """Tổng hợp tích lũy từ lúc tạo Engine (không chứa giá trị khớp)."""
        blockers: list[str] = []
        if self._resources_failed:
            blockers.append(f"resources_failed:{self._resources_failed}")
        if self._status_counts[STATUS_INCOMPLETE]:
            blockers.append(f"incomplete_results:{self._status_counts[STATUS_INCOMPLETE]}")
        if self._status_counts[STATUS_ERROR]:
            blockers.append(f"error_results:{self._status_counts[STATUS_ERROR]}")
        for value in (COVERAGE_PARTIAL, COVERAGE_NOT_SCANNED):
            if self._coverage_counts[value]:
                blockers.append(f"coverage_{value}:{self._coverage_counts[value]}")
        if self._resources_scanned == 0:
            blockers.append("no_resources_scanned")
        return DetectionRunSummary(
            rules_total=len(self._rules),
            selection_skipped=self._selection_skipped,
            resources_scanned=self._resources_scanned,
            resources_failed=self._resources_failed,
            results_total=self._results_total,
            status_counts=MappingProxyType(dict(self._status_counts)),
            coverage_counts=MappingProxyType(dict(self._coverage_counts)),
            skip_reason_counts=MappingProxyType(dict(sorted(self._skip_reasons.items()))),
            unvalidated_matches=self._unvalidated,
            rejected_matches=self._rejected,
            unknown_validators=self._unknown_validators,
            elapsed_seconds=self._elapsed,
            fully_scanned=not blockers,
            fully_scanned_blockers=tuple(blockers),
        )
