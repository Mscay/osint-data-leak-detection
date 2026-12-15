"""P28 – Validators (bản tối thiểu): đăng ký và chạy validator trên kết quả khớp của P27.

Module chỉ dựng cơ chế; chưa có validator cụ thể nào. Quy tắc:
- Mỗi validator là hàm thuần ``fn(value, params) -> bool`` chỉ thấy giá trị khớp và tham số của Rule.
- Validator ngữ cảnh (đăng ký với ``context=True``) là ``fn(value, params, context) -> bool``; ``context`` là
  ``MatchContext`` gồm đoạn chữ cùng dòng ngay trước/sau giá trị khớp (tối đa 60/30 ký tự).
- Mọi validator của một Rule phải đạt (AND), chạy theo thứ tự khai báo, dừng ở validator đầu tiên không đạt.
- Validator chưa đăng ký hoặc bị lỗi: lần khớp được giữ lại, gắn nhãn ``unvalidated`` kèm lý do.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence

from .regex_matching import RawMatch, RuleMatchResult

VALIDATION_NOT_REQUIRED = "not_required"
VALIDATION_PASSED = "passed"
VALIDATION_UNVALIDATED = "unvalidated"

REASON_VALIDATOR_UNKNOWN = "validator_unknown"
REASON_VALIDATOR_ERROR = "validator_error"

_NAME_PATTERN = re.compile(r"[a-z][a-z0-9_]*")

CONTEXT_CHARS_BEFORE = 60
CONTEXT_CHARS_AFTER = 30

ValidatorFunction = Callable[..., bool]


@dataclass(frozen=True)
class MatchContext:
    """Chữ cùng dòng quanh giá trị khớp: ``before`` ngay trước giá trị, ``after`` ngay sau (không chứa xuống dòng)."""

    before: str
    after: str


def build_context(match: RawMatch) -> MatchContext:
    """Cắt ngữ cảnh từ văn bản của đơn vị chứa lần khớp; không vượt qua ký tự xuống dòng."""
    text = match.item.text
    before = text[max(0, match.start - CONTEXT_CHARS_BEFORE):match.start]
    after = text[match.end:match.end + CONTEXT_CHARS_AFTER]
    return MatchContext(before.replace("\r", "\n").rsplit("\n", 1)[-1], after.replace("\r", "\n").split("\n", 1)[0])


class ValidatorRegistry:
    """Danh sách validator đã đăng ký (không dùng biến toàn cục)."""

    def __init__(self) -> None:
        self._functions: dict[str, ValidatorFunction] = {}
        self._contextual: set[str] = set()

    def register(self, name: str, fn: ValidatorFunction, *, context: bool = False) -> None:
        if not isinstance(name, str) or not _NAME_PATTERN.fullmatch(name):
            raise ValueError("validator name must match [a-z][a-z0-9_]*")
        if not callable(fn):
            raise TypeError("validator must be callable")
        if name in self._functions:
            raise ValueError(f"validator already registered: {name}")
        self._functions[name] = fn
        if context:
            self._contextual.add(name)

    def is_contextual(self, name: str) -> bool:
        return name in self._contextual

    def get(self, name: str) -> ValidatorFunction | None:
        return self._functions.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(self._functions)


@dataclass(frozen=True)
class ValidatedMatch:
    """Một lần khớp sau bước validator."""

    match: RawMatch
    validation: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class ValidationResult:
    """Kết quả của một Rule sau validator; mang theo trạng thái quét của P27."""

    rule_id: str
    status: str
    scan_reasons: tuple[str, ...]
    matches: tuple[ValidatedMatch, ...]
    rejected_count: int
    rejected_by: Mapping[str, int]
    validators_complete: bool


def unknown_validator_names(rules: Sequence[Any], registry: ValidatorRegistry) -> tuple[str, ...]:
    """Tên validator mà các Rule khai báo nhưng chưa đăng ký (không trùng, theo thứ tự gặp)."""
    _check_registry(registry)
    unknown: dict[str, None] = {}
    for rule in rules:
        for ref in rule.validators:
            if registry.get(ref.name) is None:
                unknown[ref.name] = None
    return tuple(unknown)


def _check_registry(registry: Any) -> None:
    if not isinstance(registry, ValidatorRegistry):
        raise TypeError("registry must be a ValidatorRegistry")


def _run_validator(
    fn: ValidatorFunction, value: str, params: Mapping[str, Any], context: MatchContext | None = None
) -> bool | None:
    """True/False nếu validator trả đúng kiểu bool; None nếu lỗi hoặc trả giá trị không phải bool."""
    try:
        frozen = MappingProxyType(copy.deepcopy(dict(params)))
        outcome = fn(value, frozen) if context is None else fn(value, frozen, context)
    except Exception:  # noqa: BLE001 - validator của bên thứ ba không được làm sập lần quét
        return None
    if outcome is True:
        return True
    if outcome is False:
        return False
    return None


def _validate_one(result: RuleMatchResult, rule: Any, registry: ValidatorRegistry) -> ValidationResult:
    refs = list(rule.validators)
    complete = all(registry.get(ref.name) is not None for ref in refs)
    if not refs:
        validated = tuple(ValidatedMatch(match, VALIDATION_NOT_REQUIRED, ()) for match in result.matches)
        return ValidationResult(result.rule_id, result.status, result.reasons, validated, 0, MappingProxyType({}), True)

    kept: list[ValidatedMatch] = []
    rejected_by: dict[str, int] = {}
    rejected = 0
    for match in result.matches:
        reasons: list[str] = []
        failed = False
        context: MatchContext | None = None
        for ref in refs:
            fn = registry.get(ref.name)
            if fn is None:
                reasons.append(f"{REASON_VALIDATOR_UNKNOWN}:{ref.name}")
                continue
            if registry.is_contextual(ref.name):
                if context is None:
                    context = build_context(match)
                outcome = _run_validator(fn, match.value, ref.params, context)
            else:
                outcome = _run_validator(fn, match.value, ref.params)
            if outcome is None:
                reasons.append(f"{REASON_VALIDATOR_ERROR}:{ref.name}")
                complete = False
            elif outcome is False:
                rejected += 1
                rejected_by[ref.name] = rejected_by.get(ref.name, 0) + 1
                failed = True
                break
        if failed:
            continue
        if reasons:
            kept.append(ValidatedMatch(match, VALIDATION_UNVALIDATED, tuple(reasons)))
        else:
            kept.append(ValidatedMatch(match, VALIDATION_PASSED, ()))
    return ValidationResult(
        rule_id=result.rule_id,
        status=result.status,
        scan_reasons=result.reasons,
        matches=tuple(kept),
        rejected_count=rejected,
        rejected_by=MappingProxyType(rejected_by),
        validators_complete=complete,
    )


def validate_results(
    results: Sequence[RuleMatchResult],
    rules: Sequence[Any],
    registry: ValidatorRegistry,
) -> tuple[ValidationResult, ...]:
    """Chạy validator trên kết quả P27; giữ thứ tự ``results``. ``ValueError`` nếu thiếu Rule."""
    _check_registry(registry)
    by_id: Mapping[str, Any] = {rule.rule_id: rule for rule in rules}
    missing = [result.rule_id for result in results if result.rule_id not in by_id]
    if missing:
        raise ValueError(f"rules missing for results: {', '.join(missing)}")
    return tuple(_validate_one(result, by_id[result.rule_id], registry) for result in results)
