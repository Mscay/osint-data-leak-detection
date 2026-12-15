"""P27 – Regex Matching: chạy matcher của Rule trên các mục cần quét (``ScanItem``) của P26.

Mỗi lần khớp là ``RawMatch`` (ứng viên, chưa validator, chưa che giá trị nhạy cảm). Module dùng
``re`` chuẩn với đúng cờ mà P20 đã kiểm (``0`` hoặc ``re.IGNORECASE``) và có ba lớp bảo vệ:
ngân sách thời gian cho cả tài nguyên, trần số lần khớp, và bỏ qua lần khớp rỗng.

Nhóm đặt tên ``value``: nếu regex của Rule có nhóm ``(?P<value>...)`` và nhóm đó khớp được một chuỗi
không rỗng thì vị trí/giá trị của ``RawMatch`` là của nhóm đó (để bằng chứng chỉ chứa giá trị, không chứa
nhãn); ngược lại dùng cả đoạn khớp như trước. Rule không có nhóm ``value`` không bị ảnh hưởng.

Hạn chế đã biết: một lần ``search`` đơn lẻ đang chạy không bị ngắt; ngân sách thời gian chỉ được
kiểm tra giữa các mục và giữa các lần khớp.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Mapping, Sequence

from .rule_evaluator import ScanItem, ScanPlan

STATUS_COMPLETE = "complete"
STATUS_TRUNCATED = "truncated"
STATUS_TIME_BUDGET = "time_budget"

REASON_MATCH_LIMIT_ITEM = "match_limit_item"
REASON_MATCH_LIMIT_RULE = "match_limit_rule"
REASON_TIME_BUDGET = "time_budget"

MATCHER_REGEX = "regex"
MATCHER_LITERAL = "literal"
VALUE_GROUP = "value"


@dataclass(frozen=True)
class MatchLimits:
    """Các giới hạn khi quét một tài nguyên."""

    max_matches_per_item: int = 200
    max_matches_per_rule: int = 1000
    time_budget_seconds: float = 30.0

    def __post_init__(self) -> None:
        for name in ("max_matches_per_item", "max_matches_per_rule"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        budget = self.time_budget_seconds
        if isinstance(budget, bool) or not isinstance(budget, (int, float)) or not budget > 0:
            raise ValueError("time_budget_seconds must be a positive number")


@dataclass(frozen=True)
class RawMatch:
    """Một lần khớp thô: vị trí tính trên ``item.text`` (đã NFC), theo chỉ số ký tự Python."""

    rule_id: str
    item: ScanItem
    start: int
    end: int
    value: str


@dataclass(frozen=True)
class RuleMatchResult:
    """Kết quả quét của một Rule. "Không khớp" chỉ là sạch khi ``status == complete``."""

    rule_id: str
    status: str
    reasons: tuple[str, ...]
    matches: tuple[RawMatch, ...]
    items_scanned: int
    chars_scanned: int
    empty_matches_skipped: int


def compile_matcher(matcher: Any) -> re.Pattern[str]:
    """Biên dịch ``rule.matcher``; ``literal`` được escape; cờ chỉ là ``0`` hoặc ``IGNORECASE``."""
    flags = 0 if matcher.case_sensitive else re.IGNORECASE
    if matcher.type == MATCHER_REGEX:
        return re.compile(matcher.value, flags)
    if matcher.type == MATCHER_LITERAL:
        return re.compile(re.escape(matcher.value), flags)
    raise ValueError(f"unsupported matcher type: {matcher.type!r}")


def _blank_result(rule_id: str, reason: str) -> RuleMatchResult:
    return RuleMatchResult(rule_id, STATUS_TIME_BUDGET, (reason,), (), 0, 0, 0)


def _scan_rule(
    plan: ScanPlan,
    rule_id: str,
    pattern: re.Pattern[str],
    limits: MatchLimits,
    deadline: float,
    clock: Callable[[], float],
) -> RuleMatchResult:
    matches: list[RawMatch] = []
    reasons: list[str] = []
    items_scanned = 0
    chars_scanned = 0
    empty_skipped = 0
    out_of_time = False
    rule_full = False
    has_value_group = VALUE_GROUP in pattern.groupindex

    for item in plan.items_for(rule_id):
        if clock() >= deadline:
            out_of_time = True
            break
        items_scanned += 1
        chars_scanned += len(item.text)
        item_count = 0
        for found in pattern.finditer(item.text):
            if found.end() == found.start():
                empty_skipped += 1
                continue
            start, end = found.start(), found.end()
            if has_value_group and found.group(VALUE_GROUP):
                start, end = found.span(VALUE_GROUP)
            if len(matches) >= limits.max_matches_per_rule:
                reasons.append(REASON_MATCH_LIMIT_RULE)
                rule_full = True
                break
            if item_count >= limits.max_matches_per_item:
                reasons.append(REASON_MATCH_LIMIT_ITEM)
                break
            matches.append(RawMatch(rule_id, item, start, end, item.text[start:end]))
            item_count += 1
            if clock() >= deadline:
                out_of_time = True
                break
        if out_of_time or rule_full:
            break

    if out_of_time:
        reasons.append(REASON_TIME_BUDGET)
        status = STATUS_TIME_BUDGET
    elif reasons:
        status = STATUS_TRUNCATED
    else:
        status = STATUS_COMPLETE
    return RuleMatchResult(
        rule_id=rule_id,
        status=status,
        reasons=tuple(dict.fromkeys(reasons)),
        matches=tuple(matches),
        items_scanned=items_scanned,
        chars_scanned=chars_scanned,
        empty_matches_skipped=empty_skipped,
    )


def _check_arguments(plan: Any, limits: Any) -> None:
    if not isinstance(plan, ScanPlan):
        raise TypeError("plan must be a ScanPlan")
    if not isinstance(limits, MatchLimits):
        raise TypeError("limits must be a MatchLimits")


def match_rule(
    plan: ScanPlan,
    rule: Any,
    limits: MatchLimits = MatchLimits(),
    *,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> RuleMatchResult:
    """Quét một Rule; ``KeyError`` nếu Rule không áp dụng được trong ``plan``.

    ``deadline`` là mốc tuyệt đối theo ``clock``; mặc định là ``clock() + limits.time_budget_seconds``.
    """
    _check_arguments(plan, limits)
    if rule.rule_id not in plan.applicable_rule_ids:
        raise KeyError(rule.rule_id)
    if deadline is None:
        deadline = clock() + limits.time_budget_seconds
    return _scan_rule(plan, rule.rule_id, compile_matcher(rule.matcher), limits, deadline, clock)


def match_plan(
    plan: ScanPlan,
    rules: Sequence[Any],
    limits: MatchLimits = MatchLimits(),
    *,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[RuleMatchResult, ...]:
    """Quét mọi Rule áp dụng được của ``plan``, theo thứ tự ``plan.applicable_rule_ids``.

    Ngân sách thời gian tính một lần cho cả tài nguyên. Rule chưa kịp chạy khi hết giờ được ghi
    ``time_budget`` với 0 mục đã quét. ``ValueError`` nếu thiếu Rule mà plan cần.
    """
    _check_arguments(plan, limits)
    by_id: Mapping[str, Any] = {rule.rule_id: rule for rule in rules}
    missing = [rule_id for rule_id in plan.applicable_rule_ids if rule_id not in by_id]
    if missing:
        raise ValueError(f"rules missing for plan: {', '.join(missing)}")
    deadline = clock() + limits.time_budget_seconds
    results: list[RuleMatchResult] = []
    expired = False
    for rule_id in plan.applicable_rule_ids:
        if expired or clock() >= deadline:
            expired = True
            results.append(_blank_result(rule_id, REASON_TIME_BUDGET))
            continue
        result = _scan_rule(plan, rule_id, compile_matcher(by_id[rule_id].matcher), limits, deadline, clock)
        expired = result.status == STATUS_TIME_BUDGET
        results.append(result)
    return tuple(results)


def iter_matches(results: Sequence[RuleMatchResult]) -> Iterator[RawMatch]:
    """Tiện ích: duyệt mọi lần khớp theo thứ tự kết quả."""
    for result in results:
        yield from result.matches
