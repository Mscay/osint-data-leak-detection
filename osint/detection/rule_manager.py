"""P24 – Rule Manager: chọn Rule cho một target từ bốn nguồn Rule.

Nguồn: ``common`` (P21), ``target_file`` (file ``rules/targets``), ``target_generated`` (P22)
và ``focus`` (P22b). Hàm thuần túy ngoài việc nạp file qua Loader (P23). Không chạy Rule,
không lọc theo ``file_types`` (Engine làm việc đó). Mọi cấu hình sai (trùng Rule, bộ sinh
runtime không khớp target, không có Rule nào) đều báo lỗi thay vì bỏ qua âm thầm.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping

from .focus_rules import build_focus_rule_set, parse_focus_items
from .rule_loader import RuleLoadResult, load_rule_sets
from .rule_models import DetectionRule, RuleSet
from .target_rules import build_target_rule_set, normalize_target_host

SOURCE_COMMON = "common"
SOURCE_TARGET_FILE = "target_file"
SOURCE_TARGET_GENERATED = "target_generated"
SOURCE_FOCUS = "focus"
ALL_SOURCES: tuple[str, ...] = (
    SOURCE_COMMON,
    SOURCE_TARGET_FILE,
    SOURCE_TARGET_GENERATED,
    SOURCE_FOCUS,
)

REASON_DISABLED = "disabled"
REASON_TARGET_MISMATCH = "target_mismatch"

_ORIGIN_COMMON = "common"
_ORIGIN_TARGET_SPECIFIC = "target_specific"


class RuleSelectionError(ValueError):
    """Cấu hình Rule không dùng được; ``issues`` liệt kê từng vấn đề."""

    def __init__(self, issues: Iterable[str]) -> None:
        self.issues = tuple(issues)
        lines = "\n".join(f"  - {issue}" for issue in self.issues)
        super().__init__(f"{len(self.issues)} rule selection issue(s):\n{lines}")


@dataclass(frozen=True)
class SelectedRule:
    rule: DetectionRule
    rule_set_id: str
    source: str


@dataclass(frozen=True)
class SkippedRule:
    rule_id: str
    rule_set_id: str
    source: str
    reason: str


@dataclass(frozen=True)
class RuleSelection:
    """Kết quả chọn Rule cho một target (bất biến)."""

    target_host: str
    rules: tuple[SelectedRule, ...]
    skipped: tuple[SkippedRule, ...]

    @property
    def counts_by_source(self) -> Mapping[str, int]:
        counts = {source: 0 for source in ALL_SOURCES}
        for selected in self.rules:
            counts[selected.source] += 1
        return counts


def host_matches(pattern: str, host: str) -> bool:
    """Khớp host với mẫu của ``applicability.targets``.

    Mẫu không có ``*.`` khớp tuyệt đối. ``*.d`` khớp mọi tên miền con của ``d`` ở mọi
    độ sâu, không khớp chính ``d`` và không khớp theo hậu tố chuỗi (``evil-d``).
    """
    if not isinstance(pattern, str) or not isinstance(host, str):
        raise TypeError("pattern and host must be strings")
    pattern = pattern.lower()
    host = host.lower()
    if not pattern or not host:
        raise ValueError("pattern and host must not be empty")
    if any(ch.isspace() for ch in pattern + host):
        raise ValueError("pattern and host must not contain whitespace")
    if pattern.startswith("*."):
        domain = pattern[2:]
        if not domain or "*" in domain:
            raise ValueError(f"invalid host pattern: {pattern!r}")
        return host.endswith("." + domain)
    if "*" in pattern:
        raise ValueError(f"invalid host pattern: {pattern!r}")
    return pattern == host


def _rule_matches_target(rule: DetectionRule, host: str) -> bool:
    return any(host_matches(target.host, host) for target in rule.applicability.targets)


def _normalize_sources(sources: Iterable[str] | None) -> frozenset[str]:
    if sources is None:
        return frozenset(ALL_SOURCES)
    if isinstance(sources, str):
        raise ValueError("sources must be a collection of source names, not a string")
    chosen = frozenset(sources)
    if not chosen:
        raise ValueError("sources must not be empty")
    unknown = sorted(chosen - frozenset(ALL_SOURCES))
    if unknown:
        raise ValueError(f"unknown rule source(s): {', '.join(map(repr, unknown))}")
    return chosen


def _check_generated(rule_set: object, label: str, host: str) -> RuleSet:
    if not isinstance(rule_set, RuleSet):
        raise TypeError(f"{label} must be a RuleSet")
    for rule in rule_set.rules:
        if rule.origin != _ORIGIN_TARGET_SPECIFIC:
            raise ValueError(
                f"{label} {rule_set.rule_set_id!r}: rule {rule.rule_id!r} must have "
                f"origin {_ORIGIN_TARGET_SPECIFIC!r}"
            )
        if not _rule_matches_target(rule, host):
            raise ValueError(
                f"{label} {rule_set.rule_set_id!r} was not built for target {host!r} "
                f"(rule {rule.rule_id!r}); refusing to skip it silently"
            )
    return rule_set


def select_rules(
    target: str,
    loaded: RuleLoadResult,
    *,
    target_set: RuleSet | None = None,
    focus_set: RuleSet | None = None,
    sources: Iterable[str] | None = None,
) -> RuleSelection:
    """Chọn Rule cho ``target`` từ các RuleSet đã nạp và các bộ sinh runtime."""
    host = normalize_target_host(target)
    chosen_sources = _normalize_sources(sources)
    if target_set is not None:
        _check_generated(target_set, "target_set", host)
    if focus_set is not None:
        _check_generated(focus_set, "focus_set", host)

    # (nguồn của bộ, RuleSet); thứ tự cuối cùng do khóa sắp xếp bên dưới.
    entries: list[tuple[str, RuleSet]] = [(SOURCE_COMMON, rs) for rs in loaded.rule_sets]
    if target_set is not None:
        entries.append((SOURCE_TARGET_GENERATED, target_set))
    if focus_set is not None:
        entries.append((SOURCE_FOCUS, focus_set))

    issues: list[str] = []
    seen_sets: dict[str, str] = {}
    seen_rules: dict[str, str] = {}
    for _, rule_set in entries:
        if rule_set.rule_set_id in seen_sets:
            issues.append(f"rule_set_id {rule_set.rule_set_id!r} is defined more than once")
        seen_sets[rule_set.rule_set_id] = rule_set.rule_set_id
        for rule in rule_set.rules:
            if rule.rule_id in seen_rules:
                issues.append(
                    f"rule_id {rule.rule_id!r} is defined in both "
                    f"{seen_rules[rule.rule_id]!r} and {rule_set.rule_set_id!r}"
                )
            else:
                seen_rules[rule.rule_id] = rule_set.rule_set_id
    if issues:
        raise RuleSelectionError(sorted(set(issues)))

    order = {name: index for index, name in enumerate(ALL_SOURCES)}
    selected: list[tuple[int, str, int, SelectedRule]] = []
    skipped: list[SkippedRule] = []
    for set_source, rule_set in entries:
        for position, rule in enumerate(rule_set.rules):
            if set_source == SOURCE_COMMON:
                source = SOURCE_COMMON if rule.origin == _ORIGIN_COMMON else SOURCE_TARGET_FILE
            else:
                source = set_source
            if source not in chosen_sources:
                continue
            if not rule.enabled:
                skipped.append(SkippedRule(rule.rule_id, rule_set.rule_set_id, source, REASON_DISABLED))
                continue
            if source == SOURCE_TARGET_FILE and not _rule_matches_target(rule, host):
                skipped.append(
                    SkippedRule(rule.rule_id, rule_set.rule_set_id, source, REASON_TARGET_MISMATCH)
                )
                continue
            selected.append(
                (order[source], rule_set.rule_set_id, position, SelectedRule(rule, rule_set.rule_set_id, source))
            )

    if not selected:
        raise RuleSelectionError(
            [f"no rules selected for target {host!r} (sources: {', '.join(sorted(chosen_sources))})"]
        )
    selected.sort(key=lambda item: item[:3])
    skipped.sort(key=lambda item: (order[item.source], item.rule_set_id, item.rule_id, item.reason))
    return RuleSelection(
        target_host=host,
        rules=tuple(item[3] for item in selected),
        skipped=tuple(skipped),
    )


def prepare_rules(
    target: str,
    focus_lines: str | Iterable[str] | None = None,
    *,
    org_domain: str | None = None,
    root: str | Path | None = None,
    sources: Iterable[str] | None = None,
) -> RuleSelection:
    """Điểm vào một lần: nạp Rule (P23), sinh Rule target (P22) và focus (P22b), rồi chọn.

    Lỗi từ các bước đó (``RuleLoadError``, ``ValueError``) được giữ nguyên.
    """
    chosen_sources = _normalize_sources(sources)
    loaded = load_rule_sets(root)
    target_set = (
        build_target_rule_set(target, org_domain) if SOURCE_TARGET_GENERATED in chosen_sources else None
    )
    items = parse_focus_items(focus_lines)
    focus_set = (
        build_focus_rule_set(target, items) if items and SOURCE_FOCUS in chosen_sources else None
    )
    return select_rules(
        target, loaded, target_set=target_set, focus_set=focus_set, sources=chosen_sources
    )
