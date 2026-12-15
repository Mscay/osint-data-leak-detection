"""P23 – Rule Loader: nạp và kiểm tra các RuleSet từ file JSON trên đĩa.

Loader chỉ đọc file. Không chọn Rule theo target (P24), không chạy Rule (P25+),
không dùng mạng, không giữ cache. Khi có bất kỳ vấn đề nào, Loader đọc hết mọi
file để gom lỗi rồi ném một ``RuleLoadError`` duy nhất; không trả kết quả một phần.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from .rule_models import RuleSet

MAX_FILE_BYTES = 1024 * 1024
MAX_MESSAGE_LENGTH = 300
RULES_DIRNAME = "rules"

# (tên thư mục con, giá trị origin bắt buộc của mọi Rule trong thư mục đó)
RULE_DIRECTORIES: tuple[tuple[str, str], ...] = (
    ("common", "common"),
    ("targets", "target_specific"),
)

_BOM = b"\xef\xbb\xbf"


@dataclass(frozen=True)
class RuleLoadIssue:
    """Một vấn đề tìm thấy khi nạp Rule."""

    path: str
    code: str
    message: str
    rule_id: str | None = None

    def __str__(self) -> str:
        where = self.path if self.rule_id is None else f"{self.path} [{self.rule_id}]"
        return f"{self.code} {where}: {self.message}"


class RuleLoadError(Exception):
    """Ném khi có ít nhất một vấn đề; ``issues`` chứa toàn bộ vấn đề."""

    def __init__(self, issues: tuple[RuleLoadIssue, ...]) -> None:
        self.issues = issues
        lines = "\n".join(f"  - {issue}" for issue in issues)
        super().__init__(f"{len(issues)} rule loading issue(s):\n{lines}")


@dataclass(frozen=True)
class RuleLoadResult:
    """Kết quả nạp thành công: RuleSet sắp theo ``rule_set_id`` và nguồn của từng RuleSet."""

    rule_sets: tuple[RuleSet, ...]
    sources: Mapping[str, str]


def _short(text: str) -> str:
    text = " ".join(text.split())
    if len(text) > MAX_MESSAGE_LENGTH:
        return text[: MAX_MESSAGE_LENGTH - 3] + "..."
    return text


def _issue(path: str, code: str, message: str, rule_id: str | None = None) -> RuleLoadIssue:
    return RuleLoadIssue(path=path, code=code, message=_short(message), rule_id=rule_id)


def _object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError(f"JSON constant {name} is not allowed")


def _parse_file(path: Path, label: str) -> tuple[dict[str, Any] | None, list[RuleLoadIssue]]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, [_issue(label, "L01", f"cannot read file: {exc}")]
    if len(raw) > MAX_FILE_BYTES:
        return None, [_issue(label, "L01", f"file is larger than {MAX_FILE_BYTES} bytes")]
    if raw.startswith(_BOM):
        return None, [_issue(label, "L01", "file starts with a UTF-8 BOM")]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, [_issue(label, "L01", f"file is not valid UTF-8: {exc}")]
    try:
        data = json.loads(
            text,
            object_pairs_hook=_object_pairs_hook,
            parse_constant=_reject_constant,
        )
    except RecursionError:
        return None, [_issue(label, "L02", "JSON is nested too deeply")]
    except ValueError as exc:
        code = "L03" if "duplicate JSON key" in str(exc) else "L02"
        return None, [_issue(label, code, str(exc))]
    if not isinstance(data, dict):
        return None, [_issue(label, "L04", "top-level JSON value must be an object")]
    return data, []


def _default_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_rule_sets(root: str | Path | None = None) -> RuleLoadResult:
    """Nạp mọi RuleSet từ ``<root>/rules/common`` và ``<root>/rules/targets``.

    ``root`` mặc định là thư mục gốc dự án. Ném ``RuleLoadError`` (chứa toàn bộ
    vấn đề) nếu có bất kỳ lỗi nào; ngược lại trả ``RuleLoadResult``.
    """
    base = _default_root() if root is None else Path(root)
    issues: list[RuleLoadIssue] = []
    loaded: list[tuple[str, RuleSet]] = []  # (nhãn đường dẫn, RuleSet)

    for dirname, required_origin in RULE_DIRECTORIES:
        directory = base / RULES_DIRNAME / dirname
        dir_label = f"{RULES_DIRNAME}/{dirname}"
        if not directory.is_dir():
            issues.append(_issue(dir_label, "L09", "required rules directory does not exist"))
            continue
        files = sorted(
            (p for p in directory.iterdir() if p.is_file() and p.suffix.lower() == ".json"),
            key=lambda p: p.name,
        )
        if dirname == "common" and not files:
            issues.append(_issue(dir_label, "L09", "directory contains no .json rule files"))
        for file_path in files:
            label = f"{dir_label}/{file_path.name}"
            data, parse_issues = _parse_file(file_path, label)
            if data is None:
                issues.extend(parse_issues)
                continue
            try:
                rule_set = RuleSet.from_dict(data)
            except (ValueError, TypeError) as exc:
                issues.append(_issue(label, "L05", str(exc)))
                continue
            except RecursionError:
                issues.append(_issue(label, "L02", "JSON is nested too deeply"))
                continue
            for rule in rule_set.rules:
                if rule.origin != required_origin:
                    issues.append(
                        _issue(
                            label,
                            "L06",
                            f"rule origin is {rule.origin!r} but files in {dir_label} "
                            f"must use {required_origin!r}",
                            rule.rule_id,
                        )
                    )
            loaded.append((label, rule_set))

    seen_sets: dict[str, str] = {}
    seen_rules: dict[str, str] = {}
    for label, rule_set in loaded:
        first = seen_sets.get(rule_set.rule_set_id)
        if first is None:
            seen_sets[rule_set.rule_set_id] = label
        else:
            issues.append(
                _issue(label, "L07", f"rule_set_id {rule_set.rule_set_id!r} already used by {first}")
            )
        for rule in rule_set.rules:
            first_rule = seen_rules.get(rule.rule_id)
            if first_rule is None:
                seen_rules[rule.rule_id] = label
            else:
                issues.append(
                    _issue(label, "L08", f"rule_id already defined in {first_rule}", rule.rule_id)
                )

    if issues:
        issues.sort(key=lambda i: (i.path, i.code, i.rule_id or "", i.message))
        raise RuleLoadError(tuple(issues))

    ordered = sorted(loaded, key=lambda item: item[1].rule_set_id)
    return RuleLoadResult(
        rule_sets=tuple(rule_set for _, rule_set in ordered),
        sources=MappingProxyType({rs.rule_set_id: label for label, rs in ordered}),
    )
