"""P22b – Sinh Rule tùy chỉnh (focus) từ các dòng ``loại: giá trị`` do người dùng nhập.

Hàm thuần túy: không đọc file, không ghi file, không dùng mạng. Người dùng không viết
regex; công cụ tự chuẩn hóa, escape và dựng pattern. Mọi kết quả đi qua
``RuleSet.from_dict`` của P20. Rule sinh ra chỉ tạo candidate, không xác nhận lộ lọt.

Loại hỗ trợ: ``extension`` (đuôi file) và ``name`` (họ tên người). Loại ``keyword`` được
nhận diện nhưng chưa hỗ trợ (chưa có Category phù hợp trong P19).
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .rule_models import RuleSet
from .target_rules import (
    _ALL_UNIT_KINDS,
    _AUTHOR_FIELDS,
    _display,
    _target_slug,
    normalize_target_host,
)

MAX_FOCUS_ITEMS = 20
MAX_INPUT_LINES = 200
MAX_LINE_LENGTH = 300
MAX_NAME_LENGTH = 100
MIN_NAME_TOKENS = 2
MAX_NAME_TOKENS = 8
MIN_NAME_LETTERS = 4

KIND_EXTENSION = "extension"
KIND_NAME = "name"

_KIND_ALIASES: Mapping[str, str] = {
    "extension": KIND_EXTENSION,
    "ext": KIND_EXTENSION,
    "name": KIND_NAME,
    "ten": KIND_NAME,
    "tên": KIND_NAME,
}
_UNSUPPORTED_KINDS = frozenset({"keyword", "từ khóa", "tu khoa", "tukhoa"})

# Đuôi file được hỗ trợ -> Category Group B. Mở rộng bảng này khi cần (kèm test).
EXTENSION_CATEGORIES: Mapping[str, str] = {
    "bak": "backup_file",
    "old": "backup_file",
    "orig": "backup_file",
    "save": "backup_file",
    "backup": "backup_file",
    "bkp": "backup_file",
    "swp": "backup_file",
    "zip": "archive_file",
    "rar": "archive_file",
    "7z": "archive_file",
    "tar": "archive_file",
    "tgz": "archive_file",
    "gz": "archive_file",
    "bz2": "archive_file",
    "xz": "archive_file",
    "zst": "archive_file",
    "tar.gz": "archive_file",
    "tar.bz2": "archive_file",
    "tar.xz": "archive_file",
    "sql": "database_dump",
    "sqlite": "database_dump",
    "sqlite3": "database_dump",
    "db": "database_dump",
    "dump": "database_dump",
    "mdb": "database_dump",
    "log": "log_file",
    "har": "log_file",
    "env": "configuration_file",
    "ini": "configuration_file",
    "conf": "configuration_file",
    "cfg": "configuration_file",
    "config": "configuration_file",
    "yml": "configuration_file",
    "yaml": "configuration_file",
    "properties": "configuration_file",
    "toml": "configuration_file",
    "pem": "private_key_file",
    "key": "private_key_file",
    "ppk": "private_key_file",
    "p12": "private_key_file",
    "pfx": "private_key_file",
}

_EXTENSION_SHAPE = re.compile(r"[a-z0-9]{1,10}(?:\.[a-z0-9]{1,10})?")
_ALLOWED_NAME_PUNCTUATION = frozenset("-'’.")
_COMBINING_RANGE = "̀-ͯ"


@dataclass(frozen=True)
class FocusItem:
    """Một mục tùy chỉnh đã chuẩn hóa."""

    kind: str
    value: str


def _normalize_extension(raw: str) -> str:
    value = raw.strip().casefold()
    if value.startswith("."):
        value = value[1:]
    if not _EXTENSION_SHAPE.fullmatch(value):
        raise ValueError(f"invalid file extension: {raw!r}")
    if value not in EXTENSION_CATEGORIES:
        supported = ", ".join("." + ext for ext in sorted(EXTENSION_CATEGORIES))
        raise ValueError(f"unsupported file extension {raw!r}; supported: {supported}")
    return value


def _strip_accents(text: str) -> str:
    text = text.replace("đ", "d").replace("Đ", "D")
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def _normalize_name(raw: str) -> str:
    value = unicodedata.normalize("NFC", " ".join(raw.split()))
    if not value:
        raise ValueError("name is empty")
    if len(value) > MAX_NAME_LENGTH:
        raise ValueError(f"name is longer than {MAX_NAME_LENGTH} characters")
    letters = 0
    for ch in value:
        category = unicodedata.category(ch)
        if category.startswith("L"):
            letters += 1
        elif category.startswith("M") or ch == " " or ch in _ALLOWED_NAME_PUNCTUATION:
            continue
        else:
            raise ValueError(f"name contains a character that is not allowed: {ch!r}")
    tokens = value.split(" ")
    if not MIN_NAME_TOKENS <= len(tokens) <= MAX_NAME_TOKENS:
        raise ValueError(f"name must have {MIN_NAME_TOKENS} to {MAX_NAME_TOKENS} words")
    if letters < MIN_NAME_LETTERS:
        raise ValueError(f"name must have at least {MIN_NAME_LETTERS} letters")
    for token in tokens:
        if not any(unicodedata.category(ch).startswith("L") for ch in token):
            raise ValueError("every word of a name must contain a letter")
    return value


def parse_focus_items(lines: str | Iterable[str] | None) -> tuple[FocusItem, ...]:
    """Phân tích các dòng ``loại: giá trị``; trả về các mục đã chuẩn hóa, không trùng, theo thứ tự nhập.

    ``None`` hoặc chuỗi rỗng cho kết quả rỗng (khi đó chỉ dùng Rule chung).
    """
    if lines is None:
        return ()
    if isinstance(lines, str):
        raw_lines: list[str] = lines.splitlines()
    else:
        raw_lines = list(lines)
    if len(raw_lines) > MAX_INPUT_LINES:
        raise ValueError(f"too many input lines (maximum {MAX_INPUT_LINES})")

    items: list[FocusItem] = []
    seen: set[tuple[str, str]] = set()
    for raw in raw_lines:
        if not isinstance(raw, str):
            raise TypeError("focus lines must be strings")
        line = raw.strip()
        if not line:
            continue
        if len(line) > MAX_LINE_LENGTH:
            raise ValueError(f"line is longer than {MAX_LINE_LENGTH} characters")
        for character in line:
            if unicodedata.category(character).startswith("C"):
                raise ValueError("line contains control or invisible characters")
        label, separator, value = line.replace("：", ":", 1).partition(":")
        if not separator:
            raise ValueError(f"line must look like 'kind: value': {line!r}")
        kind_key = " ".join(label.split()).casefold()
        if kind_key in _UNSUPPORTED_KINDS:
            raise ValueError(
                "kind 'keyword' is not supported yet (no suitable Category in P19); "
                "use 'extension' or 'name'"
            )
        kind = _KIND_ALIASES.get(kind_key)
        if kind is None:
            raise ValueError(f"unknown focus kind {label.strip()!r}; use 'extension' or 'name'")
        if kind == KIND_EXTENSION:
            normalized = _normalize_extension(value)
            identity = normalized
        else:
            normalized = _normalize_name(value)
            identity = normalized.casefold()
        key = (kind, identity)
        if key in seen:
            continue
        seen.add(key)
        items.append(FocusItem(kind=kind, value=normalized))
        if len(items) > MAX_FOCUS_ITEMS:
            raise ValueError(f"too many focus items (maximum {MAX_FOCUS_ITEMS})")
    return tuple(items)


def _name_pattern(name: str) -> str:
    forms: list[str] = []
    for form in (name, unicodedata.normalize("NFD", name), _strip_accents(name)):
        if form not in forms:
            forms.append(form)
    alternatives = [r"\s+".join(re.escape(token) for token in form.split(" ")) for form in forms]
    return rf"(?<![^\W_])(?:{'|'.join(alternatives)})(?![^\W_]|[{_COMBINING_RANGE}])"


def _extension_pattern(extension: str) -> str:
    return r"\." + r"\.".join(re.escape(part) for part in extension.split(".")) + "$"


def _common_rule_fields(host: str, kind: str) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "rule_version": 1,
        "evidence_type": None,
        "origin": "target_specific",
        "validators": [],
        "applicability": {"targets": [{"host": host}], "file_types": []},
        "enabled": True,
        "status": "active",
        "metadata": {"generated_by": "build_focus_rule_set", "focus_kind": kind},
    }


def _extension_rule(host: str, extension: str) -> dict[str, Any]:
    category = EXTENSION_CATEGORIES[extension]
    slug = extension.replace(".", "_")
    rule = _common_rule_fields(host, KIND_EXTENSION)
    rule.update(
        {
            "rule_id": f"{category}.focus_ext_{slug}",
            "name": f"Tệp có đuôi .{extension} (tùy chỉnh)",
            "description": (
                f"Tên tệp trong URL hoặc tên tệp lưu cục bộ kết thúc bằng .{extension}, "
                "theo yêu cầu của người dùng."
            ),
            "category_id": category,
            "scope": [
                {"target": "source_url", "component": "basename"},
                {"target": "final_url", "component": "basename"},
                {"target": "local_file_name"},
            ],
            "matcher": {
                "type": "regex",
                "value": _extension_pattern(extension),
                "case_sensitive": False,
            },
            "evidence": {"sensitive_value": False},
            "confidence_hint": "medium",
            "false_positive_notes": [
                "Chỉ dựa vào tên tệp; không xác nhận tệp tồn tại, tải được hay chứa dữ liệu nhạy cảm.",
            ],
        }
    )
    return rule


def _name_rule(host: str, name: str, ordinal: int) -> dict[str, Any]:
    digest = hashlib.sha256(name.casefold().encode("utf-8")).hexdigest()[:8]
    rule = _common_rule_fields(host, KIND_NAME)
    rule.update(
        {
            "rule_id": f"personal_information.focus_name_{digest}",
            "name": f"Họ tên người cần tìm #{ordinal} (tùy chỉnh)",
            "description": (
                "Họ tên do người dùng yêu cầu tìm, xuất hiện trong nội dung hoặc trường tác giả "
                "của tài liệu. Khớp có dấu (NFC/NFD) và không dấu, không phân biệt hoa thường."
            ),
            "category_id": "personal_information",
            "scope": [
                {
                    "target": "content",
                    "unit_kinds": list(_ALL_UNIT_KINDS),
                    "data_fields": [],
                    "component": None,
                },
                {"target": "metadata", "fields": list(_AUTHOR_FIELDS)},
            ],
            "matcher": {"type": "regex", "value": _name_pattern(name), "case_sensitive": False},
            "evidence": {"sensitive_value": True},
            "confidence_hint": "low",
            "false_positive_notes": [
                "Trùng họ tên không có nghĩa là cùng một người; cần người review xác nhận.",
                "Tên nhập không dấu chỉ khớp văn bản không dấu.",
            ],
        }
    )
    return rule


def build_focus_rule_set(target: str, items: Iterable[FocusItem]) -> RuleSet:
    """Sinh ``RuleSet`` tùy chỉnh cho ``target`` (domain hoặc URL) từ các ``FocusItem``.

    Ném ``ValueError`` nếu ``target`` không hợp lệ hoặc ``items`` rỗng.
    """
    host = normalize_target_host(target)
    item_list = list(items)
    if not item_list:
        raise ValueError("no focus items given")
    if len(item_list) > MAX_FOCUS_ITEMS:
        raise ValueError(f"too many focus items (maximum {MAX_FOCUS_ITEMS})")

    rules: list[dict[str, Any]] = []
    name_ordinal = 0
    for item in item_list:
        if not isinstance(item, FocusItem):
            raise TypeError("items must be FocusItem instances")
        if item.kind == KIND_EXTENSION:
            rules.append(_extension_rule(host, _normalize_extension(item.value)))
        elif item.kind == KIND_NAME:
            name_ordinal += 1
            rules.append(_name_rule(host, _normalize_name(item.value), name_ordinal))
        else:
            raise ValueError(f"unknown focus kind {item.kind!r}")

    shown = _display(host)
    return RuleSet.from_dict(
        {
            "schema_version": "1.0",
            "rule_set_id": f"focus_{_target_slug(host)}",
            "name": f"Focus rules: {shown}",
            "description": f"Bộ Rule tùy chỉnh theo yêu cầu của người dùng cho {shown}.",
            "rules": rules,
        }
    )
