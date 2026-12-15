"""P26 – Rule Evaluator: lập "kế hoạch quét" cho một tài nguyên.

Với một ``DetectionInput`` (P25) và các Rule đã chọn (P24), ``plan_scan`` cho biết với mỗi Rule cần
quét những đoạn văn bản nào (``ScanItem``) và đoạn đó nằm ở đâu. Module này **không** chạy regex hay
literal (P27), **không** chạy validator (P28) và **không** tạo kết quả phát hiện (P29).

Quy ước (thiết kế P26 đã duyệt):
- Mọi chuỗi trong ``ScanItem.text`` đều qua NFC; vị trí khớp sau này tính trên chuỗi đã NFC.
- Ô bảng và giá trị chuỗi trong dữ liệu có cấu trúc là các mục riêng, không nối với nhau.
- Thành phần URL: xem ``_url_components``.
- Rule có ``data_fields`` hoặc ``component`` trên ``content`` bị bỏ qua có lý do, không tự mở rộng.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Iterator, Mapping, Sequence
from urllib.parse import unquote, urlsplit

from .detection_input import DetectionInput, DetectionUnit, resolve_metadata_field

ORIGIN_CONTENT = "content"
ORIGIN_METADATA = "metadata"
ORIGIN_URL = "url"
ORIGIN_FILE_NAME = "file_name"

SKIP_DATA_FIELDS_UNSUPPORTED = "data_fields_unsupported"
SKIP_CONTENT_COMPONENT_UNSUPPORTED = "content_component_unsupported"
SKIP_FILE_TYPE_MISMATCH = "file_type_mismatch"
SKIP_FILE_TYPE_UNKNOWN = "file_type_unknown"

_URL_TARGETS = ("source_url", "final_url")
_SCHEMA_TAG_KEY = "kind"


@dataclass(frozen=True)
class ScanItem:
    """Một đoạn văn bản cần quét cho một Rule, kèm vị trí trong tài nguyên."""

    origin: str
    target: str
    component: str | None
    location: Mapping[str, Any]
    text: str


@dataclass(frozen=True)
class RuleSkip:
    """Rule không được áp cho tài nguyên này, kèm lý do."""

    rule_id: str
    reason: str


@dataclass(frozen=True)
class _Leaf:
    kind: str
    location: Mapping[str, Any]
    text: str


@dataclass(frozen=True)
class ScanPlan:
    """Kế hoạch quét của một tài nguyên (bất biến về giao diện; có bộ đệm nội bộ)."""

    coverage: str
    reasons: tuple[str, ...]
    skipped: tuple[RuleSkip, ...]
    applicable_rule_ids: tuple[str, ...]
    _input: DetectionInput = field(repr=False, compare=False)
    _rules: Mapping[str, Any] = field(repr=False, compare=False)
    _cache: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def items_for(self, rule_id: str) -> Iterator[ScanItem]:
        """Sinh các mục cần quét của một Rule áp dụng được; ``KeyError`` nếu Rule không áp dụng."""
        if rule_id not in self._rules:
            raise KeyError(rule_id)
        return self._iter_items(self._rules[rule_id])

    def _iter_items(self, rule: Any) -> Iterator[ScanItem]:
        for scope in rule.scope:
            target = scope.target
            if target == "content":
                yield from self._content_items(scope)
            elif target == "metadata":
                yield from _metadata_items(self._input, scope)
            elif target in _URL_TARGETS:
                yield from self._url_items(scope)
            elif target == "local_file_name":
                name = self._input.local_file_name
                if name:
                    yield ScanItem(ORIGIN_FILE_NAME, target, None, MappingProxyType({}), _nfc(name))

    def _content_items(self, scope: Any) -> Iterator[ScanItem]:
        kinds = tuple(scope.unit_kinds)
        for leaf in self._leaves():
            if leaf.kind in kinds:
                yield ScanItem(ORIGIN_CONTENT, "content", None, leaf.location, leaf.text)

    def _url_items(self, scope: Any) -> Iterator[ScanItem]:
        target = scope.target
        url = self._input.source_url if target == "source_url" else self._input.final_url
        if url is None:
            return
        if target == "final_url" and url == self._input.source_url:
            return  # D10: không quét hai lần khi final_url trùng source_url
        cache: dict[str, dict[str, str]] = self._cache.setdefault("urls", {})
        if url not in cache:
            cache[url] = _url_components(url)
        value = cache[url].get(scope.component)
        if value:
            yield ScanItem(ORIGIN_URL, target, scope.component, MappingProxyType({}), value)

    def _leaves(self) -> list[_Leaf]:
        leaves = self._cache.get("leaves")
        if leaves is None:
            leaves = []
            for unit in self._input.units:
                leaves.extend(_unit_leaves(unit))
            self._cache["leaves"] = leaves
        return leaves


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def _url_components(url: str) -> dict[str, str]:
    """Tách URL thành host/userinfo/path/basename/query; thành phần rỗng không có trong kết quả.

    - ``host``: hostname viết thường, không cổng, IPv6 không có ``[ ]``.
    - ``userinfo``: phần trước ``@`` trong netloc, giữ nguyên.
    - ``path``: có ``/`` đầu, giải mã ``%xx`` một lần (ký tự lỗi thành U+FFFD), không gồm query/fragment.
    - ``basename``: đoạn cuối của path (tách trên path thô rồi giải mã); rỗng nếu path kết thúc bằng ``/``.
    - ``query``: giữ nguyên, không giải mã; fragment bị bỏ.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return {}
    result: dict[str, str] = {}
    if host:
        result["host"] = _nfc(host)
    netloc = parts.netloc
    if "@" in netloc:
        userinfo = netloc.rpartition("@")[0]
        if userinfo:
            result["userinfo"] = _nfc(userinfo)
    raw_path = parts.path
    if raw_path:
        result["path"] = _nfc(unquote(raw_path, errors="replace"))
        basename = unquote(raw_path.rsplit("/", 1)[-1], errors="replace")  # rỗng nếu path kết thúc bằng "/"
        if basename:
            result["basename"] = _nfc(basename)
    if parts.query:
        result["query"] = _nfc(parts.query)
    return result


def _metadata_items(detection_input: DetectionInput, scope: Any) -> Iterator[ScanItem]:
    for path in scope.fields:
        for value_index, value in enumerate(resolve_metadata_field(detection_input, path)):
            yield ScanItem(
                ORIGIN_METADATA,
                "metadata",
                None,
                MappingProxyType({"field": path, "value_index": value_index}),
                _nfc(value),
            )


def _base_location(unit: DetectionUnit) -> dict[str, Any]:
    location: dict[str, Any] = {"unit_index": unit.index, "unit_kind": unit.kind}
    if unit.source_document_id is not None:
        location["source_document_id"] = unit.source_document_id
    return location


def _unit_leaves(unit: DetectionUnit) -> list[_Leaf]:
    base = _base_location(unit)
    if unit.kind == "text":
        if isinstance(unit.text, str) and unit.text:
            return [_Leaf("text", MappingProxyType(base), _nfc(unit.text))]
        return []
    data = unit.data
    if unit.kind == "table" and isinstance(data, dict) and isinstance(data.get("rows"), list):
        return _table_leaves(unit.kind, base, data["rows"])
    return _walk_data(unit.kind, base, data)


def _table_leaves(kind: str, base: dict[str, Any], rows: list[Any]) -> list[_Leaf]:
    leaves: list[_Leaf] = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("cells"), list):
            continue
        for cell in row["cells"]:
            if not isinstance(cell, dict):
                continue
            value = cell.get("value")
            if isinstance(value, str) and value:
                location = dict(base)
                location["record_index"] = row.get("record_index")
                location["column_index"] = cell.get("column_index")
                location["is_header"] = bool(row.get("is_header", False))
                leaves.append(_Leaf(kind, MappingProxyType(location), _nfc(value)))
    return leaves


def _walk_data(kind: str, base: dict[str, Any], data: Any) -> list[_Leaf]:
    """Duyệt mọi giá trị chuỗi (lá); không đệ quy; bỏ khóa ``kind`` ở cấp cao nhất (nhãn lược đồ)."""
    leaves: list[_Leaf] = []
    stack: list[tuple[str, Any, int]] = [("$", data, 0)]
    while stack:
        path, node, depth = stack.pop()
        if isinstance(node, str):
            if node:
                location = dict(base)
                location["data_path"] = path
                leaves.append(_Leaf(kind, MappingProxyType(location), _nfc(node)))
        elif isinstance(node, dict):
            children = [
                (f"{path}.{key}", value, depth + 1)
                for key, value in node.items()
                if not (depth == 0 and key == _SCHEMA_TAG_KEY)
            ]
            stack.extend(reversed(children))
        elif isinstance(node, (list, tuple)):
            stack.extend(reversed([(f"{path}[{i}]", value, depth + 1) for i, value in enumerate(node)]))
    return leaves


def _skip_reason(rule: Any, file_type: str | None) -> str | None:
    for scope in rule.scope:
        if scope.target == "content":
            if scope.data_fields:
                return SKIP_DATA_FIELDS_UNSUPPORTED
            if scope.component is not None:
                return SKIP_CONTENT_COMPONENT_UNSUPPORTED
    allowed = [value.lower() for value in rule.applicability.file_types]
    if allowed:
        if not file_type:
            return SKIP_FILE_TYPE_UNKNOWN
        if file_type.lower() not in allowed:
            return SKIP_FILE_TYPE_MISMATCH
    return None


def plan_scan(detection_input: DetectionInput, rules: Sequence[Any]) -> ScanPlan:
    """Lập kế hoạch quét; ``ValueError`` nếu trùng ``rule_id``, ``TypeError`` nếu sai kiểu đầu vào."""
    if not isinstance(detection_input, DetectionInput):
        raise TypeError("detection_input must be a DetectionInput")
    if isinstance(rules, (str, bytes)):
        raise TypeError("rules must be a sequence of rules")
    applicable: dict[str, Any] = {}
    skipped: list[RuleSkip] = []
    seen: set[str] = set()
    for rule in rules:
        rule_id = rule.rule_id
        if rule_id in seen:
            raise ValueError(f"duplicate rule_id: {rule_id}")
        seen.add(rule_id)
        reason = _skip_reason(rule, detection_input.file_type)
        if reason is None:
            applicable[rule_id] = rule
        else:
            skipped.append(RuleSkip(rule_id, reason))
    return ScanPlan(
        coverage=detection_input.coverage,
        reasons=detection_input.reasons,
        skipped=tuple(skipped),
        applicable_rule_ids=tuple(applicable),
        _input=detection_input,
        _rules=MappingProxyType(applicable),
    )
