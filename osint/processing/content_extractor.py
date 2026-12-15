"""Project parser output into independently traceable content units."""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
from typing import Any
from uuid import UUID, uuid5

from osint.processing.models import (
    ContentProjection, ContentUnit, ErrorInfo, RawExtraction, RawExtractionDocument,
)


CONTENT_ID_NAMESPACE = UUID("a8130a29-0ce1-5b63-a92e-e5a40dbd963f")

_FORMATS = {
    "html": ("1.2.0", "html_document", frozenset({"heading", "paragraph", "body_text"})),
    "pdf": ("1.1.0", "pdf_page", frozenset({"page_text", "ocr_text"})),
    "docx": ("1.0.0", "docx_document", frozenset({"heading", "paragraph"})),
    "xlsx": ("1.0.0", "xlsx_worksheet", frozenset({"worksheet_row"})),
    "csv": ("1.0.0", "csv_document", frozenset({"csv_record"})),
    "json": ("1.0.0", "json_document", frozenset({"json_value"})),
    "txt": ("1.0.0", "txt_document", frozenset({"text_line"})),
}


@dataclass(frozen=True)
class ContentExtractionPolicy:
    name: str = "content_projection"
    version: str = "1"
    supported_parsers: tuple[str, ...] = tuple(_FORMATS)
    supported_block_kinds: tuple[str, ...] = tuple(sorted(
        {kind for _, _, kinds in _FORMATS.values() for kind in kinds}
    ))
    max_units: int = 300_000
    max_payload_bytes: int = 536_870_912
    max_structured_items: int = 200_000
    max_nesting_depth: int = 900

    def __post_init__(self) -> None:
        for name in ("name", "version"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        for name in ("supported_parsers", "supported_block_kinds"):
            value = getattr(self, name)
            if not isinstance(value, tuple) or any(
                not isinstance(item, str) or not item.strip() for item in value
            ) or len(set(value)) != len(value):
                raise ValueError(f"{name} must be a tuple of unique non-empty strings")
        if set(self.supported_parsers) - _FORMATS.keys():
            raise ValueError("supported_parsers contains unknown parsers")
        known_kinds = {kind for _, _, kinds in _FORMATS.values() for kind in kinds}
        if set(self.supported_block_kinds) - known_kinds:
            raise ValueError("supported_block_kinds contains unknown kinds")
        for name in ("max_units", "max_payload_bytes", "max_structured_items", "max_nesting_depth"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.max_nesting_depth > 900:
            raise ValueError("max_nesting_depth cannot exceed 900")


@dataclass(frozen=True)
class ContentExtractionResult:
    projection: ContentProjection
    status: str
    errors: list[ErrorInfo]
    policy_name: str
    policy_version: str


class _InvalidData(ValueError):
    pass


class _LimitExceeded(Exception):
    pass


def _copy_json(value: Any, *, max_depth: int, max_bytes: int) -> tuple[Any, int]:
    """Validate bounded JSON without relying on mutated model internals."""
    root: list[Any] = [None]
    stack: list[tuple[Any, int, bool, Any, Any]] = [(value, 0, False, root, 0)]
    active: set[int] = set()
    size = 0
    while stack:
        item, depth, leaving, parent, key = stack.pop()
        if leaving:
            active.remove(id(item))
            continue
        if depth > max_depth:
            raise _LimitExceeded("nesting depth")
        if isinstance(item, (dict, list)):
            if id(item) in active:
                raise _InvalidData("cyclic JSON value")
            active.add(id(item))
            stack.append((item, depth, True, None, None))
            size += 2
            if isinstance(item, dict):
                if any(not isinstance(key, str) for key in item):
                    raise _InvalidData("non-string JSON key")
                copied: Any = dict.fromkeys(item)
                parent[key] = copied
                for child_key, child in item.items():
                    size += len(json.dumps(child_key, ensure_ascii=True)) + 2
                    stack.append((child, depth + 1, False, copied, child_key))
            else:
                size += max(0, len(item) - 1)
                copied = [None] * len(item)
                parent[key] = copied
                stack.extend((child, depth + 1, False, copied, child_index) for child_index, child in enumerate(item))
        elif item is None or type(item) in (str, bool, int, float):
            if type(item) is float and not math.isfinite(item):
                raise _InvalidData("non-finite JSON number")
            try:
                size += len(json.dumps(item, ensure_ascii=True, allow_nan=False))
            except (ValueError, OverflowError) as exc:
                raise _InvalidData("invalid JSON value") from exc
            parent[key] = item
        else:
            raise _InvalidData("non-JSON value")
        if size > max_bytes:
            raise _LimitExceeded("payload bytes")
    return root[0], size


def _valid_table_rows(item: dict[str, Any], parser: str) -> bool:
    rows = item.get("rows")
    if not isinstance(rows, list):
        return False
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("cells"), list):
            return False
        for cell in row["cells"]:
            if not isinstance(cell, dict):
                return False
            if parser in {"html", "docx"} and not isinstance(cell.get("text"), str):
                return False
            if parser == "csv" and not isinstance(cell.get("value"), str):
                return False
            if parser == "xlsx" and "value" not in cell:
                return False
    return True


class _Extractor:
    def __init__(self, raw: RawExtraction, policy: ContentExtractionPolicy) -> None:
        self.raw = raw
        self.policy = policy
        self.units: list[ContentUnit] = []
        self.errors = [ErrorInfo.from_dict(error.to_dict()) for error in raw.errors]
        self.payload_bytes = 0
        self.structured_items = 0
        self.incomplete = raw.extraction_status in {"partial_success", "failed"} or bool(raw.errors)
        self.limited = False
        self.represented_headings: set[tuple[int, int]] = set()
        self.document_locators: dict[int, Any] = {}

    def diagnostic(self, code: str, message: str, path: list[Any], *, severity: str = "warning", extent: tuple[int, int] | None = None) -> None:
        self.errors.append(ErrorInfo(
            error_code=code, message=message, stage="extract",
            severity=severity, recoverable=True,
            locator={"raw_path": path, **({"start": extent[0], "end": extent[1]} if extent else {})},
        ))
        if code != "CONTENT_SYNTHETIC_SEPARATOR":
            self.incomplete = True

    def emit(
        self, document: RawExtractionDocument, kind: str, path: list[Any],
        *, text: str | None = None, data: Any = None, item_locator: Any = None,
        block: dict[str, Any] | None = None, fallback: dict[str, Any] | None = None,
    ) -> None:
        if self.limited:
            return
        if len(self.units) >= self.policy.max_units:
            self.limit(path, "unit count")
            return
        try:
            remaining = self.policy.max_payload_bytes - self.payload_bytes
            copied_data, data_size = _copy_json(
                data, max_depth=self.policy.max_nesting_depth, max_bytes=remaining,
            )
            text_size = len(text.encode("utf-8")) if text is not None else 0
            if text_size + data_size > remaining:
                raise _LimitExceeded("payload bytes")
            locator, locator_size = _copy_json({
                "version": "1",
                "document_locator": self.document_locators[path[1]],
                "item_locator": item_locator,
                "raw_path": path,
                **({"block": block} if block is not None else {}),
                **({"fallback": fallback} if fallback is not None else {}),
            }, max_depth=self.policy.max_nesting_depth, max_bytes=remaining - text_size - data_size)
            identity = json.dumps([
                self.policy.name, self.policy.version, self.raw.source.resource_id,
                document.document_id, kind, path, fallback,
            ], ensure_ascii=True, separators=(",", ":"), sort_keys=True)
            unit = ContentUnit(
                content_id=str(uuid5(CONTENT_ID_NAMESPACE, identity)),
                kind=kind, text=text, data=copied_data, locator=locator,
                source_document_id=document.document_id,
            )
        except (_LimitExceeded, RecursionError) as exc:
            self.limit(path, str(exc))
            return
        except (TypeError, ValueError, UnicodeError):
            self.diagnostic("CONTENT_INVALID_ITEM", "Invalid content or locator; item not projected", path, severity="error")
            return
        self.units.append(unit)
        self.payload_bytes += text_size + data_size + locator_size

    def limit(self, path: list[Any], reason: str) -> None:
        self.limited = True
        self.diagnostic(
            "CONTENT_RESOURCE_LIMIT",
            f"Projection stopped at {reason} limit; this item and subsequent items were not processed",
            path, severity="error",
        )

    def fallback(self, document: RawExtractionDocument, index: int, start: int, end: int, reason: str) -> None:
        path: list[Any] = ["documents", index, "text"]
        if not isinstance(document.text, str):
            raise ValueError("fallback requires document text")
        self.emit(
            document, "text", path, text=document.text[start:end],
            fallback={"start": start, "end": end, "reason": reason},
        )

    def text_units(self, document: RawExtractionDocument, index: int, parser: str) -> None:
        base: list[Any] = ["documents", index]
        if document.text is None:
            self.diagnostic("CONTENT_COVERAGE_UNKNOWN", "Document text is null; text coverage cannot be determined", base + ["text"])
            return
        if not isinstance(document.text, str):
            self.diagnostic("CONTENT_INVALID_TEXT", "Document text is not a string", base + ["text"], severity="error")
            return
        if not isinstance(document.blocks, list):
            self.diagnostic("CONTENT_INVALID_BLOCK", "Blocks are not an array; using document text", base + ["blocks"], severity="error")
            self.fallback(document, index, 0, len(document.text), "invalid_blocks")
            return

        invalid: list[list[Any]] = []
        previous_end = 0
        for block_index, block in enumerate(document.blocks):
            path = base + ["blocks", block_index]
            if not isinstance(block, dict):
                invalid.append(path)
                continue
            start, end = block.get("start"), block.get("end")
            kind = block.get("kind")
            if isinstance(kind, str) and (
                kind not in _FORMATS[parser][2] or kind not in self.policy.supported_block_kinds
            ):
                self.diagnostic("CONTENT_UNSUPPORTED_BLOCK", "Block kind is not supported by this policy", path, severity="error")
            provenance = {key: block[key] for key in ("block_id", "kind", "source", "start", "end", "engine", "language_hints", "locator") if key in block}
            try:
                _copy_json(provenance, max_depth=self.policy.max_nesting_depth, max_bytes=self.policy.max_payload_bytes)
            except _InvalidData:
                invalid.append(path)
                continue
            except _LimitExceeded as exc:
                self.limit(path, str(exc))
                return
            if (
                type(start) is not int or type(end) is not int
                or start < previous_end or start > end or end > len(document.text)
                or not isinstance(kind, str)
                or kind not in _FORMATS[parser][2]
                or kind not in self.policy.supported_block_kinds
                or any(key in block and (not isinstance(block[key], str) or not block[key].strip()) for key in ("block_id", "source"))
                or ("locator" in block and block["locator"] is not None and not isinstance(block["locator"], dict))
            ):
                invalid.append(path)
            else:
                previous_end = end
        if invalid:
            for path in invalid:
                self.diagnostic("CONTENT_INVALID_BLOCK", "Invalid, unsupported, overlapping or out-of-order block; using document text", path, severity="error")
            self.fallback(document, index, 0, len(document.text), "invalid_blocks")
            return

        headings: dict[str, list[tuple[int, dict[str, Any]]]] = {}
        block_heading_counts: dict[str, int] = {}
        if parser in {"html", "docx"} and isinstance(document.structured_data, list):
            preceding_tables = len(document.tables) if isinstance(document.tables, list) else 0
            available_headings = max(0, self.policy.max_structured_items - self.structured_items - preceding_tables)
            for item_index, item in enumerate(document.structured_data):
                if item_index >= available_headings:
                    break
                if isinstance(item, dict) and item.get("kind") == "heading" and isinstance(item.get("locator"), dict):
                    try:
                        key = json.dumps(item["locator"], sort_keys=True, ensure_ascii=True)
                    except (TypeError, ValueError, RecursionError):
                        continue
                    headings.setdefault(key, []).append((item_index, item))
            for block in document.blocks:
                if block["kind"] == "heading" and isinstance(block.get("locator"), dict):
                    try:
                        key = json.dumps(block["locator"], sort_keys=True, ensure_ascii=True)
                    except (TypeError, ValueError, RecursionError):
                        continue
                    block_heading_counts[key] = block_heading_counts.get(key, 0) + 1
        position = 0
        for block_index, block in enumerate(document.blocks):
            start, end = block["start"], block["end"]
            if position < start:
                self.gap(document, index, parser, position, start, block_index)
            path = base + ["blocks", block_index]
            provenance = {key: block[key] for key in ("block_id", "kind", "source", "start", "end", "engine", "language_hints") if key in block}
            represented_heading = None
            if block["kind"] == "heading" and isinstance(block.get("locator"), dict):
                try:
                    key = json.dumps(block["locator"], sort_keys=True, ensure_ascii=True)
                except (TypeError, ValueError, RecursionError):
                    key = ""
                candidates = headings.get(key, [])
                if block_heading_counts.get(key) == 1 and len(candidates) == 1:
                    item_index, item = candidates[0]
                    if item.get("text") == document.text[start:end]:
                        try:
                            heading, _ = _copy_json(item, max_depth=self.policy.max_nesting_depth, max_bytes=self.policy.max_payload_bytes)
                        except (_InvalidData, _LimitExceeded):
                            pass
                        else:
                            provenance["heading"] = {"raw_path": base + ["structured_data", item_index], "item": heading}
                            represented_heading = (index, item_index)
            before = len(self.units)
            self.emit(document, "text", path, text=document.text[start:end], item_locator=block.get("locator"), block=provenance)
            if len(self.units) > before and represented_heading is not None:
                self.represented_headings.add(represented_heading)
            position = end
            if self.limited:
                return
        if position < len(document.text):
            self.gap(document, index, parser, position, len(document.text), len(document.blocks))

    def gap(self, document: RawExtractionDocument, index: int, parser: str, start: int, end: int, next_block: int) -> None:
        blocks = document.blocks
        if not isinstance(document.text, str):
            raise ValueError("coverage gap requires document text")
        separator = (
            document.text[start:end] == "\n" and 0 < next_block < len(blocks)
            and (
                parser in {"html", "docx", "xlsx"}
                or (parser == "pdf" and blocks[next_block - 1].get("kind") == "page_text"
                    and blocks[next_block - 1].get("source") == "text_layer"
                    and blocks[next_block - 1].get("start") == 0
                    and start > 0 and not document.text[start - 1].isspace()
                    and blocks[next_block].get("kind") == "ocr_text"
                    and blocks[next_block].get("source") == "ocr")
            )
        )
        reason = "synthetic_separator" if separator else "coverage_gap_unexpected"
        self.diagnostic(
            "CONTENT_SYNTHETIC_SEPARATOR" if separator else "CONTENT_COVERAGE_GAP_UNEXPECTED",
            "Uncovered text range retained as fallback",
            ["documents", index, "text"], extent=(start, end),
        )
        self.fallback(document, index, start, end, reason)

    def structured_units(self, document: RawExtractionDocument, index: int, parser: str) -> None:
        base: list[Any] = ["documents", index]
        for field in ("tables", "structured_data", "links"):
            items = getattr(document, field)
            if not isinstance(items, list):
                self.diagnostic("CONTENT_INVALID_ITEM", "Content collection is not an array", base + [field], severity="error")
                continue
            for item_index, item in enumerate(items):
                if self.limited:
                    return
                path = base + [field, item_index]
                if self.structured_items >= self.policy.max_structured_items:
                    self.limit(path, "structured item count")
                    return
                self.structured_items += 1
                if not isinstance(item, dict):
                    self.diagnostic("CONTENT_INVALID_ITEM", "Content item is not an object", path, severity="error")
                    continue
                kind = item.get("kind")
                recognized = True
                if field == "tables":
                    recognized = (
                        (parser in {"html", "docx"} and kind is None)
                        or (parser == "xlsx" and kind == "worksheet")
                        or (parser == "csv" and kind == "csv")
                    )
                    valid = recognized and _valid_table_rows(item, parser)
                    unit_kind = "table"
                elif field == "links":
                    recognized = parser == "html"
                    valid = recognized and isinstance(item.get("href"), str) and isinstance(item.get("text"), str)
                    unit_kind = "structured_data"
                else:
                    recognized = (
                        (parser == "json" and kind == "json_value")
                        or (parser == "xlsx" and kind == "worksheet")
                        or (parser in {"html", "docx"} and kind == "heading")
                    )
                    valid = recognized and (kind != "json_value" or "value" in item)
                    unit_kind = "structured_data"
                    if valid and kind == "heading":
                        if (index, item_index) in self.represented_headings:
                            continue
                        self.diagnostic("CONTENT_HEADING_RELATION_UNKNOWN", "Heading relation to a text block is ambiguous; structured item retained", path)
                if not valid:
                    self.diagnostic(
                        "CONTENT_INVALID_ITEM" if recognized else "CONTENT_UNSUPPORTED_ITEM",
                        "Invalid content item; item not projected" if recognized else "Unsupported content item; item not projected",
                        path, severity="error",
                    )
                    continue
                locator = item.get("locator")
                if locator is not None and not isinstance(locator, dict):
                    self.diagnostic("CONTENT_INVALID_ITEM", "Item locator is not an object", path, severity="error")
                    continue
                self.emit(document, unit_kind, path, data=item, item_locator=locator)

def extract_content(
    raw_extraction: RawExtraction, *, policy: ContentExtractionPolicy,
) -> ContentExtractionResult:
    """Project supported parser output without modifying it or reading files."""
    if not isinstance(raw_extraction, RawExtraction):
        raise TypeError("raw_extraction must be RawExtraction")
    if not isinstance(policy, ContentExtractionPolicy):
        raise TypeError("policy must be ContentExtractionPolicy")
    if not isinstance(raw_extraction.documents, list) or not isinstance(raw_extraction.errors, list):
        raise ValueError("raw_extraction documents and errors must be lists")
    if any(not isinstance(error, ErrorInfo) for error in raw_extraction.errors):
        raise ValueError("raw_extraction errors must contain ErrorInfo values")
    if raw_extraction.extraction_status not in {"success", "partial_success", "failed", "unsupported"}:
        raise ValueError("invalid parser extraction status")
    extractor = _Extractor(raw_extraction, policy)
    parser = raw_extraction.parser.name
    if raw_extraction.extraction_status == "unsupported":
        extractor.diagnostic("CONTENT_PARSER_UNSUPPORTED", "Parser result is unsupported; content was not projected", ["extraction_status"])
        status = "skipped"
    elif parser not in _FORMATS or parser not in policy.supported_parsers:
        extractor.diagnostic("CONTENT_PARSER_UNSUPPORTED", "Parser is not supported by this policy", ["parser"])
        status = "skipped"
    elif raw_extraction.parser.version != _FORMATS[parser][0]:
        extractor.diagnostic("CONTENT_PARSER_VERSION_UNSUPPORTED", "Parser version is not supported", ["parser", "version"])
        status = "skipped"
    else:
        seen: set[str] = set()
        for index, document in enumerate(raw_extraction.documents):
            if extractor.limited:
                break
            path: list[Any] = ["documents", index]
            if (
                not isinstance(document, RawExtractionDocument)
                or not isinstance(document.document_id, str)
                or not document.document_id.strip()
                or document.document_id in seen
            ):
                extractor.diagnostic("CONTENT_INVALID_DOCUMENT", "Invalid or duplicate document identity; document not projected", path, severity="error")
                continue
            seen.add(document.document_id)
            if document.kind != _FORMATS[parser][1]:
                extractor.diagnostic("CONTENT_UNSUPPORTED_DOCUMENT", "Document kind is not supported by parser policy", path, severity="error")
                continue
            try:
                if document.locator is not None and not isinstance(document.locator, dict):
                    raise _InvalidData("document locator must be an object")
                locator, _ = _copy_json(document.locator, max_depth=policy.max_nesting_depth, max_bytes=policy.max_payload_bytes)
            except _InvalidData:
                extractor.diagnostic("CONTENT_INVALID_LOCATOR", "Document locator is invalid; retaining content without it", path + ["locator"], severity="error")
                locator = None
            except _LimitExceeded as exc:
                extractor.limit(path + ["locator"], str(exc))
                break
            extractor.document_locators[index] = locator
            extractor.text_units(document, index, parser)
            extractor.structured_units(document, index, parser)
        if extractor.incomplete:
            status = "partial_success" if extractor.units else "failed"
        else:
            status = "success"
    return ContentExtractionResult(
        projection=ContentProjection(extractor.units), status=status,
        errors=extractor.errors, policy_name=policy.name, policy_version=policy.version,
    )


__all__ = [
    "CONTENT_ID_NAMESPACE", "ContentExtractionPolicy", "ContentExtractionResult", "extract_content",
]
