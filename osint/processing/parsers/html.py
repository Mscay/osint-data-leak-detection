"""HTML text and structure extraction using Python's built-in HTML parser."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from bs4 import BeautifulSoup
from bs4.element import Comment, NavigableString, Tag

from osint.processing.models import (
    CollectionInput,
    ErrorInfo,
    ParserInfo,
    RawExtraction,
    RawExtractionDocument,
    RawExtractionSource,
)
from osint.processing.parsers.base import (
    Parser,
    known_resource_type_conflicts,
    parser_metadata_matches,
)
from osint.processing.parsers.decoder import Decoder, DecodingError
from osint.processing.parsers.text_base import MAX_TEXT_FILE_BYTES


_HTML_VERSION = "1.2.0"
_HTML_RESOURCE_TYPES = ("html", "htm")
_HTML_MIME_TYPES = ("text/html", "application/xhtml+xml")
MAX_TABLE_ROWS = 500
MAX_TABLE_COLUMNS = 128
MAX_TABLE_GRID_CELLS = 10_000
MAX_TABLE_ROWSPAN = MAX_TABLE_ROWS
MAX_TABLE_COLSPAN = MAX_TABLE_COLUMNS
_TEXT_TAGS = ("h1", "h2", "h3", "h4", "h5", "h6", "p")
_REMOVED_TAGS = ("script", "style", "noscript", "template")
# Elements whose subtree is never searched for comments or inline scripts.
_NON_CONTENT_TAGS = ("style", "noscript", "template")
# Inline scripts and HTML comments are emitted as extra text blocks after the
# body blocks. One block is capped so that a single minified library cannot
# dominate scan time; an oversized one is skipped and reported.
MAX_EXTRA_BLOCK_CHARS = 500_000
MAX_EXTRA_BLOCKS = 2_000
_LEADING_BLANK_LINES = re.compile(r"\A(?:[ \t]*\n)+")
_BLOCK_TAGS = frozenset({
    "address", "article", "aside", "blockquote", "body", "br", "caption",
    "dd", "details", "div", "dl", "dt", "fieldset", "figcaption", "figure",
    "footer", "form", "header", "head", "hr", "html", "legend", "li", "main",
    "nav", "ol", "pre", "section", "summary", "table", "tbody", "td", "tfoot",
    "th", "thead", "title", "tr", "ul",
})
_PUNCTUATION_WITHOUT_PRECEDING_SPACE = re.compile(r"\s+([,.;:!?%…])")


class HTMLParser(Parser):
    """Extract HTML text and structure from a collected local file."""

    def __init__(self, base_dir: str | Path | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir is not None else Path.cwd()
        if not self.base_dir.is_absolute():
            raise ValueError("base_dir must be an absolute path")
        self.base_dir = self.base_dir.resolve()

    @property
    def name(self) -> str:
        return "html"

    @property
    def version(self) -> str:
        return _HTML_VERSION

    @property
    def supported_resource_types(self) -> tuple[str, ...]:
        return _HTML_RESOURCE_TYPES

    @property
    def supported_mime_types(self) -> tuple[str, ...]:
        return _HTML_MIME_TYPES

    def _parse_resource(
        self,
        resource: CollectionInput,
        *,
        resource_id: str,
    ) -> RawExtraction:
        source = self._source(resource, resource_id)
        metadata_error = self._metadata_error(resource)
        if metadata_error is not None:
            return self._result(
                source,
                status="unsupported",
                errors=[self._error(
                    "HTML_UNSUPPORTED_RESOURCE_METADATA",
                    metadata_error,
                    severity="error",
                    recoverable=False,
                )],
            )

        assert resource.storage_path is not None
        path = Path(resource.storage_path)
        if not path.is_absolute():
            path = self.base_dir / path
        try:
            resolved_path = path.resolve(strict=True)
            if not resolved_path.is_file():
                return self._failed(
                    source,
                    "HTML_FILE_ACCESS_DENIED",
                    "The collected HTML path is not a regular file",
                    recoverable=False,
                )
            with resolved_path.open("rb") as file:
                raw_content = file.read(MAX_TEXT_FILE_BYTES + 1)
        except FileNotFoundError:
            return self._failed(
                source,
                "HTML_FILE_NOT_FOUND",
                "The collected HTML file does not exist",
                recoverable=True,
            )
        except PermissionError:
            return self._failed(
                source,
                "HTML_FILE_ACCESS_DENIED",
                "The collected HTML file cannot be read",
                recoverable=True,
            )
        except (OSError, RuntimeError, ValueError):
            return self._failed(
                source,
                "HTML_FILE_ACCESS_DENIED",
                "The collected HTML path cannot be resolved or accessed",
                recoverable=True,
            )

        if len(raw_content) > MAX_TEXT_FILE_BYTES:
            return self._failed(
                source,
                "HTML_RESOURCE_LIMIT_EXCEEDED",
                f"The collected HTML file exceeds {MAX_TEXT_FILE_BYTES} bytes",
                recoverable=False,
            )

        if self._is_non_html_binary(raw_content):
            return self._failed(
                source,
                "HTML_INVALID_FORMAT",
                "The collected file content is not HTML text",
                recoverable=False,
            )

        try:
            decoded = Decoder.decode(
                raw_content,
                content_type=resource.content_type,
                format_hint="html",
            )
        except DecodingError as exc:
            suffix = {
                "invalid_charset_metadata": "INVALID_CHARSET_METADATA",
                "unsupported_encoding": "UNSUPPORTED_ENCODING",
                "invalid_encoding": "INVALID_ENCODING",
                "binary_content": "INVALID_FORMAT",
            }[exc.code]
            return self._failed(
                source,
                f"HTML_{suffix}",
                str(exc),
                recoverable=False,
            )
        content = decoded.text
        soup = BeautifulSoup(content, "html.parser")
        extras, extra_warnings = self._collect_extras(soup)
        for tag in soup.find_all(_REMOVED_TAGS):
            tag.decompose()

        title_tag = soup.find("title")
        title = self._element_text(title_tag) if title_tag else ""
        blocks, structured_data, text = self._extract_text_blocks(soup, extras)
        links = self._extract_links(soup)
        tables, table_warnings = self._extract_tables(soup)

        errors: list[ErrorInfo] = []
        if decoded.encoding_source == "fallback" and decoded.encoding == "cp1252":
            errors.append(self._error(
                "HTML_ENCODING_FALLBACK_UNCERTAIN",
                "Undeclared non-UTF-8 HTML was decoded as cp1252; "
                "the original encoding is uncertain",
                severity="warning",
                recoverable=True,
            ))
        if decoded.nul_removed:
            errors.append(self._error(
                "HTML_NUL_CHARACTERS_REMOVED",
                f"{decoded.nul_removed} NUL character(s) were removed from the HTML "
                "text before parsing",
                severity="warning",
                recoverable=True,
            ))
        errors.extend(
            self._error(
                warning["code"],
                warning["message"],
                severity="warning",
                recoverable=True,
                locator=warning["locator"],
            )
            for warning in [*table_warnings, *extra_warnings]
        )

        document = RawExtractionDocument(
            document_id="document-1",
            kind="html_document",
            ordinal=1,
            locator={"document": 1},
            text=text,
            blocks=blocks,
            tables=tables,
            links=links,
            structured_data=structured_data,
        )
        return self._result(
            source,
            status="success",
            documents=[document],
            metadata={
                "title": title,
                "title_locator": (
                    {"element": "title", "index": 1}
                    if title_tag is not None
                    else None
                ),
                "encoding": decoded.encoding,
                "encoding_source": decoded.encoding_source,
                "encoding_confidence": (
                    "low"
                    if decoded.encoding_source == "fallback"
                    and decoded.encoding == "cp1252"
                    else "declared"
                    if decoded.encoding_source in {"http_charset", "html_meta"}
                    else "high"
                ),
            },
            errors=errors,
        )

    @staticmethod
    def _metadata_error(resource: CollectionInput) -> str | None:
        type_matches, mime_matches = parser_metadata_matches(
            resource,
            _HTML_RESOURCE_TYPES,
            _HTML_MIME_TYPES,
        )
        if (
            resource.resource_type is not None
            and not type_matches
            and (
                not mime_matches
                or known_resource_type_conflicts(
                    resource.resource_type, _HTML_RESOURCE_TYPES
                )
            )
        ):
            return "Collection resource_type is not html or htm"
        if resource.content_type is not None and not mime_matches:
            return "Collection content_type is not a supported HTML MIME type"
        return None

    @staticmethod
    def _is_non_html_binary(content: bytes) -> bool:
        return Decoder._has_binary_signature(content)

    @staticmethod
    def _preserved_text(value: str) -> str:
        """Keep line structure: LF newlines, no leading blank lines, no tail."""
        value = value.replace("\r\n", "\n").replace("\r", "\n")
        value = _LEADING_BLANK_LINES.sub("", value).rstrip()
        if "\n" not in value:
            value = value.strip()
        return value

    @staticmethod
    def _raw_text(element: Tag) -> str:
        """Text nodes of an element in document order, comments excluded."""
        return "".join(
            str(child)
            for child in element.find_all(string=True)
            if not isinstance(child, Comment)
        )

    @classmethod
    def _collect_extras(
        cls,
        soup: BeautifulSoup,
    ) -> tuple[list[tuple[str, str, int]], list[dict[str, Any]]]:
        """Collect HTML comments and inline scripts in document order.

        Must run before the removed tags are decomposed. Returns
        ``(tag_name, text, source_index)`` triples with tag_name "comment" or "script" and
        warnings for items that were skipped because of size limits.
        """
        extras: list[tuple[str, str, int]] = []
        warnings: list[dict[str, Any]] = []
        counts = {"comment": 0, "script": 0}
        limit_reported = False

        for node in list(soup.descendants):
            if isinstance(node, Comment):
                name = "comment"
                if any(
                    parent.name in _REMOVED_TAGS for parent in node.parents
                ):
                    continue
                value = cls._preserved_text(str(node))
            elif isinstance(node, Tag) and node.name == "script":
                name = "script"
                if any(
                    parent.name in _NON_CONTENT_TAGS for parent in node.parents
                ):
                    continue
                value = cls._preserved_text("".join(
                    str(child)
                    for child in node.children
                    if isinstance(child, NavigableString)
                    and not isinstance(child, Comment)
                ))
            else:
                continue
            if not value:
                continue
            counts[name] += 1
            locator = {"element": name, "index": counts[name]}
            if len(value) > MAX_EXTRA_BLOCK_CHARS:
                warnings.append({
                    "code": "HTML_EXTRA_BLOCK_TOO_LARGE",
                    "message": (
                        f"Inline {name} {counts[name]} exceeds "
                        f"{MAX_EXTRA_BLOCK_CHARS} characters and was not scanned"
                    ),
                    "locator": locator,
                })
                continue
            if len(extras) >= MAX_EXTRA_BLOCKS:
                if not limit_reported:
                    limit_reported = True
                    warnings.append({
                        "code": "HTML_EXTRA_BLOCKS_LIMIT_EXCEEDED",
                        "message": (
                            f"More than {MAX_EXTRA_BLOCKS} comments and "
                            "scripts; the remainder were not scanned"
                        ),
                        "locator": locator,
                    })
                continue
            extras.append((name, value, counts[name]))
        return extras, warnings

    @staticmethod
    def _normalized_text(value: str) -> str:
        normalized = " ".join(value.split())
        return _PUNCTUATION_WITHOUT_PRECEDING_SPACE.sub(r"\1", normalized)

    @classmethod
    def _element_text(
        cls,
        element: Tag,
        *,
        table: Tag | None = None,
    ) -> str:
        text_nodes = []
        for value in element.find_all(string=True):
            if isinstance(value, Comment):
                continue
            if table is not None and value.find_parent("table") is not table:
                continue
            text_nodes.append(str(value))
        return cls._normalized_text("".join(text_nodes))

    @classmethod
    def _extract_text_blocks(
        cls,
        soup: BeautifulSoup,
        extras: list[tuple[str, str, int]] | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
        pieces: list[str] = []
        blocks: list[dict[str, Any]] = []
        structured_data: list[dict[str, Any]] = []
        tag_indices: dict[str, int] = {}
        text_length = 0

        def append_block(tag_name: str, value: str, kind: str) -> None:
            nonlocal text_length
            if not value:
                return
            tag_index = tag_indices.get(tag_name, 0) + 1
            tag_indices[tag_name] = tag_index
            if pieces:
                text_length += 1
            start = text_length
            pieces.append(value)
            text_length += len(value)
            locator = {"element": tag_name, "index": tag_index}
            if kind == "heading":
                structured_data.append({
                    "kind": "heading",
                    "level": int(tag_name[1]),
                    "text": value,
                    "locator": locator,
                })
            blocks.append({
                "block_id": f"{tag_name}-{tag_index}",
                "kind": kind,
                "source": "html",
                "tag": tag_name,
                "element_index": tag_index,
                "start": start,
                "end": text_length,
                "locator": locator,
            })

        pending_text: list[str] = []

        def flush_body_text() -> None:
            if not pending_text:
                return
            value = cls._normalized_text("".join(pending_text))
            pending_text.clear()
            append_block("body", value, "body_text")

        def visit(node: Any) -> None:
            if isinstance(node, Comment):
                return
            if isinstance(node, NavigableString):
                pending_text.append(str(node))
                return
            if not isinstance(node, Tag):
                return

            tag_name = node.name.lower()
            if tag_name in {"head", "title"}:
                flush_body_text()
                return
            if tag_name in _TEXT_TAGS:
                flush_body_text()
                kind = "heading" if tag_name.startswith("h") else "paragraph"
                append_block(tag_name, cls._element_text(node), kind)
                return
            if tag_name == "pre":
                flush_body_text()
                append_block(
                    "pre",
                    cls._preserved_text(cls._raw_text(node)),
                    "body_text",
                )
                return
            if tag_name in _BLOCK_TAGS:
                flush_body_text()
                for child in node.children:
                    visit(child)
                flush_body_text()
                return
            for child in node.children:
                visit(child)

        body = soup.body or soup
        for child in body.children:
            visit(child)
        flush_body_text()
        for extra_name, extra_value, extra_index in extras or ():
            # Index = position among non-empty items in the source, so it
            # matches the locator of a skipped-item warning.
            tag_indices[extra_name] = extra_index - 1
            append_block(extra_name, extra_value, "body_text")
        return blocks, structured_data, "\n".join(pieces)

    @classmethod
    def _extract_links(cls, soup: BeautifulSoup) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        for index, anchor in enumerate(soup.find_all("a", href=True), start=1):
            href = anchor.get("href")
            if not isinstance(href, str):
                continue
            links.append({
                "href": href,
                "text": cls._element_text(anchor),
                "locator": {"element": "a", "index": index},
            })
        return links

    @classmethod
    def _extract_tables(
        cls,
        soup: BeautifulSoup,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        tables: list[dict[str, Any]] = []
        warnings: list[dict[str, Any]] = []
        for table_index, table in enumerate(soup.find_all("table"), start=1):
            rows: list[dict[str, Any]] = []
            grid: list[list[dict[str, Any] | None]] = []
            warning_codes: set[str] = set()
            row_index = 0
            total_source_cells = 0
            current_grid_slots = 0
            for row in cls._table_rows(table):
                if row_index >= MAX_TABLE_ROWS:
                    warning_codes.add("HTML_TABLE_LIMIT_EXCEEDED")
                    break
                row_index += 1
                zero_based_row = row_index - 1
                row_cells: list[dict[str, Any]] = []
                column_index = 0
                for cell_index, cell in enumerate(cls._table_cells(row, table), start=1):
                    if total_source_cells >= MAX_TABLE_GRID_CELLS:
                        warning_codes.add("HTML_TABLE_LIMIT_EXCEEDED")
                        break
                    total_source_cells += 1

                    rowspan = cls._span(
                        cell.get("rowspan"),
                        maximum=MAX_TABLE_ROWSPAN,
                        warning_codes=warning_codes,
                    )
                    colspan = cls._span(
                        cell.get("colspan"),
                        maximum=MAX_TABLE_COLSPAN,
                        warning_codes=warning_codes,
                    )
                    if zero_based_row + rowspan > MAX_TABLE_ROWS:
                        rowspan = 1
                        warning_codes.add("HTML_TABLE_LIMIT_EXCEEDED")
                    cell_text = cls._element_text(cell, table=table)
                    while column_index < MAX_TABLE_COLUMNS:
                        end_column = column_index + colspan
                        if end_column > MAX_TABLE_COLUMNS:
                            break
                        occupied = (
                            zero_based_row < len(grid)
                            and any(
                                index < len(grid[zero_based_row])
                                and grid[zero_based_row][index] is not None
                                for index in range(column_index, end_column)
                            )
                        )
                        if not occupied:
                            break
                        column_index += 1

                    cell_data = {
                        "text": cell_text,
                        "tag": cell.name,
                        "row_index": row_index,
                        "cell_index": cell_index,
                        "column_index": column_index + 1,
                        "rowspan": rowspan,
                        "colspan": colspan,
                        "header": cell.name == "th",
                        "locator": {
                            "element": "table",
                            "table_index": table_index,
                            "row_index": row_index,
                            "cell_index": cell_index,
                        },
                    }
                    raw_rowspan = cell.get("rowspan")
                    raw_colspan = cell.get("colspan")
                    if raw_rowspan is not None and (
                        cls._invalid_span(raw_rowspan, MAX_TABLE_ROWSPAN)
                        or zero_based_row + int(rowspan) > MAX_TABLE_ROWS
                    ):
                        cell_data["declared_rowspan"] = raw_rowspan
                    if raw_colspan is not None and cls._invalid_span(
                        raw_colspan, MAX_TABLE_COLSPAN
                    ):
                        cell_data["declared_colspan"] = raw_colspan

                    can_place = column_index + colspan <= MAX_TABLE_COLUMNS
                    target_rows = range(zero_based_row, zero_based_row + rowspan)
                    required_slots = 0
                    if can_place:
                        for target_row in target_rows:
                            current_width = len(grid[target_row]) if target_row < len(grid) else 0
                            required_slots += max(0, column_index + colspan - current_width)
                    if (
                        not can_place
                        or current_grid_slots + required_slots > MAX_TABLE_GRID_CELLS
                    ):
                        cell_data["grid_omitted"] = True
                        warning_codes.add("HTML_TABLE_LIMIT_EXCEEDED")
                    else:
                        for target_row in target_rows:
                            while len(grid) <= target_row:
                                grid.append([])
                            while len(grid[target_row]) < column_index + colspan:
                                grid[target_row].append(None)
                            for target_column in range(column_index, column_index + colspan):
                                if grid[target_row][target_column] is None:
                                    grid[target_row][target_column] = {
                                        "cell_index": cell_index,
                                        "text": (
                                            cell_text
                                            if target_row == zero_based_row
                                            and target_column == column_index
                                            else None
                                        ),
                                        "covered": (
                                            target_row != zero_based_row
                                            or target_column != column_index
                                        ),
                                    }
                        current_grid_slots += required_slots
                    row_cells.append(cell_data)
                    column_index += colspan
                in_thead = row.find_parent("thead") is not None
                rows.append({
                    "row_index": row_index,
                    "header": in_thead or any(cell["header"] for cell in row_cells),
                    "cells": row_cells,
                })
            caption = next(
                (
                    candidate for candidate in table.find_all("caption")
                    if candidate.find_parent("table") is table
                ),
                None,
            )
            tables.append({
                "table_index": table_index,
                "locator": {"element": "table", "table_index": table_index},
                "caption": (
                    cls._element_text(caption, table=table)
                    if caption is not None
                    else None
                ),
                "caption_locator": (
                    {"element": "caption", "table_index": table_index}
                    if caption is not None
                    else None
                ),
                "rows": rows,
                "grid": grid,
            })
            for warning_code in sorted(warning_codes):
                message = (
                    f"Table {table_index} contains an invalid rowspan or colspan; "
                    "the affected span was treated as 1"
                    if warning_code == "HTML_TABLE_INVALID_SPAN"
                    else (
                        f"Table {table_index} exceeded an extraction limit; "
                        "its grid or rows may be incomplete"
                    )
                )
                warnings.append({
                    "code": warning_code,
                    "message": message,
                    "locator": {"element": "table", "table_index": table_index},
                })
        return tables, warnings

    @classmethod
    def _table_rows(cls, table: Tag):
        for node in table.descendants:
            if (
                isinstance(node, Tag)
                and node.name == "tr"
                and node.find_parent("table") is table
            ):
                yield node

    @classmethod
    def _table_cells(cls, row: Tag, table: Tag):
        for node in row.descendants:
            if (
                isinstance(node, Tag)
                and node.name in {"th", "td"}
                and node.find_parent("tr") is row
                and node.find_parent("table") is table
            ):
                yield node

    @staticmethod
    def _span(
        value: Any,
        *,
        maximum: int,
        warning_codes: set[str],
    ) -> int:
        if value is None:
            return 1
        try:
            span = int(value)
        except (TypeError, ValueError):
            warning_codes.add("HTML_TABLE_INVALID_SPAN")
            return 1
        if span < 1 or span > maximum:
            warning_codes.add("HTML_TABLE_INVALID_SPAN")
            return 1
        return span

    @staticmethod
    def _invalid_span(value: Any, maximum: int) -> bool:
        try:
            span = int(value)
        except (TypeError, ValueError):
            return True
        return span < 1 or span > maximum

    @staticmethod
    def _source(resource: CollectionInput, resource_id: str) -> RawExtractionSource:
        return RawExtractionSource(
            resource_id=resource_id,
            file_type=resource.resource_type or "html",
            mime_type=resource.content_type or "text/html",
        )

    @staticmethod
    def _error(
        code: str,
        message: str,
        *,
        severity: str,
        recoverable: bool,
        locator: dict[str, Any] | None = None,
    ) -> ErrorInfo:
        return ErrorInfo(
            error_code=code,
            message=message,
            stage="parser",
            severity=severity,
            recoverable=recoverable,
            locator=locator,
        )

    def _failed(
        self,
        source: RawExtractionSource,
        code: str,
        message: str,
        *,
        recoverable: bool,
    ) -> RawExtraction:
        return self._result(
            source,
            status="failed",
            errors=[self._error(
                code,
                message,
                severity="error",
                recoverable=recoverable,
            )],
        )

    @staticmethod
    def _result(
        source: RawExtractionSource,
        *,
        status: str,
        documents: list[RawExtractionDocument] | None = None,
        metadata: dict[str, Any] | None = None,
        errors: list[ErrorInfo] | None = None,
    ) -> RawExtraction:
        return RawExtraction(
            source=source,
            parser=ParserInfo(name="html", version=_HTML_VERSION),
            extraction_status=status,
            documents=documents or [],
            metadata={"html": metadata or {}},
            errors=errors or [],
        )


__all__ = ["HTMLParser"]
