"""XLSX workbook and worksheet extraction."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta
import math
from pathlib import Path
import posixpath
import re
import zipfile
from typing import Any

from defusedxml.common import DefusedXmlException
from defusedxml import ElementTree as SafeElementTree
from openpyxl import load_workbook
from openpyxl.utils.exceptions import InvalidFileException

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
from osint.processing.parsers.office_utils import (
    MAX_XLSX_CELLS,
    MAX_XLSX_WORKSHEETS,
    OfficeInputError,
    resolve_office_path,
    validate_office_archive,
)


_XLSX_VERSION = "1.0.0"
_XLSX_MIME_TYPE = (
    "application/vnd.openxmlformats-officedocument."
    "spreadsheetml.sheet"
)
_WORKBOOK_NAMESPACE = (
    "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
)
_RELATIONSHIP_NAMESPACE = (
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
)
_CELL_REFERENCE = re.compile(r"^\$?([A-Z]{1,3})\$?([1-9][0-9]*)$")
_RANGE_REFERENCE = re.compile(
    r"^\$?([A-Z]{1,3})\$?([1-9][0-9]*):\$?([A-Z]{1,3})\$?([1-9][0-9]*)$"
)


class XLSXParser(Parser):
    """Extract worksheets, cell values, formulas, and workbook properties."""

    def __init__(self, base_dir: str | Path | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir is not None else Path.cwd()
        if not self.base_dir.is_absolute():
            raise ValueError("base_dir must be an absolute path")
        self.base_dir = self.base_dir.resolve()

    @property
    def name(self) -> str:
        return "xlsx"

    @property
    def version(self) -> str:
        return _XLSX_VERSION

    @property
    def supported_resource_types(self) -> tuple[str, ...]:
        return ("xlsx",)

    @property
    def supported_mime_types(self) -> tuple[str, ...]:
        return (_XLSX_MIME_TYPE,)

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
                    "XLSX_UNSUPPORTED_RESOURCE_METADATA",
                    metadata_error,
                    severity="error",
                    recoverable=False,
                )],
            )

        try:
            path = resolve_office_path(resource, self.base_dir, "XLSX")
            package_parts = validate_office_archive(
                path,
                "XLSX",
                ("[Content_Types].xml", "xl/workbook.xml"),
            )
            sheet_bounds = _inspect_workbook_package(path)
        except OfficeInputError as exc:
            return self._result(
                source,
                status=exc.status,
                errors=[self._error(
                    exc.code,
                    str(exc),
                    severity="error",
                    recoverable=exc.recoverable,
                )],
            )
        except (
            DefusedXmlException,
            zipfile.BadZipFile,
            OSError,
            ValueError,
            SafeElementTree.ParseError,
        ):
            return self._result(
                source,
                status="failed",
                errors=[self._error(
                    "XLSX_CORRUPT_FILE",
                    "The XLSX package contains invalid workbook or worksheet XML",
                    severity="error",
                    recoverable=False,
                )],
            )

        workbook = None
        try:
            workbook = load_workbook(
                filename=path,
                read_only=False,
                data_only=False,
                keep_links=False,
            )
            if len(workbook.worksheets) != len(sheet_bounds):
                raise ValueError("Worksheet package parts do not match workbook sheets")
            documents: list[RawExtractionDocument] = []
            for sheet_index, worksheet in enumerate(workbook.worksheets, start=1):
                max_row, max_column = sheet_bounds[sheet_index - 1]
                documents.append(
                    self._worksheet_document(worksheet, sheet_index, max_row, max_column)
                )
            metadata = _workbook_metadata(workbook)
            unsupported_parts = _unsupported_xlsx_parts(package_parts)
            warnings = []
            if unsupported_parts:
                warnings.append(self._error(
                    "XLSX_CONTENT_NOT_EXTRACTED",
                    "Some charts, drawings, comments, or external links are not extracted",
                    severity="warning",
                    recoverable=True,
                    locator={"parts": unsupported_parts},
                ))
            return self._result(
                source,
                status="partial_success" if warnings else "success",
                documents=documents,
                metadata=metadata,
                errors=warnings,
            )
        except (
            InvalidFileException,
            KeyError,
            OSError,
            ValueError,
            zipfile.BadZipFile,
            SafeElementTree.ParseError,
            DefusedXmlException,
        ) as exc:
            return self._result(
                source,
                status="failed",
                errors=[self._error(
                    "XLSX_CORRUPT_FILE",
                    f"The XLSX workbook could not be read: {type(exc).__name__}",
                    severity="error",
                    recoverable=False,
                )],
            )
        finally:
            if workbook is not None:
                workbook.close()

    def _worksheet_document(
        self,
        worksheet: Any,
        sheet_index: int,
        max_row: int,
        max_column: int,
    ) -> RawExtractionDocument:
        sheet_locator = {
            "sheet": worksheet.title,
            "sheet_index": sheet_index,
        }
        merged_ranges = tuple(
            (str(merged_range), merged_range)
            for merged_range in worksheet.merged_cells.ranges
        )
        merged_cells = _merged_cell_map(merged_ranges)
        rows: list[dict[str, Any]] = []
        row_text: list[str] = []
        blocks: list[dict[str, Any]] = []
        offset = 0
        data_rows: set[int] = set()
        data_columns: set[int] = set()

        for row_index in range(1, max_row + 1):
            cells: list[dict[str, Any]] = []
            values_for_text: list[str] = []
            for column_index in range(1, max_column + 1):
                cell = worksheet.cell(row=row_index, column=column_index)
                value = _json_cell_value(cell.value)
                if cell.value is not None:
                    data_rows.add(row_index)
                    data_columns.add(column_index)
                cell_data: dict[str, Any] = {
                    "coordinate": cell.coordinate,
                    "row_index": row_index,
                    "column_index": column_index,
                    "value": value,
                    "data_type": cell.data_type,
                    "locator": {
                        **sheet_locator,
                        "cell": cell.coordinate,
                    },
                }
                if cell.data_type == "f":
                    cell_data["formula"] = cell.value
                if cell.hyperlink is not None:
                    hyperlink_data = {
                        name: value
                        for name in ("target", "location", "display", "tooltip")
                        if (value := getattr(cell.hyperlink, name, None))
                        not in (None, "")
                    }
                    if hyperlink_data:
                        cell_data["hyperlink"] = hyperlink_data
                merged_range = merged_cells.get((row_index, column_index))
                if merged_range is not None:
                    cell_data["merged"] = True
                    cell_data["merged_range"] = merged_range
                cells.append(cell_data)
                values_for_text.append("" if value is None else str(value))

            row_value = "\t".join(values_for_text)
            if row_text:
                offset += 1
            start = offset
            row_text.append(row_value)
            offset += len(row_value)
            blocks.append({
                "block_id": f"row-{row_index}",
                "kind": "worksheet_row",
                "source": "xlsx",
                "start": start,
                "end": offset,
                "locator": {
                    **sheet_locator,
                    "row_index": row_index,
                },
            })
            rows.append({
                "row_index": row_index,
                "cells": cells,
            })

        table = {
            "kind": "worksheet",
            "sheet_name": worksheet.title,
            "sheet_index": sheet_index,
            "state": worksheet.sheet_state,
            "row_count": len(data_rows),
            "column_count": len(data_columns),
            "max_row_index": max_row,
            "max_column_index": max_column,
            "merged_ranges": [name for name, _ in merged_ranges],
            "rows": rows,
        }
        return RawExtractionDocument(
            document_id=f"sheet-{sheet_index}",
            kind="xlsx_worksheet",
            ordinal=sheet_index,
            locator=sheet_locator,
            text="\n".join(row_text),
            blocks=blocks,
            tables=[table],
            structured_data=[{
                "kind": "worksheet",
                "sheet_name": worksheet.title,
                "sheet_index": sheet_index,
                "state": worksheet.sheet_state,
                "row_count": len(data_rows),
                "column_count": len(data_columns),
                "merged_ranges": [name for name, _ in merged_ranges],
            }],
        )

    @staticmethod
    def _metadata_error(resource: CollectionInput) -> str | None:
        type_matches, mime_matches = parser_metadata_matches(
            resource,
            ("xlsx",),
            (_XLSX_MIME_TYPE,),
        )
        if (
            resource.resource_type is not None
            and not type_matches
            and (
                not mime_matches
                or known_resource_type_conflicts(resource.resource_type, ("xlsx",))
            )
        ):
            return "Collection resource_type is not xlsx"
        if resource.content_type is not None and not mime_matches:
            return "Collection content_type is not a supported XLSX MIME type"
        return None

    @staticmethod
    def _source(resource: CollectionInput, resource_id: str) -> RawExtractionSource:
        return RawExtractionSource(
            resource_id=resource_id,
            file_type=resource.resource_type or "xlsx",
            mime_type=resource.content_type or _XLSX_MIME_TYPE,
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

    def _result(
        self,
        source: RawExtractionSource,
        *,
        status: str,
        documents: list[RawExtractionDocument] | None = None,
        metadata: dict[str, Any] | None = None,
        errors: list[ErrorInfo] | None = None,
    ) -> RawExtraction:
        return RawExtraction(
            source=source,
            parser=ParserInfo(name=self.name, version=self.version),
            extraction_status=status,
            documents=documents or [],
            metadata={"xlsx": metadata or {}},
            errors=errors or [],
        )


def _inspect_workbook_package(path: Path) -> list[tuple[int, int]]:
    try:
        with zipfile.ZipFile(path) as archive:
            workbook_root = SafeElementTree.fromstring(
                archive.read("xl/workbook.xml")
            )
            relationships_root = SafeElementTree.fromstring(
                archive.read("xl/_rels/workbook.xml.rels")
            )
            relationships = {
                relationship.attrib["Id"]: relationship.attrib["Target"]
                for relationship in relationships_root
                if relationship.attrib.get("Type", "").endswith("/worksheet")
            }
            sheet_elements = workbook_root.findall(
                f".//{{{_WORKBOOK_NAMESPACE}}}sheet"
            )
            if len(sheet_elements) > MAX_XLSX_WORKSHEETS:
                raise OfficeInputError(
                    "XLSX_RESOURCE_LIMIT_EXCEEDED",
                    f"The workbook exceeds {MAX_XLSX_WORKSHEETS} worksheets",
                )

            bounds: list[tuple[int, int]] = []
            total_cell_records = 0
            total_grid_cells = 0
            for sheet in sheet_elements:
                relation_id = sheet.attrib.get(
                    f"{{{_RELATIONSHIP_NAMESPACE}}}id"
                )
                target = relationships.get(relation_id or "")
                if target is None:
                    raise ValueError("A worksheet has no package relationship")
                if target.startswith("/"):
                    part_name = target.lstrip("/")
                else:
                    part_name = posixpath.normpath(
                        posixpath.join("xl", target)
                    )
                max_row = 0
                max_column = 0
                cell_records = 0
                merged_cells = 0
                with archive.open(part_name) as sheet_file:
                    for _, element in SafeElementTree.iterparse(
                        sheet_file,
                        events=("end",),
                    ):
                        local_name = element.tag.rsplit("}", 1)[-1]
                        if local_name == "c":
                            coordinate = element.attrib.get("r")
                            parsed = _parse_cell_reference(coordinate)
                            if parsed is None:
                                raise ValueError("A worksheet cell has an invalid coordinate")
                            column, row = parsed
                            max_row = max(max_row, row)
                            max_column = max(max_column, column)
                            cell_records += 1
                        elif local_name == "mergeCell":
                            reference = element.attrib.get("ref")
                            area = _merged_range_area(reference)
                            merged_cells += area
                            endpoints = _range_endpoints(reference)
                            if endpoints is not None:
                                max_column = max(max_column, endpoints[2])
                                max_row = max(max_row, endpoints[3])
                        element.clear()

                total_cell_records += cell_records
                grid_cells = max_row * max_column
                total_grid_cells += max(grid_cells, merged_cells)
                if (
                    total_cell_records > MAX_XLSX_CELLS
                    or total_grid_cells > MAX_XLSX_CELLS
                ):
                    raise OfficeInputError(
                        "XLSX_RESOURCE_LIMIT_EXCEEDED",
                        "The workbook exceeds "
                        f"the {MAX_XLSX_CELLS:,}-cell extraction limit",
                    )
                bounds.append((max_row, max_column))
            return bounds
    except OfficeInputError:
        raise
    except (
        DefusedXmlException,
        KeyError,
        OSError,
        zipfile.BadZipFile,
        SafeElementTree.ParseError,
    ) as exc:
        raise ValueError("The workbook XML package is incomplete or invalid") from exc


def _parse_cell_reference(reference: str | None) -> tuple[int, int] | None:
    if reference is None:
        return None
    match = _CELL_REFERENCE.fullmatch(reference)
    if match is None:
        return None
    return _column_index(match.group(1)), int(match.group(2))


def _range_endpoints(
    reference: str | None,
) -> tuple[int, int, int, int] | None:
    if reference is None:
        return None
    match = _RANGE_REFERENCE.fullmatch(reference)
    if match is None:
        return None
    return (
        _column_index(match.group(1)),
        int(match.group(2)),
        _column_index(match.group(3)),
        int(match.group(4)),
    )


def _merged_range_area(reference: str | None) -> int:
    endpoints = _range_endpoints(reference)
    if endpoints is None:
        raise ValueError("A worksheet contains an invalid merged-cell range")
    start_column, start_row, end_column, end_row = endpoints
    return max(0, end_column - start_column + 1) * max(
        0,
        end_row - start_row + 1,
    )


def _column_index(value: str) -> int:
    result = 0
    for character in value:
        result = result * 26 + ord(character) - ord("A") + 1
    return result


def _merged_cell_map(
    ranges: tuple[tuple[str, Any], ...],
) -> dict[tuple[int, int], str]:
    merged_cells: dict[tuple[int, int], str] = {}
    for name, merged_range in ranges:
        for row_index in range(merged_range.min_row, merged_range.max_row + 1):
            for column_index in range(
                merged_range.min_col,
                merged_range.max_col + 1,
            ):
                merged_cells[(row_index, column_index)] = name
    return merged_cells


def _json_cell_value(value: Any) -> Any:
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, timedelta):
        return str(value)
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _workbook_metadata(workbook: Any) -> dict[str, Any]:
    properties = workbook.properties
    values = {
        "title": properties.title,
        "creator": properties.creator,
        "subject": properties.subject,
        "description": properties.description,
        "identifier": properties.identifier,
        "keywords": properties.keywords,
        "language": properties.language,
        "category": properties.category,
        "last_modified_by": properties.lastModifiedBy,
        "created": _json_cell_value(properties.created),
        "modified": _json_cell_value(properties.modified),
        "worksheets": [
            {"name": worksheet.title, "state": worksheet.sheet_state}
            for worksheet in workbook.worksheets
        ],
    }
    return {
        key: value
        for key, value in values.items()
        if value not in (None, "")
    }


def _unsupported_xlsx_parts(package_parts: tuple[str, ...]) -> list[str]:
    prefixes = (
        "xl/charts/",
        "xl/drawings/",
        "xl/comments",
        "xl/externalLinks/",
        "xl/embeddings/",
        "xl/activeX/",
    )
    return [
        part
        for part in package_parts
        if part.startswith(prefixes)
    ][:20]


__all__ = ["XLSXParser"]
