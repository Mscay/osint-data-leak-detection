"""DOCX text, table, and core-property extraction."""

from __future__ import annotations

from datetime import date, datetime
from pathlib import Path
import re
import zipfile
from typing import Any

from defusedxml import ElementTree as SafeElementTree
from defusedxml.common import DefusedXmlException
from docx import Document as load_document
from docx.exceptions import InvalidXmlError
from docx.opc.exceptions import OpcError
from docx.table import Table as DOCXTable
from docx.table import _Cell as DOCXCell
from docx.text.paragraph import Paragraph as DOCXParagraph
from lxml.etree import XMLSyntaxError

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
    MAX_OFFICE_CONTENT_UNITS,
    OfficeInputError,
    normalize_text,
    resolve_office_path,
    validate_office_archive,
)


_DOCX_VERSION = "1.0.0"
_DOCX_MIME_TYPE = (
    "application/vnd.openxmlformats-officedocument."
    "wordprocessingml.document"
)
_CONTENT_TYPES_NAMESPACE = "http://schemas.openxmlformats.org/package/2006/content-types"
_WORDPROCESSINGML_NAMESPACE = (
    "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
)
_DOCX_MAIN_CONTENT_TYPE = (
    "application/vnd.openxmlformats-officedocument."
    "wordprocessingml.document.main+xml"
)
_HEADING_STYLE = re.compile(r"^heading\s+([1-9])$", re.IGNORECASE)
_CORE_PROPERTIES = (
    "title",
    "author",
    "subject",
    "category",
    "comments",
    "identifier",
    "keywords",
    "language",
    "last_modified_by",
    "revision",
    "created",
    "modified",
)


class DOCXParser(Parser):
    """Extract DOCX body paragraphs, headings, tables, and core properties."""

    def __init__(self, base_dir: str | Path | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir is not None else Path.cwd()
        if not self.base_dir.is_absolute():
            raise ValueError("base_dir must be an absolute path")
        self.base_dir = self.base_dir.resolve()

    @property
    def name(self) -> str:
        return "docx"

    @property
    def version(self) -> str:
        return _DOCX_VERSION

    @property
    def supported_resource_types(self) -> tuple[str, ...]:
        return ("docx",)

    @property
    def supported_mime_types(self) -> tuple[str, ...]:
        return (_DOCX_MIME_TYPE,)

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
                    "DOCX_UNSUPPORTED_RESOURCE_METADATA",
                    metadata_error,
                    severity="error",
                    recoverable=False,
                )],
            )

        try:
            path = resolve_office_path(resource, self.base_dir, "DOCX")
            package_parts = validate_office_archive(
                path,
                "DOCX",
                ("[Content_Types].xml", "word/document.xml"),
            )
            _, has_text_box_text = _inspect_docx_xml_parts(path)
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
        except FileNotFoundError:
            return self._result(
                source,
                status="failed",
                errors=[self._error(
                    "DOCX_FILE_NOT_FOUND",
                    "The DOCX file disappeared while it was being read",
                    severity="error",
                    recoverable=True,
                )],
            )
        except PermissionError:
            return self._result(
                source,
                status="failed",
                errors=[self._error(
                    "DOCX_FILE_ACCESS_DENIED",
                    "The DOCX file cannot be read",
                    severity="error",
                    recoverable=True,
                )],
            )
        except OSError:
            return self._result(
                source,
                status="failed",
                errors=[self._error(
                    "DOCX_FILE_ACCESS_ERROR",
                    "An I/O error occurred while reading the DOCX file",
                    severity="error",
                    recoverable=True,
                )],
            )
        except (
            DefusedXmlException,
            KeyError,
            SafeElementTree.ParseError,
            ValueError,
            EOFError,
            zipfile.BadZipFile,
        ):
            return self._result(
                source,
                status="failed",
                errors=[self._error(
                    "DOCX_CORRUPT_FILE",
                    "The DOCX package contains invalid core XML parts",
                    severity="error",
                    recoverable=False,
                )],
            )

        try:
            document = load_document(str(path))
        except FileNotFoundError:
            return self._result(
                source,
                status="failed",
                errors=[self._error(
                    "DOCX_FILE_NOT_FOUND",
                    "The DOCX file disappeared while it was being read",
                    severity="error",
                    recoverable=True,
                )],
            )
        except PermissionError:
            return self._result(
                source,
                status="failed",
                errors=[self._error(
                    "DOCX_FILE_ACCESS_DENIED",
                    "The DOCX file cannot be read",
                    severity="error",
                    recoverable=True,
                )],
            )
        except OSError:
            return self._result(
                source,
                status="failed",
                errors=[self._error(
                    "DOCX_FILE_ACCESS_ERROR",
                    "An I/O error occurred while reading the DOCX file",
                    severity="error",
                    recoverable=True,
                )],
            )
        except (
            InvalidXmlError,
            OpcError,
            XMLSyntaxError,
            zipfile.BadZipFile,
            KeyError,
        ) as exc:
            return self._result(
                source,
                status="failed",
                errors=[self._error(
                    "DOCX_CORRUPT_FILE",
                    f"The DOCX package could not be read: {type(exc).__name__}",
                    severity="error",
                    recoverable=False,
                )],
            )

        text_parts: list[str] = []
        blocks: list[dict[str, Any]] = []
        tables: list[dict[str, Any]] = []
        structured_data: list[dict[str, Any]] = []
        warnings: list[ErrorInfo] = []
        unsupported_parts = _unsupported_docx_parts(package_parts)
        if unsupported_parts:
            warnings.append(self._error(
                "DOCX_CONTENT_NOT_EXTRACTED",
                "Some non-body DOCX content parts are not extracted",
                severity="warning",
                recoverable=True,
                locator={"parts": unsupported_parts},
            ))
        if has_text_box_text:
            warnings.append(self._error(
                "DOCX_TEXT_BOX_NOT_EXTRACTED",
                "Text box content in the main document is not extracted",
                severity="warning",
                recoverable=True,
                locator={
                    "part": "word/document.xml",
                    "element": "txbxContent",
                },
            ))
        offset = 0
        content_units = 0
        top_level_paragraph_index = 0

        def consume_unit() -> None:
            nonlocal content_units
            content_units += 1
            if content_units > MAX_OFFICE_CONTENT_UNITS:
                raise _DOCXContentLimit

        def append_text(
            value: str,
            *,
            kind: str,
            locator: dict[str, Any],
            tag: str,
        ) -> None:
            nonlocal offset
            value = normalize_text(value)
            if not value:
                return
            if text_parts:
                offset += 1
            start = offset
            text_parts.append(value)
            offset += len(value)
            blocks.append({
                "block_id": f"block-{len(blocks) + 1}",
                "kind": kind,
                "source": "docx",
                "tag": tag,
                "start": start,
                "end": offset,
                "locator": locator,
            })

        def paragraph_content(paragraph: Any, locator: dict[str, Any]) -> None:
            consume_unit()
            value = normalize_text(paragraph.text)
            style_name = getattr(paragraph.style, "name", "") or ""
            match = _HEADING_STYLE.fullmatch(style_name.strip())
            kind = "heading" if match else "paragraph"
            append_text(
                value,
                kind=kind,
                tag="heading" if match else "paragraph",
                locator=locator,
            )
            if match and value:
                structured_data.append({
                    "kind": "heading",
                    "level": int(match.group(1)),
                    "text": value,
                    "locator": locator,
                })

        def append_table(table: Any, *, parent_locator: dict[str, Any], depth: int) -> None:
            if depth > 64:
                warnings.append(self._error(
                    "DOCX_NESTING_LIMIT_EXCEEDED",
                    "A nested table exceeded the maximum supported depth of 64",
                    severity="warning",
                    recoverable=True,
                    locator=parent_locator,
                ))
                return
            table_index = len(tables) + 1
            table_data: dict[str, Any] = {
                "table_index": table_index,
                "locator": {
                    **parent_locator,
                    "table_index": table_index,
                },
                "rows": [],
            }
            tables.append(table_data)
            for row_index, row in enumerate(table.rows, start=1):
                header_row = _is_header_row(row)
                row_data: dict[str, Any] = {
                    "row_index": row_index,
                    "header": header_row,
                    "cells": [],
                }
                column_index = 1
                for cell_xml in row._tr.tc_lst:
                    cell = DOCXCell(cell_xml, row.table)
                    consume_unit()
                    colspan = _horizontal_span(cell_xml)
                    cell_locator = {
                        **parent_locator,
                        "table_index": table_index,
                        "row_index": row_index,
                        "column_index": column_index,
                    }
                    cell_data: dict[str, Any] = {
                        "text": "",
                        "row_index": row_index,
                        "column_index": column_index,
                        "rowspan": 1,
                        "colspan": colspan,
                        "merged": colspan > 1,
                        "header": header_row,
                        "locator": cell_locator,
                    }
                    v_merge = _vertical_merge(cell)
                    if v_merge is not None:
                        cell_data["vertical_merge"] = v_merge
                        cell_data["merged"] = True
                    row_data["cells"].append(cell_data)
                    direct_paragraphs: list[str] = []
                    for child in cell.iter_inner_content():
                        if isinstance(child, DOCXParagraph):
                            paragraph_locator = {
                                **cell_locator,
                                "paragraph_index": len(direct_paragraphs) + 1,
                            }
                            paragraph_content(child, paragraph_locator)
                            direct_paragraphs.append(normalize_text(child.text))
                        elif isinstance(child, DOCXTable):
                            append_table(
                                child,
                                parent_locator=cell_locator,
                                depth=depth + 1,
                            )
                    cell_data["text"] = "\n".join(
                        value for value in direct_paragraphs if value
                    )
                    column_index += colspan
                table_data["rows"].append(row_data)

        try:
            for item in document.iter_inner_content():
                if isinstance(item, DOCXParagraph):
                    top_level_paragraph_index += 1
                    paragraph_content(
                        item,
                        {
                            "part": "word/document.xml",
                            "paragraph_index": top_level_paragraph_index,
                        },
                    )
                elif isinstance(item, DOCXTable):
                    append_table(
                        item,
                        parent_locator={"part": "word/document.xml"},
                        depth=1,
                    )
        except _DOCXContentLimit:
            warnings.append(self._error(
                "DOCX_RESOURCE_LIMIT_EXCEEDED",
                f"Extraction stopped at {MAX_OFFICE_CONTENT_UNITS} paragraph/cell units",
                severity="warning",
                recoverable=True,
            ))

        properties = {
            name: _json_metadata_value(getattr(document.core_properties, name))
            for name in _CORE_PROPERTIES
            if getattr(document.core_properties, name) not in (None, "")
        }
        doc_text = "\n".join(text_parts)
        result_document = RawExtractionDocument(
            document_id="document-1",
            kind="docx_document",
            ordinal=1,
            locator={"part": "word/document.xml"},
            text=doc_text,
            blocks=blocks,
            tables=tables,
            structured_data=structured_data,
        )
        return self._result(
            source,
            status="partial_success" if warnings else "success",
            documents=[result_document],
            metadata={
                "core_properties": properties,
                "unsupported_parts": unsupported_parts,
            },
            errors=warnings,
        )

    @staticmethod
    def _metadata_error(resource: CollectionInput) -> str | None:
        type_matches, mime_matches = parser_metadata_matches(
            resource,
            ("docx",),
            (_DOCX_MIME_TYPE,),
        )
        if (
            resource.resource_type is not None
            and not type_matches
            and (
                not mime_matches
                or known_resource_type_conflicts(resource.resource_type, ("docx",))
            )
        ):
            return "Collection resource_type is not docx"
        if resource.content_type is not None and not mime_matches:
            return "Collection content_type is not a supported DOCX MIME type"
        return None

    @staticmethod
    def _source(resource: CollectionInput, resource_id: str) -> RawExtractionSource:
        return RawExtractionSource(
            resource_id=resource_id,
            file_type=resource.resource_type or "docx",
            mime_type=resource.content_type or _DOCX_MIME_TYPE,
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
            metadata={"docx": metadata or {}},
            errors=errors or [],
        )


class _DOCXContentLimit(Exception):
    pass


def _json_metadata_value(value: Any) -> Any:
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _is_header_row(row: Any) -> bool:
    properties = row._tr.trPr
    return properties is not None and properties.tblHeader is not None


def _horizontal_span(cell_xml: Any) -> int:
    span_element = cell_xml.tcPr.gridSpan
    if span_element is not None and span_element.val is not None:
        try:
            return max(1, int(span_element.val))
        except (TypeError, ValueError):
            return 1
    return 1


def _vertical_merge(cell: Any) -> str | None:
    merge_element = cell._tc.tcPr.vMerge
    if merge_element is None:
        return None
    return merge_element.val or "continue"


def _inspect_docx_xml_parts(path: Path) -> tuple[int, bool]:
    content_units = 0
    has_text_box_text = False
    word_namespace = f"{{{_WORDPROCESSINGML_NAMESPACE}}}"
    content_types_namespace = f"{{{_CONTENT_TYPES_NAMESPACE}}}"
    with zipfile.ZipFile(path) as archive:
        for part_name, expected_root in (
            ("[Content_Types].xml", content_types_namespace + "Types"),
            ("word/document.xml", word_namespace + "document"),
        ):
            root_tag: str | None = None
            has_expected_child = False
            has_main_document_override = False
            text_box_depth = 0
            with archive.open(part_name) as part:
                for event, element in SafeElementTree.iterparse(
                    part,
                    events=("start", "end"),
                ):
                    local_name = element.tag.rsplit("}", 1)[-1]
                    if (
                        event == "start"
                        and part_name == "word/document.xml"
                        and element.tag == word_namespace + "txbxContent"
                    ):
                        text_box_depth += 1
                    if (
                        event == "start"
                        and part_name == "word/document.xml"
                        and text_box_depth
                        and element.tag in {
                            word_namespace + "t",
                            word_namespace + "delText",
                            word_namespace + "instrText",
                        }
                        and normalize_text(element.text or "")
                    ):
                        has_text_box_text = True
                    if event == "start" and root_tag is None:
                        root_tag = element.tag
                    if event == "start" and part_name == "[Content_Types].xml":
                        has_expected_child = has_expected_child or element.tag in {
                            content_types_namespace + "Default",
                            content_types_namespace + "Override",
                        }
                        if (
                            element.tag == content_types_namespace + "Override"
                            and element.attrib.get("PartName") == "/word/document.xml"
                            and element.attrib.get("ContentType")
                            == _DOCX_MAIN_CONTENT_TYPE
                        ):
                            has_main_document_override = True
                    if event == "start" and part_name == "word/document.xml":
                        has_expected_child = has_expected_child or (
                            element.tag == word_namespace + "body"
                        )
                    if event == "end" and part_name == "word/document.xml":
                        if local_name in {"p", "tc"}:
                            content_units += 1
                            if content_units > MAX_OFFICE_CONTENT_UNITS:
                                raise OfficeInputError(
                                    "DOCX_RESOURCE_LIMIT_EXCEEDED",
                                    "The DOCX exceeds "
                                    f"the {MAX_OFFICE_CONTENT_UNITS:,}-unit extraction limit",
                                )
                        if element.tag == word_namespace + "txbxContent":
                            text_box_depth -= 1
                    element.clear()
            if (
                root_tag != expected_root
                or not has_expected_child
                or (
                    part_name == "[Content_Types].xml"
                    and not has_main_document_override
                )
            ):
                raise ValueError(f"Invalid DOCX package part {part_name}")
    return content_units, has_text_box_text


def _unsupported_docx_parts(package_parts: tuple[str, ...]) -> list[str]:
    prefixes = (
        "word/header",
        "word/footer",
        "word/footnotes",
        "word/endnotes",
        "word/comments",
        "word/media/",
        "word/embeddings/",
        "word/customXml/",
        "word/glossary/",
    )
    return [
        part
        for part in package_parts
        if part.startswith(prefixes)
    ][:20]


__all__ = ["DOCXParser"]
