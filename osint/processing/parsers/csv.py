"""CSV record extraction."""

from __future__ import annotations

import csv
from io import StringIO
from typing import Any

from osint.processing.models import (
    RawExtraction,
    RawExtractionDocument,
    RawExtractionSource,
)
from osint.processing.parsers.text_base import TextFileParser


_CSV_VERSION = "1.0.0"
_CSV_MIME_TYPES = (
    "text/csv",
    "application/vnd.ms-excel",
    "text/plain",
)
_CSV_DELIMITERS = ",;\t|"
_CSV_SAMPLE_SIZE = 8192


class CSVParser(TextFileParser):
    """Extract logical CSV records while preserving all source rows."""

    @property
    def name(self) -> str:
        return "csv"

    @property
    def version(self) -> str:
        return _CSV_VERSION

    @property
    def supported_resource_types(self) -> tuple[str, ...]:
        return ("csv",)

    @property
    def supported_mime_types(self) -> tuple[str, ...]:
        return _CSV_MIME_TYPES

    def _parse_text(
        self,
        source: RawExtractionSource,
        text: str,
    ) -> RawExtraction:
        try:
            dialect = self._dialect(text)
            stream = StringIO(text, newline="")
            reader = csv.reader(stream, dialect=dialect, strict=True)
            rows: list[dict[str, Any]] = []
            blocks: list[dict[str, Any]] = []
            previous_end = 0
            for record_index, values in enumerate(reader, start=1):
                end = stream.tell()
                cells = []
                for column_index, value in enumerate(values, start=1):
                    cells.append({
                        "column_index": column_index,
                        "value": value,
                    })
                rows.append({
                    "record_index": record_index,
                    "is_header": False,
                    "cells": cells,
                })
                blocks.append({
                    "block_id": f"record-{record_index}",
                    "kind": "csv_record",
                    "source": "csv",
                    "start": previous_end,
                    "end": end,
                    "locator": {"record_index": record_index},
                })
                previous_end = end
        except csv.Error as exc:
            return self._failed(
                source,
                "INVALID_FORMAT",
                f"The CSV content is malformed: {exc}",
                recoverable=False,
            )

        document = RawExtractionDocument(
            document_id="document-1",
            kind="csv_document",
            ordinal=1,
            locator={"document": 1},
            text=text,
            blocks=blocks,
            tables=[{
                "kind": "csv",
                "delimiter": dialect.delimiter,
                "has_header": False,
                "header": None,
                "row_count": len(rows),
                "column_count": max(
                    (len(row["cells"]) for row in rows),
                    default=0,
                ),
                "rows": rows,
            }],
        )
        return self._result(
            source,
            status="success",
            documents=[document],
            metadata={"delimiter": dialect.delimiter, "has_header": False},
        )

    @staticmethod
    def _dialect(text: str) -> csv.Dialect | type[csv.Dialect]:
        sample = text[:_CSV_SAMPLE_SIZE]
        try:
            return csv.Sniffer().sniff(sample, delimiters=_CSV_DELIMITERS)
        except csv.Error:
            return csv.excel


__all__ = ["CSVParser"]
