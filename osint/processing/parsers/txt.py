"""Plain-text extraction."""

from __future__ import annotations

from osint.processing.models import (
    RawExtraction,
    RawExtractionDocument,
    RawExtractionSource,
)
from osint.processing.parsers.text_base import TextFileParser


_TXT_VERSION = "1.0.0"
_TXT_MIME_TYPES = ("text/plain",)


class TXTParser(TextFileParser):
    """Preserve UTF-8 text, line endings, and whitespace as collected."""

    @property
    def name(self) -> str:
        return "txt"

    @property
    def version(self) -> str:
        return _TXT_VERSION

    @property
    def supported_resource_types(self) -> tuple[str, ...]:
        return ("txt",)

    @property
    def supported_mime_types(self) -> tuple[str, ...]:
        return _TXT_MIME_TYPES

    def _parse_text(
        self,
        source: RawExtractionSource,
        text: str,
    ) -> RawExtraction:
        blocks: list[dict[str, object]] = []
        offset = 0
        for line_index, line in enumerate(text.splitlines(keepends=True), start=1):
            end = offset + len(line)
            blocks.append({
                "block_id": f"line-{line_index}",
                "kind": "text_line",
                "source": "txt",
                "start": offset,
                "end": end,
                "locator": {"line_index": line_index},
            })
            offset = end
        if text and not blocks:
            blocks.append({
                "block_id": "line-1",
                "kind": "text_line",
                "source": "txt",
                "start": 0,
                "end": len(text),
                "locator": {"line_index": 1},
            })

        document = RawExtractionDocument(
            document_id="document-1",
            kind="txt_document",
            ordinal=1,
            locator={"document": 1},
            text=text,
            blocks=blocks,
        )
        return self._result(
            source,
            status="success",
            documents=[document],
        )


__all__ = ["TXTParser"]
