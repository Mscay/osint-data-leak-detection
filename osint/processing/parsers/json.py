"""JSON value extraction."""

from __future__ import annotations

import json
import math
from decimal import Decimal, InvalidOperation

from osint.processing.models import (
    RawExtraction,
    RawExtractionDocument,
    RawExtractionSource,
)
from osint.processing.parsers.text_base import TextFileParser


_JSON_VERSION = "1.0.0"
_JSON_MIME_TYPES = ("application/json",)


class _DuplicateJsonKey(ValueError):
    pass


class _NonStandardJsonConstant(ValueError):
    pass


class _JsonNumericLimitExceeded(ValueError):
    pass


class JSONParser(TextFileParser):
    """Parse JSON without flattening its object and array hierarchy."""

    @property
    def name(self) -> str:
        return "json"

    @property
    def version(self) -> str:
        return _JSON_VERSION

    @property
    def supported_resource_types(self) -> tuple[str, ...]:
        return ("json",)

    @property
    def supported_mime_types(self) -> tuple[str, ...]:
        return _JSON_MIME_TYPES

    def _parse_text(
        self,
        source: RawExtractionSource,
        text: str,
    ) -> RawExtraction:
        if not text.strip():
            return self._failed(
                source,
                "EMPTY_FILE",
                "The JSON file contains no JSON value",
                recoverable=False,
            )
        try:
            value = json.loads(
                text,
                object_pairs_hook=self._unique_object,
                parse_int=self._parse_integer,
                parse_float=self._parse_float,
                parse_constant=self._reject_nonstandard_constant,
            )
        except json.JSONDecodeError as exc:
            return self._failed(
                source,
                "INVALID_FORMAT",
                f"The JSON content is malformed at line {exc.lineno}, "
                f"column {exc.colno}",
                recoverable=False,
            )
        except (_DuplicateJsonKey, _NonStandardJsonConstant) as exc:
            return self._failed(
                source,
                "INVALID_FORMAT",
                str(exc),
                recoverable=False,
            )
        except _JsonNumericLimitExceeded as exc:
            return self._failed(
                source,
                "NUMERIC_LIMIT_EXCEEDED",
                str(exc),
                recoverable=False,
            )
        except ValueError:
            return self._failed(
                source,
                "INVALID_FORMAT",
                "The JSON content contains a value that cannot be represented",
                recoverable=False,
            )
        except RecursionError:
            return self._failed(
                source,
                "INVALID_FORMAT",
                "The JSON nesting exceeds the supported parser depth",
                recoverable=False,
            )

        document = RawExtractionDocument(
            document_id="document-1",
            kind="json_document",
            ordinal=1,
            locator={"document": 1},
            text=text,
            blocks=([{
                "block_id": "json-value",
                "kind": "json_value",
                "source": "json",
                "start": 0,
                "end": len(text),
                "locator": {"document": 1},
            }] if text else []),
            structured_data=[{
                "kind": "json_value",
                "value": value,
                "locator": {"document": 1},
            }],
        )
        return self._result(
            source,
            status="success",
            documents=[document],
        )

    @staticmethod
    def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise _DuplicateJsonKey(
                    f"The JSON object contains duplicate key {key!r}"
                )
            result[key] = value
        return result

    @staticmethod
    def _parse_integer(value: str) -> int:
        try:
            return int(value)
        except ValueError as exc:
            raise _JsonNumericLimitExceeded(
                "The JSON integer exceeds the runtime digit-conversion limit"
            ) from exc

    @staticmethod
    def _parse_float(value: str) -> float:
        try:
            exact_value = Decimal(value)
            parsed_value = float(exact_value)
        except (InvalidOperation, OverflowError, ValueError) as exc:
            raise _JsonNumericLimitExceeded(
                "The JSON number cannot be represented by the extraction model"
            ) from exc
        if not math.isfinite(parsed_value) or (
            parsed_value == 0.0 and not exact_value.is_zero()
        ):
            raise _JsonNumericLimitExceeded(
                "The JSON number is outside the extraction model's finite "
                "floating-point range"
            )
        if Decimal(repr(parsed_value)) != exact_value:
            raise _JsonNumericLimitExceeded(
                "The JSON number cannot be represented without precision loss"
            )
        return parsed_value

    @staticmethod
    def _reject_nonstandard_constant(value: str) -> None:
        raise _NonStandardJsonConstant(
            f"The JSON value {value!r} is not a standard JSON number"
        )


__all__ = ["JSONParser"]
