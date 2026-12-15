"""Strict, deterministic decoding for byte-backed text resources."""

from __future__ import annotations

import codecs
from dataclasses import dataclass
import re
import unicodedata


_HTML_META_TAG = re.compile(rb"<meta\b[^>]*>", re.IGNORECASE)
_HTML_CHARSET = re.compile(
    rb"\bcharset\s*=\s*[\"']?\s*([A-Za-z0-9._:-]+)",
    re.IGNORECASE,
)
_CONTENT_TYPE_PATTERN = re.compile(
    r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$",
    re.IGNORECASE,
)
_CHARSET_PARAMETER = re.compile(
    r"^\s*charset(?=$|[^!#$%&'*+\-.^_`|~0-9A-Za-z])",
    re.IGNORECASE,
)
_CHARSET_VALUE = re.compile(
    r"""\s*charset\s*=\s*
    (?:"([^"]*)"|'([^']*)'|([^;\s]+))\s*""",
    re.IGNORECASE | re.VERBOSE,
)
_CHARSET_LABEL = re.compile(
    r"^[A-Za-z0-9._:+-]+$",
)
_ALLOWED_CONTROLS = frozenset("\t\n\r\f")
# HTML only: a few stray NUL characters (a known defect of some CMS pages) are removed
# instead of rejecting the whole page; a larger share means the content is not text.
MAX_HTML_NUL_RATIO = 0.001


class DecodingError(Exception):
    """A controlled text-decoding failure with a stable classification."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class DecodedText:
    text: str
    encoding: str
    encoding_source: str
    nul_removed: int = 0


class Decoder:
    """Resolve a single encoding source and decode bytes without data loss."""

    @classmethod
    def decode(
        cls,
        content: bytes,
        *,
        content_type: str | None = None,
        format_hint: str | None = None,
    ) -> DecodedText:
        if not isinstance(content, bytes):
            raise TypeError("content must be bytes")
        if format_hint not in (None, "html"):
            raise ValueError("format_hint must be null or 'html'")
        http_label = cls._http_encoding(content_type)
        http_encoding = (
            cls._normalize_encoding(http_label)
            if http_label is not None
            else None
        )
        if cls._has_binary_signature(content):
            raise DecodingError(
                "binary_content",
                "The collected bytes match a known binary file signature",
            )

        bom_encoding = cls._bom_encoding(content)
        if bom_encoding is not None:
            text = cls._decode_strict(content, bom_encoding)
            return cls._decoded(text, bom_encoding, "bom", strip_nul=format_hint == "html")

        declared_encoding = http_encoding
        encoding_source = "http_charset"
        if declared_encoding is None and format_hint == "html":
            declared_encoding = cls._html_meta_encoding(content)
            encoding_source = "html_meta"
        if declared_encoding is not None:
            encoding = (
                declared_encoding
                if encoding_source == "http_charset"
                else cls._normalize_encoding(declared_encoding)
            )
            text = cls._decode_strict(content, encoding)
            return cls._decoded(text, encoding, encoding_source, strip_nul=format_hint == "html")

        try:
            text = cls._decode_strict(content, "utf-8")
        except DecodingError as exc:
            if exc.code != "invalid_encoding" or format_hint != "html":
                raise
            encoding = cls._normalize_encoding("cp1252")
            text = cls._decode_strict(content, encoding)
            return cls._decoded(text, encoding, "fallback", strip_nul=format_hint == "html")
        return cls._decoded(text, "utf-8", "fallback", strip_nul=format_hint == "html")

    @classmethod
    def _decoded(
        cls,
        text: str,
        encoding: str,
        encoding_source: str,
        *,
        strip_nul: bool = False,
    ) -> DecodedText:
        removed = 0
        if strip_nul and text and "\x00" in text:
            count = text.count("\x00")
            if count / len(text) <= MAX_HTML_NUL_RATIO:
                text = text.replace("\x00", "")
                removed = count
        if cls._has_binary_controls(text):
            raise DecodingError(
                "binary_content",
                "The decoded content contains binary control characters",
            )
        return DecodedText(text, encoding, encoding_source, removed)

    @staticmethod
    def _bom_encoding(content: bytes) -> str | None:
        if content.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
            return "utf-32"
        if content.startswith(codecs.BOM_UTF8):
            return "utf-8-sig"
        if content.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            return "utf-16"
        return None

    @staticmethod
    def _http_encoding(content_type: str | None) -> str | None:
        if content_type is None:
            return None
        if not isinstance(content_type, str):
            raise DecodingError(
                "invalid_charset_metadata",
                "The Content-Type value must be a string",
            )
        if any(
            (ord(character) < 32 and character != "\t")
            or ord(character) == 127
            for character in content_type
        ):
            raise DecodingError(
                "invalid_charset_metadata",
                "The Content-Type value contains invalid control characters",
            )
        media_type = content_type.split(";", 1)[0].strip()
        if not _CONTENT_TYPE_PATTERN.fullmatch(media_type):
            raise DecodingError(
                "invalid_charset_metadata",
                "The Content-Type media type is malformed",
            )

        parameters = Decoder._content_type_parameters(content_type)
        charset_declarations = [
            parameter for parameter in parameters
            if _CHARSET_PARAMETER.match(parameter)
        ]
        if not charset_declarations:
            return None
        if len(charset_declarations) != 1:
            raise DecodingError(
                "invalid_charset_metadata",
                "The Content-Type charset parameter is duplicated or malformed",
            )
        value_match = _CHARSET_VALUE.fullmatch(charset_declarations[0])
        if value_match is None:
            raise DecodingError(
                "invalid_charset_metadata",
                "The Content-Type charset parameter is duplicated or malformed",
            )
        charset = next(
            (value for value in value_match.groups() if value is not None),
            None,
        )
        if not charset or not _CHARSET_LABEL.fullmatch(charset):
            raise DecodingError(
                "invalid_charset_metadata",
                "The Content-Type charset parameter is empty or malformed",
            )
        return charset

    @staticmethod
    def _content_type_parameters(content_type: str) -> list[str]:
        parameters: list[str] = []
        start = content_type.find(";")
        if start < 0:
            return parameters
        start += 1
        quote: str | None = None
        escaped = False
        awaiting_value = False
        for index in range(start, len(content_type)):
            character = content_type[index]
            if quote is not None:
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == quote:
                    quote = None
            elif character == ";":
                parameters.append(content_type[start:index])
                start = index + 1
                awaiting_value = False
            elif awaiting_value and (
                character == '"'
                or (
                    character == "'"
                    and re.fullmatch(
                        r"\s*charset\s*=\s*",
                        content_type[start:index],
                        re.IGNORECASE,
                    ) is not None
                )
            ):
                quote = character
                awaiting_value = False
            elif character == "=":
                awaiting_value = True
            elif not character.isspace():
                awaiting_value = False
        parameters.append(content_type[start:])
        return parameters

    @staticmethod
    def _html_meta_encoding(content: bytes) -> str | None:
        for tag in _HTML_META_TAG.findall(content[:4096]):
            match = _HTML_CHARSET.search(tag)
            if match:
                return match.group(1).decode("ascii")
        return None

    @staticmethod
    def _normalize_encoding(label: str) -> str:
        try:
            return codecs.lookup(label).name
        except LookupError as exc:
            raise DecodingError(
                "unsupported_encoding",
                f"The declared encoding {label!r} is not supported",
            ) from exc

    @staticmethod
    def _decode_strict(content: bytes, encoding: str) -> str:
        try:
            return content.decode(encoding, errors="strict")
        except UnicodeDecodeError as exc:
            raise DecodingError(
                "invalid_encoding",
                f"The bytes are not valid {encoding} content",
            ) from exc
        except (LookupError, TypeError) as exc:
            raise DecodingError(
                "unsupported_encoding",
                f"The encoding {encoding!r} cannot decode text",
            ) from exc

    @staticmethod
    def _has_binary_signature(content: bytes) -> bool:
        if content.startswith(b"\x89PNG\r\n\x1a\n"):
            return content[12:16] == b"IHDR"
        if content.startswith(b"%PDF-"):
            has_object = re.search(
                rb"(?:^|\r?\n)\s*\d+\s+\d+\s+obj\b",
                content[5:],
            )
            return has_object is not None and b"endobj" in content
        if content.startswith(b"\xff\xd8\xff"):
            return (
                len(content) >= 12
                and 0xE0 <= content[3] <= 0xEF
                and content[6:10] in {b"JFIF", b"Exif"}
            )
        if content.startswith((b"GIF87a", b"GIF89a")) and len(content) >= 15:
            width = int.from_bytes(content[6:8], "little")
            height = int.from_bytes(content[8:10], "little")
            return (
                width > 0
                and height > 0
                and content[13] in {0x21, 0x2C}
                and content.endswith(b"\x3b")
            )
        if content.startswith(b"\x1f\x8b\x08"):
            return True
        if content.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            return True
        if (
            content.startswith(b"\x7fELF")
            and len(content) >= 16
            and content[4] in {1, 2}
            and content[5] in {1, 2}
            and content[6] == 1
        ):
            return True
        return False

    @staticmethod
    def _has_binary_controls(text: str) -> bool:
        if "\x00" in text:
            return True
        controls = sum(
            unicodedata.category(character) == "Cc"
            and character not in _ALLOWED_CONTROLS
            for character in text
        )
        return controls >= 2 and controls / len(text) >= 0.1


__all__ = ["DecodedText", "Decoder", "DecodingError"]
