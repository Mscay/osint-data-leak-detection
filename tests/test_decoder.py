from __future__ import annotations

import pytest

from osint.processing.parsers.decoder import Decoder, DecodingError


@pytest.mark.parametrize(
    ("content", "expected_text", "expected_encoding", "expected_source"),
    [
        ("Tiếng Việt".encode("utf-8"), "Tiếng Việt", "utf-8", "fallback"),
        (
            b"\xef\xbb\xbfTi\xe1\xba\xbfng Vi\xe1\xbb\x87t",
            "Tiếng Việt",
            "utf-8-sig",
            "bom",
        ),
        (
            b"\xff\xfe" + "Tiếng Việt".encode("utf-16-le"),
            "Tiếng Việt",
            "utf-16",
            "bom",
        ),
        (
            b"\xfe\xff" + "Tiếng Việt".encode("utf-16-be"),
            "Tiếng Việt",
            "utf-16",
            "bom",
        ),
    ],
)
def test_decoder_handles_utf_encodings_and_boms(
    content,
    expected_text,
    expected_encoding,
    expected_source,
):
    decoded = Decoder.decode(content)

    assert decoded.text == expected_text
    assert decoded.encoding == expected_encoding
    assert decoded.encoding_source == expected_source


def test_decoder_uses_valid_explicit_charset_strictly():
    decoded = Decoder.decode(
        b"caf\xe9",
        content_type="text/plain; charset=windows-1252",
    )

    assert decoded.text == "café"
    assert decoded.encoding == "cp1252"
    assert decoded.encoding_source == "http_charset"


def test_decoder_rejects_malformed_content_type_controls():
    with pytest.raises(DecodingError) as error:
        Decoder.decode(b"text", content_type="text/plain\r\ncharset=utf-8")

    assert error.value.code == "invalid_charset_metadata"


def test_decoder_uses_html_meta_charset_when_transport_charset_is_missing():
    decoded = Decoder.decode(
        b"<meta charset='windows-1252'><p>caf\xe9</p>",
        format_hint="html",
    )

    assert decoded.text == "<meta charset='windows-1252'><p>café</p>"
    assert decoded.encoding == "cp1252"
    assert decoded.encoding_source == "html_meta"


def test_decoder_defaults_to_strict_utf8_without_charset():
    decoded = Decoder.decode("café".encode("utf-8"))

    assert decoded.text == "café"
    assert decoded.encoding == "utf-8"
    assert decoded.encoding_source == "fallback"


@pytest.mark.parametrize(
    ("content", "content_type", "format_hint", "code"),
    [
        (b"text", "text/plain; charset=not-a-codec", None, "unsupported_encoding"),
        (b"text", "text/plain; charset=", None, "invalid_charset_metadata"),
        (b"text", "text/plain; charset", None, "invalid_charset_metadata"),
        (
            b"text",
            'text/plain; charset="utf-8',
            None,
            "invalid_charset_metadata",
        ),
        (
            b"text",
            "text/plain; charset==utf-8",
            None,
            "invalid_charset_metadata",
        ),
        (
            b"text",
            "text/plain; charset=utf-8; charset=cp1252",
            None,
            "invalid_charset_metadata",
        ),
        (
            b"text",
            "text/plain; charset=\x00",
            None,
            "invalid_charset_metadata",
        ),
        (
            b"text",
            "malformed-content-type; charset=utf-8",
            None,
            "invalid_charset_metadata",
        ),
        (
            b"<meta charset='not-a-codec'>text",
            None,
            "html",
            "unsupported_encoding",
        ),
        (b"\xff", None, None, "invalid_encoding"),
        (b"\x00\x01\x02", None, None, "binary_content"),
        (
            b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj",
            None,
            None,
            "binary_content",
        ),
        (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR",
            None,
            None,
            "binary_content",
        ),
        (
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01",
            None,
            None,
            "binary_content",
        ),
        (
            b"GIF89a\x01\x00\x01\x00\x00\x00\x00\x2c\x00\x00\x3b",
            None,
            None,
            "binary_content",
        ),
        (b"\x1f\x8b\x08\x00compressed", None, None, "binary_content"),
        (
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            None,
            None,
            "binary_content",
        ),
        (b"PK\x03\x04\x00", None, None, "binary_content"),
        (
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x00",
            None,
            None,
            "binary_content",
        ),
        (b"SQLite format 3\x00", None, None, "binary_content"),
        (b"\x01A\x02", None, None, "binary_content"),
    ],
)
def test_decoder_returns_controlled_errors(
    content,
    content_type,
    format_hint,
    code,
):
    with pytest.raises(DecodingError) as error:
        Decoder.decode(
            content,
            content_type=content_type,
            format_hint=format_hint,
        )

    assert error.value.code == code


def test_decoder_accepts_empty_content():
    decoded = Decoder.decode(b"")

    assert decoded.text == ""
    assert decoded.encoding == "utf-8"
    assert decoded.encoding_source == "fallback"


def test_decoder_gives_bom_precedence_over_conflicting_declared_charset():
    original = b"\xef\xbb\xbfcaf\xc3\xa9"

    decoded = Decoder.decode(
        original,
        content_type="text/plain; charset=windows-1252",
    )

    assert decoded.text == "café"
    assert decoded.encoding_source == "bom"
    assert original.startswith(b"\xef\xbb\xbf")


def test_decoder_does_not_ignore_malformed_charset_when_bom_is_present():
    with pytest.raises(DecodingError) as error:
        Decoder.decode(
            b"\xef\xbb\xbftext",
            content_type='text/plain; charset="utf-8',
        )

    assert error.value.code == "invalid_charset_metadata"


def test_decoder_http_charset_precedes_conflicting_html_meta():
    decoded = Decoder.decode(
        b"<meta charset='windows-1252'><p>caf\xc3\xa9</p>",
        content_type="text/html; charset=utf-8",
        format_hint="html",
    )

    assert decoded.text == "<meta charset='windows-1252'><p>café</p>"
    assert decoded.encoding == "utf-8"
    assert decoded.encoding_source == "http_charset"


def test_decoder_does_not_reject_signature_like_text_prefixes():
    for content in (
        b"%PDF-1.7 is ordinary text",
        b"GIF87a is ordinary text",
    ):
        decoded = Decoder.decode(content)
        assert decoded.text == content.decode("utf-8")


def test_decoder_is_deterministic_across_calls():
    content = b"\xef\xbb\xbfhello"

    assert Decoder.decode(content) == Decoder.decode(content)
