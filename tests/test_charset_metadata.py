from pathlib import Path

import pytest

from osint.processing.models import CollectionInput
from osint.processing.parsers import HTMLParser, TXTParser
from osint.processing.parsers.decoder import Decoder, DecodingError


RESOURCE_ID = "2f1c1d57-3c22-4efb-8ec2-4e51b063c095"
PARSERS = (
    ("html", HTMLParser, "text/html", b"<p>Hello</p>"),
    ("txt", TXTParser, "text/plain", b"Hello"),
)
MALFORMED = (
    "charset utf-8",
    "charset: utf-8",
    "charset",
    "charset =",
    "ChArSeT utf-8",
    "charset=utf-8; charset: utf-8",
    "charset utf-8; charset=utf-8",
)


def _resource(path: Path, name: str, content_type: str) -> CollectionInput:
    return CollectionInput(
        source_url="https://example.test/file",
        final_url="https://example.test/file",
        discovered_from=None,
        discovery_method="seed",
        discovery_input="seed",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name=path.name,
        storage_path=str(path),
        content_type=content_type,
        resource_type=name,
        file_size=path.stat().st_size,
        http_status=200,
        content_length=path.stat().st_size,
        collection_status="success",
        validation_errors=[],
        storage_path_status="accessible",
        eligible_for_processing=True,
        ineligibility_reasons=[],
        raw_record={},
    )


@pytest.mark.parametrize("name,parser_class,mime,content", PARSERS)
@pytest.mark.parametrize("parameter", MALFORMED)
@pytest.mark.parametrize("bom", (False, True))
def test_malformed_charset_is_reported_before_bom(
    tmp_path, name, parser_class, mime, content, parameter, bom
):
    path = tmp_path / f"file.{name}"
    path.write_bytes((b"\xef\xbb\xbf" if bom else b"") + content)
    content_type = f"{mime}; boundary=example; {parameter}"

    result = parser_class(base_dir=tmp_path).parse(
        _resource(path, name, content_type), resource_id=RESOURCE_ID
    )

    assert result.extraction_status == "failed"
    assert result.documents == []
    assert result.metadata[name] == {}
    assert [error.error_code for error in result.errors] == [
        f"{name.upper()}_INVALID_CHARSET_METADATA"
    ]
    assert result.errors[0].severity == "error"
    assert result.errors[0].recoverable is False


@pytest.mark.parametrize("name,parser_class,mime,content", PARSERS)
@pytest.mark.parametrize(
    "parameters,bom,encoding,source",
    (
        ("charset=utf-8", False, "utf-8", "http_charset"),
        ('charset="utf-8"', False, "utf-8", "http_charset"),
        ("ChArSeT = 'UTF-8'; boundary=example", False, "utf-8", "http_charset"),
        ('note="hello; charset=utf-8"; charset = "utf-8"; version=1', False, "utf-8", "http_charset"),
        ('note="hello; charset=utf-8"; charset-extra=yes', False, "utf-8", "fallback"),
        ('note="escaped \\"; charset=bogus\\" quote"; version=1', False, "utf-8", "fallback"),
        ("other='hello; charset=utf-8", False, "utf-8", "http_charset"),
        ("boundary=example; format=flowed", True, "utf-8-sig", "bom"),
        ("charset=windows-1252; format=flowed", True, "utf-8-sig", "bom"),
        ("format=flowed", False, "utf-8", "fallback"),
        ("", False, "utf-8", "fallback"),
        ("", True, "utf-8-sig", "bom"),
    ),
)
def test_valid_content_type_preserves_encoding_and_warnings(
    tmp_path, name, parser_class, mime, content, parameters, bom, encoding, source
):
    path = tmp_path / f"valid.{name}"
    path.write_bytes((b"\xef\xbb\xbf" if bom else b"") + content)
    result = parser_class(base_dir=tmp_path).parse(
        _resource(path, name, f" {mime.upper()} ; {parameters}"),
        resource_id=RESOURCE_ID,
    )

    assert result.extraction_status == "success"
    assert result.documents[0].text == "Hello"
    assert result.metadata[name]["encoding"] == encoding
    assert result.metadata[name]["encoding_source"] == source
    assert result.errors == []


@pytest.mark.parametrize("name,parser_class,mime,content", PARSERS)
def test_unknown_charset_still_reports_unsupported(
    tmp_path, name, parser_class, mime, content
):
    path = tmp_path / f"unsupported.{name}"
    path.write_bytes(content)
    result = parser_class(base_dir=tmp_path).parse(
        _resource(path, name, f"{mime}; charset=unknown-codec"),
        resource_id=RESOURCE_ID,
    )
    assert result.extraction_status == "failed"
    assert result.documents == []
    assert result.metadata[name] == {}
    assert [error.error_code for error in result.errors] == [
        f"{name.upper()}_UNSUPPORTED_ENCODING"
    ]
    assert result.errors[0].severity == "error"


@pytest.mark.parametrize("parameter", MALFORMED)
def test_decoder_rejects_malformed_charset_parameters(parameter):
    with pytest.raises(DecodingError) as error:
        Decoder.decode(b"Hello", content_type=f"text/plain; {parameter}")
    assert error.value.code == "invalid_charset_metadata"


def test_html_legacy_fallback_still_reports_uncertainty(tmp_path):
    path = tmp_path / "legacy.html"
    path.write_bytes(b"<p>caf\xe9</p>")
    result = HTMLParser(base_dir=tmp_path).parse(
        _resource(path, "html", 'text/html; note="charset=utf-8; test"'),
        resource_id=RESOURCE_ID,
    )
    assert result.extraction_status == "success"
    assert result.documents[0].text == "café"
    assert result.metadata["html"]["encoding"] == "cp1252"
    assert result.metadata["html"]["encoding_source"] == "fallback"
    assert result.metadata["html"]["encoding_confidence"] == "low"
    assert [error.error_code for error in result.errors] == [
        "HTML_ENCODING_FALLBACK_UNCERTAIN"
    ]
    assert result.errors[0].severity == "warning"
