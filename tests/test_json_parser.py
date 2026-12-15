from __future__ import annotations

from pathlib import Path

from osint.processing.models import CollectionInput
from osint.processing.parsers import JSONParser, ParserRegistry


RESOURCE_ID = "47c1f923-6704-440d-a0e5-5f366cd48a50"
JSON_MIME_TYPE = "application/json"


def _resource(
    path: Path,
    *,
    resource_type: str = "json",
    content_type: str = JSON_MIME_TYPE,
) -> CollectionInput:
    return CollectionInput(
        source_url="https://example.test/data.json",
        final_url="https://example.test/data.json",
        discovered_from=None,
        discovery_method="seed",
        discovery_input="seed",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name=path.name,
        storage_path=str(path),
        content_type=content_type,
        resource_type=resource_type,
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


def _parse(
    path: Path,
    *,
    resource_type: str = "json",
    content_type: str = JSON_MIME_TYPE,
):
    return JSONParser(base_dir=path.parent).parse(
        _resource(
            path,
            resource_type=resource_type,
            content_type=content_type,
        ),
        resource_id=RESOURCE_ID,
    )


def _value(result):
    assert result.documents
    return result.documents[0].structured_data[0]["value"]


def test_json_preserves_nested_object_array_primitives_and_unicode(tmp_path):
    path = tmp_path / "nested.json"
    content = (
        '{"name":"Nguyễn Ánh","active":true,"missing":null,'
        '"count":3,"ratio":1.5,"items":[{"x":1},["a","b"]]}'
    )
    path.write_text(content, encoding="utf-8")

    result = _parse(path)
    value = _value(result)

    assert result.extraction_status == "success"
    assert value == {
        "name": "Nguyễn Ánh",
        "active": True,
        "missing": None,
        "count": 3,
        "ratio": 1.5,
        "items": [{"x": 1}, ["a", "b"]],
    }
    assert result.documents[0].text == content
    assert result.documents[0].blocks[0]["end"] == len(content)


def test_json_preserves_top_level_array_and_nested_arrays(tmp_path):
    path = tmp_path / "array.json"
    path.write_text('[1,["hai",{"ba":3}],false]', encoding="utf-8")

    result = _parse(path)

    assert _value(result) == [1, ["hai", {"ba": 3}], False]


def test_json_accepts_empty_object_and_empty_array(tmp_path):
    object_path = tmp_path / "object.json"
    object_path.write_text("{}", encoding="utf-8")
    array_path = tmp_path / "array.json"
    array_path.write_text("[]", encoding="utf-8")

    assert _value(_parse(object_path)) == {}
    assert _value(_parse(array_path)) == []


def test_json_accepts_top_level_primitives(tmp_path):
    path = tmp_path / "primitive.json"
    path.write_text("null", encoding="utf-8")

    result = _parse(path)

    assert result.extraction_status == "success"
    assert _value(result) is None


def test_json_empty_file_returns_clear_failure(tmp_path):
    path = tmp_path / "empty.json"
    path.write_bytes(b"")

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "JSON_EMPTY_FILE"


def test_json_malformed_or_nonstandard_content_returns_failure(tmp_path):
    path = tmp_path / "malformed.json"
    path.write_text('{"value":', encoding="utf-8")

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "JSON_INVALID_FORMAT"

    path.write_text('{"value": NaN}', encoding="utf-8")
    nonstandard = _parse(path)

    assert nonstandard.extraction_status == "failed"
    assert nonstandard.errors[0].error_code == "JSON_INVALID_FORMAT"


def test_json_duplicate_keys_are_not_silently_discarded(tmp_path):
    path = tmp_path / "duplicate-keys.json"
    path.write_text('{"key":1,"key":2}', encoding="utf-8")

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "JSON_INVALID_FORMAT"
    assert "duplicate key" in result.errors[0].message


def test_json_rejects_invalid_utf8(tmp_path):
    path = tmp_path / "invalid-encoding.json"
    path.write_bytes(b'{"value":"\xff"}')

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "JSON_INVALID_ENCODING"


def test_json_decodes_explicit_charset_and_preserves_original_bytes(tmp_path):
    path = tmp_path / "windows-1252.json"
    original = b'{"name":"caf\xe9"}'
    path.write_bytes(original)

    result = _parse(
        path,
        content_type="application/json; charset=windows-1252",
    )

    assert result.extraction_status == "success"
    assert result.documents[0].text == '{"name":"café"}'
    assert _value(result) == {"name": "café"}
    assert result.metadata["json"]["encoding"] == "cp1252"
    assert result.metadata["json"]["encoding_source"] == "http_charset"
    assert path.read_bytes() == original


def test_json_mime_fallback_parser_accepts_unknown_resource_type(tmp_path):
    path = tmp_path / "mime-fallback.json"
    path.write_text('{"value":1}', encoding="utf-8")
    parser = JSONParser(base_dir=tmp_path)
    resource = _resource(path, resource_type="unknown")
    registry = ParserRegistry()
    registry.register(parser)

    selection = registry.select(resource)

    assert selection.selected
    assert selection.parser is parser
    result = parser.parse(resource, resource_id=RESOURCE_ID)
    assert result.extraction_status == "success"


def test_json_reports_integer_exceeding_runtime_digit_limit(tmp_path):
    path = tmp_path / "integer-too-large.json"
    path.write_text("9" * 5000, encoding="utf-8")

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "JSON_NUMERIC_LIMIT_EXCEEDED"
    assert "digit-conversion limit" in result.errors[0].message
    assert result.documents == []


def test_json_preserves_representable_decimal_and_exponent_values(tmp_path):
    path = tmp_path / "numbers.json"
    path.write_text(
        '[0.1,1.25e2,1e300,123456789012345678901234567890]',
        encoding="utf-8",
    )

    result = _parse(path)

    assert result.extraction_status == "success"
    assert _value(result) == [
        0.1,
        125.0,
        1e300,
        123456789012345678901234567890,
    ]


def test_json_accepts_numerically_exact_float_round_trips(tmp_path):
    path = tmp_path / "exact-numbers.json"
    path.write_text(
        '[0.1,1.20,1.2,1.25e2,1e308,-0.1,-1.20,-1.25e2]',
        encoding="utf-8",
    )

    result = _parse(path)

    assert result.extraction_status == "success"
    assert _value(result) == [
        0.1,
        1.2,
        1.2,
        125.0,
        1e308,
        -0.1,
        -1.2,
        -125.0,
    ]


def test_json_rejects_decimal_tokens_that_round_to_a_different_float(tmp_path):
    for number in (
        "1.234567890123456789",
        "0.10000000000000001",
        "-1.234567890123456789",
        "-0.10000000000000001",
    ):
        path = tmp_path / "imprecise-number.json"
        path.write_text(number, encoding="utf-8")

        result = _parse(path)

        assert result.extraction_status == "failed"
        assert result.errors[0].error_code == "JSON_NUMERIC_LIMIT_EXCEEDED"
        assert "precision loss" in result.errors[0].message
        assert result.documents == []


def test_json_rejects_exponents_outside_the_extraction_float_range(tmp_path):
    for number in ("1e999", "1e-9999", "-1e999", "-1e-9999"):
        path = tmp_path / "number.json"
        path.write_text(number, encoding="utf-8")

        result = _parse(path)

        assert result.extraction_status == "failed"
        assert result.errors[0].error_code == "JSON_NUMERIC_LIMIT_EXCEEDED"
        assert result.documents == []
