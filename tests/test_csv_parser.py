from __future__ import annotations

from pathlib import Path

from osint.processing.models import CollectionInput
from osint.processing.parsers import CSVParser, ParserRegistry


RESOURCE_ID = "e16a9571-d248-4f34-9570-616994f6d2c8"
CSV_MIME_TYPE = "text/csv"


def _resource(
    path: Path,
    *,
    resource_type: str = "csv",
    content_type: str = CSV_MIME_TYPE,
) -> CollectionInput:
    return CollectionInput(
        source_url="https://example.test/data.csv",
        final_url="https://example.test/data.csv",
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
    resource_type: str = "csv",
    content_type: str = CSV_MIME_TYPE,
):
    return CSVParser(base_dir=path.parent).parse(
        _resource(
            path,
            resource_type=resource_type,
            content_type=content_type,
        ),
        resource_id=RESOURCE_ID,
    )


def _table(result) -> dict:
    assert result.documents
    assert result.documents[0].tables
    return result.documents[0].tables[0]


def test_csv_preserves_conventional_header_row_as_data(tmp_path):
    path = tmp_path / "header.csv"
    path.write_text(
        "Name,Age\nAlice,31\nBob,29\n",
        encoding="utf-8",
        newline="",
    )

    result = _parse(path)
    table = _table(result)

    assert result.extraction_status == "success"
    assert table["has_header"] is False
    assert table["header"] is None
    assert [row["is_header"] for row in table["rows"]] == [False, False, False]
    assert [
        [cell["value"] for cell in row["cells"]]
        for row in table["rows"]
    ] == [
        ["Name", "Age"],
        ["Alice", "31"],
        ["Bob", "29"],
    ]
    assert all(
        "header" not in cell
        for row in table["rows"]
        for cell in row["cells"]
    )
    assert table["row_count"] == 3
    assert result.documents[0].text == "Name,Age\nAlice,31\nBob,29\n"


def test_csv_parses_without_header_and_preserves_multiple_rows(tmp_path):
    path = tmp_path / "no-header.csv"
    path.write_text("1,2\n3,4\n5,6\n", encoding="utf-8", newline="")

    table = _table(_parse(path))

    assert table["has_header"] is False
    assert table["header"] is None
    assert [[cell["value"] for cell in row["cells"]] for row in table["rows"]] == [
        ["1", "2"], ["3", "4"], ["5", "6"],
    ]
    assert all(not row["is_header"] for row in table["rows"])
    assert all(
        "header" not in cell
        for row in table["rows"]
        for cell in row["cells"]
    )


def test_csv_mixed_type_rows_are_not_mistaken_for_a_header(tmp_path):
    path = tmp_path / "mixed-no-header.csv"
    content = "1,alpha\nbeta,2\ngamma,3\n"
    path.write_text(content, encoding="utf-8", newline="")

    result = _parse(path)
    table = _table(result)

    assert result.documents[0].text == content
    assert table["has_header"] is False
    assert table["header"] is None
    assert [row["is_header"] for row in table["rows"]] == [False, False, False]
    assert [
        [cell["value"] for cell in row["cells"]]
        for row in table["rows"]
    ] == [["1", "alpha"], ["beta", "2"], ["gamma", "3"]]
    assert all(
        "header" not in cell
        for row in table["rows"]
        for cell in row["cells"]
    )


def test_csv_headerless_mixed_types_remain_data(tmp_path):
    path = tmp_path / "mixed-data.csv"
    path.write_text(
        "alpha,1\nbeta,2\ngamma,3\n",
        encoding="utf-8",
        newline="",
    )

    table = _table(_parse(path))

    assert table["has_header"] is False
    assert table["header"] is None
    assert [row["is_header"] for row in table["rows"]] == [False, False, False]
    assert [
        [cell["value"] for cell in row["cells"]]
        for row in table["rows"]
    ] == [["alpha", "1"], ["beta", "2"], ["gamma", "3"]]


def test_csv_preserves_ambiguous_header_shapes_as_data(tmp_path):
    cases = {
        "reported": (
            "apple,one\nfoo,1\nbar,2\n",
            [["apple", "one"], ["foo", "1"], ["bar", "2"]],
        ),
        "headerless-numeric": (
            "1,2\n3,4\n5,6\n",
            [["1", "2"], ["3", "4"], ["5", "6"]],
        ),
        "headerless-text-only": (
            "Alice,Hanoi\nBob,Hue\nCarol,Da Nang\n",
            [["Alice", "Hanoi"], ["Bob", "Hue"], ["Carol", "Da Nang"]],
        ),
        "two-data-records": (
            "alpha,1\nbeta,2\n",
            [["alpha", "1"], ["beta", "2"]],
        ),
        "text-only-header": (
            "Name,City\nAlice,Hanoi\nBob,Hue\n",
            [["Name", "City"], ["Alice", "Hanoi"], ["Bob", "Hue"]],
        ),
        "numeric-header": (
            "2024,Age\n1,20\n2,30\n",
            [["2024", "Age"], ["1", "20"], ["2", "30"]],
        ),
        "empty-first-row-cell": (
            "Name,\nAlice,1\nBob,2\n",
            [["Name", ""], ["Alice", "1"], ["Bob", "2"]],
        ),
        "one-data-record": (
            "Name,Age\nAlice,31\n",
            [["Name", "Age"], ["Alice", "31"]],
        ),
        "inconsistent-widths": (
            "Name,Age\nAlice,31\nBob,29,extra\n",
            [["Name", "Age"], ["Alice", "31"], ["Bob", "29", "extra"]],
        ),
        "empty-row": (
            "Name,Age\n\nAlice,31\nBob,29\n",
            [["Name", "Age"], [], ["Alice", "31"], ["Bob", "29"]],
        ),
    }

    for name, (content, expected_rows) in cases.items():
        path = tmp_path / f"{name}.csv"
        path.write_text(content, encoding="utf-8", newline="")

        result = _parse(path)
        table = _table(result)

        assert table["has_header"] is False, name
        assert table["header"] is None, name
        assert [row["is_header"] for row in table["rows"]] == [
            False
        ] * len(expected_rows), name
        assert [
            [cell["value"] for cell in row["cells"]]
            for row in table["rows"]
        ] == expected_rows, name
        assert all(
            "header" not in cell
            for row in table["rows"]
            for cell in row["cells"]
        ), name
        assert result.documents[0].text == content, name


def test_csv_ambiguous_single_data_row_is_preserved_as_data(tmp_path):
    path = tmp_path / "ambiguous.csv"
    path.write_text(
        "Name,Age\nAlice,31\n",
        encoding="utf-8",
        newline="",
    )

    table = _table(_parse(path))

    assert table["has_header"] is False
    assert table["header"] is None
    assert [row["is_header"] for row in table["rows"]] == [False, False]
    assert table["rows"][1]["cells"] == [
        {"column_index": 1, "value": "Alice"},
        {"column_index": 2, "value": "31"},
    ]


def test_csv_preserves_empty_cells_and_empty_rows(tmp_path):
    path = tmp_path / "empty-cells.csv"
    path.write_text("Name,Value\n\nAlice,\n", encoding="utf-8", newline="")

    table = _table(_parse(path))

    assert table["has_header"] is False
    assert table["header"] is None
    assert [row["is_header"] for row in table["rows"]] == [False, False, False]
    assert table["rows"][1]["cells"] == []
    assert table["rows"][2]["cells"][1]["value"] == ""
    assert table["row_count"] == 3


def test_csv_handles_quotes_escaped_quotes_and_multiline_fields(tmp_path):
    path = tmp_path / "quoted.csv"
    content = (
        'Name,Note\n'
        'Alice,"said ""hello"", then left"\n'
        'Bob,"line one\nline two"\n'
    )
    path.write_text(content, encoding="utf-8", newline="")

    result = _parse(path)
    table = _table(result)

    assert result.extraction_status == "success"
    assert table["rows"][1]["cells"][1]["value"] == 'said "hello", then left'
    assert table["rows"][2]["cells"][1]["value"] == "line one\nline two"
    assert result.documents[0].text == content
    assert result.documents[0].blocks[2]["start"] == content.index('Bob,')
    assert result.documents[0].blocks[2]["end"] == len(content)


def test_csv_detects_semicolon_delimiter_without_inferring_a_header(tmp_path):
    path = tmp_path / "semicolon.csv"
    path.write_text(
        "name;score\nAlice;1\nBob;2\n",
        encoding="utf-8",
        newline="",
    )

    table = _table(_parse(path))

    assert table["delimiter"] == ";"
    assert table["has_header"] is False
    assert table["header"] is None
    assert [row["is_header"] for row in table["rows"]] == [False, False, False]
    assert [
        [cell["value"] for cell in row["cells"]]
        for row in table["rows"]
    ] == [["name", "score"], ["Alice", "1"], ["Bob", "2"]]
    assert all(
        "header" not in cell
        for row in table["rows"]
        for cell in row["cells"]
    )


def test_csv_empty_file_returns_empty_successful_document(tmp_path):
    path = tmp_path / "empty.csv"
    path.write_bytes(b"")

    result = _parse(path)

    assert result.extraction_status == "success"
    assert result.documents[0].text == ""
    assert _table(result)["rows"] == []
    assert _table(result)["has_header"] is False
    assert _table(result)["header"] is None
    assert result.errors == []


def test_csv_malformed_quoted_field_returns_failed_result(tmp_path):
    path = tmp_path / "malformed.csv"
    path.write_text(
        'name,note\nAlice,"unterminated',
        encoding="utf-8",
        newline="",
    )

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.documents == []
    assert result.errors[0].error_code == "CSV_INVALID_FORMAT"


def test_csv_accepts_collected_text_plain_csv_metadata(tmp_path):
    path = tmp_path / "plain.csv"
    path.write_text("id,value\n1,2\n", encoding="utf-8", newline="")

    result = _parse(path, content_type="text/plain")

    assert result.extraction_status == "success"
    assert result.source.mime_type == "text/plain"


def test_csv_decodes_explicit_charset_and_preserves_original_bytes(tmp_path):
    path = tmp_path / "windows-1252.csv"
    original = "name\ncafé\n".encode("windows-1252")
    path.write_bytes(original)

    result = _parse(
        path,
        content_type="text/csv; charset=windows-1252",
    )

    assert result.extraction_status == "success"
    assert result.documents[0].text == "name\ncafé\n"
    assert result.metadata["csv"]["encoding"] == "cp1252"
    assert result.metadata["csv"]["encoding_source"] == "http_charset"
    assert path.read_bytes() == original


def test_csv_mime_fallback_parser_accepts_unknown_resource_type(tmp_path):
    path = tmp_path / "mime-fallback.csv"
    path.write_text("a,b\n1,2\n", encoding="utf-8", newline="")
    parser = CSVParser(base_dir=tmp_path)
    resource = _resource(
        path,
        resource_type="unknown",
        content_type=CSV_MIME_TYPE,
    )
    registry = ParserRegistry()
    registry.register(parser)

    selection = registry.select(resource)

    assert selection.selected
    assert selection.parser is parser
    result = parser.parse(resource, resource_id=RESOURCE_ID)
    assert result.extraction_status == "success"


def test_csv_rejects_invalid_utf8_without_replacement(tmp_path):
    path = tmp_path / "invalid-encoding.csv"
    path.write_bytes(b"name\n\xff")

    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "CSV_INVALID_ENCODING"
