from __future__ import annotations

from uuid import uuid4

import pytest

import osint.processing.parsers.html as html_module
from osint.processing.models import CollectionInput, RawExtraction
from osint.processing.parsers import HTMLParser, Parser, ParserRegistry
from osint.processing.parsers.html import (
    MAX_TABLE_COLSPAN,
    MAX_TABLE_COLUMNS,
    MAX_TABLE_GRID_CELLS,
    MAX_TABLE_ROWS,
    MAX_TABLE_ROWSPAN,
)


def _resource(path, *, resource_type="html", content_type="text/html"):
    file_size = path.stat().st_size if path.is_file() else 0
    return CollectionInput(
        source_url="https://example.test/page",
        final_url="https://example.test/page",
        discovered_from="https://example.test/",
        discovery_method="html_link",
        discovery_input="discovery.json",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name=path.name,
        storage_path=str(path),
        content_type=content_type,
        resource_type=resource_type,
        file_size=file_size,
        http_status=200,
        content_length=file_size,
        collection_status="success",
        validation_errors=[],
        storage_path_status="accessible",
        eligible_for_processing=True,
        ineligibility_reasons=[],
        raw_record={"source_url": "https://example.test/page"},
    )


def _parse(path, *, resource_type="html", content_type="text/html"):
    return HTMLParser().parse(
        _resource(path, resource_type=resource_type, content_type=content_type),
        resource_id="2f1c1d57-3c22-4efb-8ec2-4e51b063c095",
    )


def _write_html(tmp_path, content, name="page.html"):
    path = tmp_path / name
    path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return path


def test_html01_valid_html_parses_successfully(tmp_path):
    result = _parse(_write_html(tmp_path, "<html><body><p>Hello</p></body></html>"))

    assert result.extraction_status == "success"
    assert result.documents[0].text == "Hello"


def test_html02_extracts_and_normalizes_title(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<html><head><title>  Example \n page </title></head><body></body></html>",
    ))

    assert result.metadata["html"]["title"] == "Example page"


def test_html03_extracts_headings_with_level_and_order(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<h2>Second</h2><h1>First</h1><h3>Third</h3><h4>Fourth</h4>"
        "<h5>Fifth</h5><h6>Last</h6>",
    ))

    headings = result.documents[0].structured_data
    assert [(item["level"], item["text"]) for item in headings] == [
        (2, "Second"),
        (1, "First"),
        (3, "Third"),
        (4, "Fourth"),
        (5, "Fifth"),
        (6, "Last"),
    ]


def test_html04_extracts_paragraphs_in_order(tmp_path):
    result = _parse(_write_html(tmp_path, "<p>First</p><p>Second <b>paragraph</b></p>"))

    document = result.documents[0]
    assert document.text == "First\nSecond paragraph"
    assert [block["kind"] for block in document.blocks] == [
        "paragraph",
        "paragraph",
    ]


def test_html24_preserves_body_text_before_and_after_paragraph(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<body>before <p>inside</p> after</body>",
    ))

    document = result.documents[0]
    assert document.text == "before\ninside\nafter"
    assert [block["kind"] for block in document.blocks] == [
        "body_text",
        "paragraph",
        "body_text",
    ]


def test_html25_preserves_body_text_between_paragraphs(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<p>first</p>middle text<p>last</p>",
    ))

    assert result.documents[0].text == "first\nmiddle text\nlast"


def test_html26_preserves_direct_body_text_with_nested_inline_elements(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<body>outside <span>nested <b>inline</b></span> text"
        "<style>excluded</style><p>paragraph</p></body>",
    ))

    assert result.documents[0].text == "outside nested inline text\nparagraph"
    assert result.documents[0].text.count("paragraph") == 1
    assert "excluded" not in result.documents[0].text


def test_html27_body_and_paragraph_text_are_not_duplicated(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<div>before<p>inside <b>paragraph</b></p>after</div>",
    ))

    text = result.documents[0].text
    assert text == "before\ninside paragraph\nafter"
    assert text.count("inside paragraph") == 1


def test_html05_extracts_links_without_resolving_relative_urls(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        '<a href="../next?q=1">  Next <b>page</b> </a><a href="/other"></a>',
    ))

    assert result.documents[0].links == [
        {
            "href": "../next?q=1",
            "text": "Next page",
            "locator": {"element": "a", "index": 1},
        },
        {
            "href": "/other",
            "text": "",
            "locator": {"element": "a", "index": 2},
        },
    ]


def test_html28_anchor_without_href_is_not_treated_as_link(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        '<a id="anchor">Not a hyperlink</a><a href="">Empty href</a>',
    ))

    assert result.documents[0].links == [
        {
            "href": "",
            "text": "Empty href",
            "locator": {"element": "a", "index": 1},
        },
    ]


def test_html29_anchor_text_preserves_inline_punctuation(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        '<a href="relative"><span>Hello <em>,</em> world!</span></a>',
    ))

    assert result.documents[0].links[0]["text"] == "Hello, world!"
    assert result.documents[0].links[0]["href"] == "relative"


def test_html36_title_heading_and_paragraph_preserve_inline_punctuation(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<title>Title , done</title>"
        "<h1>Heading <span>!</span></h1>"
        "<p>Hello <em>,</em> world!</p>",
    ))

    document = result.documents[0]
    assert result.metadata["html"]["title"] == "Title, done"
    assert document.text == "Heading!\nHello, world!"
    assert document.structured_data[0]["text"] == "Heading!"


def test_html06_extracts_table_rows_columns_and_headers(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<table><thead><tr><th>Name</th><th>Value</th></tr></thead>"
        "<tbody><tr><td>A</td><td>1</td></tr></tbody></table>",
    ))

    table = result.documents[0].tables[0]
    assert [[cell["text"] for cell in row["cells"]] for row in table["rows"]] == [
        ["Name", "Value"],
        ["A", "1"],
    ]
    assert [row["header"] for row in table["rows"]] == [True, False]
    assert [cell["column_index"] for cell in table["rows"][0]["cells"]] == [1, 2]


def test_html06b_extracts_table_caption(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<table><caption> Annual totals </caption><tr><td>2026</td></tr></table>",
    ))

    table = result.documents[0].tables[0]
    assert table["caption"] == "Annual totals"
    assert table["caption_locator"] == {"element": "caption", "table_index": 1}


def test_html30_multiple_tables_and_empty_cells_keep_order(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<table><tr><td>first</td><td></td></tr></table>"
        "<table><tr><td>second</td></tr></table>",
    ))

    tables = result.documents[0].tables
    assert len(tables) == 2
    assert [table["table_index"] for table in tables] == [1, 2]
    assert [[cell["text"] for cell in table["rows"][0]["cells"]] for table in tables] == [
        ["first", ""],
        ["second"],
    ]


def test_html31_nested_tables_keep_separate_rows_and_cell_text(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<table><tr><td>outer <table><tr><td>inner</td></tr></table></td></tr></table>",
    ))

    tables = result.documents[0].tables
    assert len(tables) == 2
    assert tables[0]["rows"][0]["cells"][0]["text"] == "outer"
    assert tables[1]["rows"][0]["cells"][0]["text"] == "inner"


def test_html37_nested_table_captions_belong_to_their_own_table(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<table><caption>Parent</caption><tr><td>"
        "<table><caption>Child</caption><tr><td>"
        "<table><caption>Grandchild</caption><tr><td>x</td></tr></table>"
        "</td></tr></table></td></tr></table>",
    ))

    assert [table["caption"] for table in result.documents[0].tables] == [
        "Parent",
        "Child",
        "Grandchild",
    ]


def test_html38_parent_without_caption_does_not_inherit_nested_caption(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<table><tr><td><table><caption>Child only</caption>"
        "<tr><td>x</td></tr></table></td></tr></table>",
    ))

    assert [table["caption"] for table in result.documents[0].tables] == [
        None,
        "Child only",
    ]


def test_html32_table_cells_preserve_inline_punctuation(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<table><tr><td>Hello <em>,</em> world!</td></tr></table>",
    ))

    assert result.documents[0].tables[0]["rows"][0]["cells"][0]["text"] == (
        "Hello, world!"
    )


def test_html07_table_without_thead_or_th_is_preserved(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<table><tr><td>A</td><td>B</td></tr><tr><td>C</td></tr></table>",
    ))

    assert [
        [cell["text"] for cell in row["cells"]]
        for row in result.documents[0].tables[0]["rows"]
    ] == [["A", "B"], ["C"]]


def test_html07b_rowspan_and_colspan_keep_grid_coordinates(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<table><tr><th rowspan='2'>Name</th><th colspan='2'>Data</th></tr>"
        "<tr><td>A</td><td>B</td></tr></table>",
    ))

    table = result.documents[0].tables[0]
    assert table["rows"][0]["cells"][1]["colspan"] == 2
    assert table["rows"][1]["cells"][0]["column_index"] == 2
    assert table["grid"][1][0] == {
        "cell_index": 1,
        "text": None,
        "covered": True,
    }
    assert not result.errors


@pytest.mark.parametrize(
    ("attribute", "value", "effective"),
    [
        ("rowspan", "0", "rowspan"),
        ("rowspan", "-2", "rowspan"),
        ("rowspan", str(MAX_TABLE_ROWSPAN + 1), "rowspan"),
        ("colspan", "0", "colspan"),
        ("colspan", "-1", "colspan"),
        ("colspan", str(MAX_TABLE_COLSPAN + 1), "colspan"),
        ("colspan", "not-a-number", "colspan"),
    ],
)
def test_html33_invalid_or_oversized_span_is_bounded_and_reported(
    tmp_path,
    attribute,
    value,
    effective,
):
    result = _parse(_write_html(
        tmp_path,
        f"<table><tr><td {attribute}='{value}'>kept</td></tr></table>",
    ))

    cell = result.documents[0].tables[0]["rows"][0]["cells"][0]
    assert cell["text"] == "kept"
    assert cell[effective] == 1
    assert result.extraction_status == "success"
    assert result.errors[0].error_code == "HTML_TABLE_INVALID_SPAN"


def test_html34_row_and_column_limits_bound_table_grid(tmp_path):
    excess_rows = "".join("<tr><td>x</td></tr>" for _ in range(MAX_TABLE_ROWS + 1))
    result = _parse(_write_html(
        tmp_path,
        f"<table>{excess_rows}</table>",
    ))

    table = result.documents[0].tables[0]
    assert len(table["rows"]) == MAX_TABLE_ROWS
    assert len(table["grid"]) <= MAX_TABLE_ROWS
    assert any(error.error_code == "HTML_TABLE_LIMIT_EXCEEDED" for error in result.errors)

    excess_columns = "".join("<td>x</td>" for _ in range(MAX_TABLE_COLUMNS + 1))
    result = _parse(_write_html(
        tmp_path,
        f"<table><tr>{excess_columns}</tr></table>",
    ))

    table = result.documents[0].tables[0]
    assert len(table["rows"][0]["cells"]) == MAX_TABLE_COLUMNS + 1
    assert sum(map(len, table["grid"])) <= MAX_TABLE_GRID_CELLS
    assert table["rows"][0]["cells"][-1]["grid_omitted"] is True
    assert any(error.error_code == "HTML_TABLE_LIMIT_EXCEEDED" for error in result.errors)


def test_html35_total_grid_cell_limit_is_reported_without_losing_cells(tmp_path):
    rows = "".join(
        f"<tr><td colspan='{MAX_TABLE_COLUMNS - 28}'>x</td></tr>"
        for _ in range(MAX_TABLE_GRID_CELLS // (MAX_TABLE_COLUMNS - 28) + 1)
    )
    result = _parse(_write_html(tmp_path, f"<table>{rows}</table>"))

    table = result.documents[0].tables[0]
    assert sum(map(len, table["grid"])) <= MAX_TABLE_GRID_CELLS
    assert table["rows"][-1]["cells"][-1]["text"] == "x"
    assert table["rows"][-1]["cells"][-1]["grid_omitted"] is True
    assert any(error.error_code == "HTML_TABLE_LIMIT_EXCEEDED" for error in result.errors)




def test_html08_malformed_html_is_recovered(tmp_path):
    result = _parse(_write_html(tmp_path, "<html><p>Open <b>tags<p>second"))

    assert result.extraction_status == "success"
    text = result.documents[0].text
    assert text is not None
    assert "Open tags" in text
    assert "second" in text


def test_html09_utf8_decodes_vietnamese(tmp_path):
    result = _parse(_write_html(tmp_path, "<p>Trần Hưng Đạo</p>"))

    assert result.documents[0].text == "Trần Hưng Đạo"
    assert result.metadata["html"]["encoding"] == "utf-8"


def test_html10_utf8_bom_is_detected_and_removed(tmp_path):
    path = _write_html(tmp_path, "\ufeff<p>Tiếng Việt</p>".encode("utf-8"))

    result = _parse(path)

    assert result.documents[0].text == "Tiếng Việt"
    assert result.metadata["html"]["encoding_source"] == "bom"


def test_html11_meta_charset_is_used(tmp_path):
    content = (
        b"<meta charset='windows-1252'><p>caf\xe9</p>"
    )
    result = _parse(_write_html(tmp_path, content))

    assert result.documents[0].text == "café"
    assert result.metadata["html"]["encoding_source"] == "html_meta"


def test_html39_windows_1252_is_used_as_fallback(tmp_path):
    result = _parse(_write_html(tmp_path, b"<p>caf\xe9</p>"))

    assert result.documents[0].text == "café"
    assert result.metadata["html"]["encoding"] == "cp1252"
    assert result.metadata["html"]["encoding_source"] == "fallback"


def test_html39b_cp1252_fallback_is_explicitly_uncertain(tmp_path):
    content = b"<p>\xcf\xf0\xe8\xe2\xe5\xf2</p>"

    result = _parse(_write_html(tmp_path, content))

    assert result.extraction_status == "success"
    assert result.metadata["html"]["encoding"] == "cp1252"
    assert result.metadata["html"]["encoding_confidence"] == "low"
    assert result.errors[0].error_code == "HTML_ENCODING_FALLBACK_UNCERTAIN"
    assert result.errors[0].severity == "warning"


def test_html40_invalid_http_charset_is_reported(tmp_path):
    result = _parse(
        _write_html(tmp_path, b"<meta charset='windows-1252'><p>caf\xe9</p>"),
        content_type="text/html; charset=not-a-real-encoding",
    )

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "HTML_UNSUPPORTED_ENCODING"


def test_html41_invalid_meta_charset_is_reported(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<meta charset='not-a-real-encoding'><p>Tiếng Việt</p>",
    ))

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "HTML_UNSUPPORTED_ENCODING"


@pytest.mark.parametrize(
    ("encoding", "encoding_source"),
    [
        ("utf-16", "bom"),
        ("utf-32", "bom"),
    ],
)
def test_html42_utf16_and_utf32_bom_are_decoded(
    tmp_path,
    encoding,
    encoding_source,
):
    result = _parse(_write_html(
        tmp_path,
        "<p>Tiếng Việt</p>".encode(encoding),
    ))

    assert result.documents[0].text == "Tiếng Việt"
    assert result.metadata["html"]["encoding_source"] == encoding_source


def test_html11b_http_charset_precedes_meta_charset(tmp_path):
    content = b"<meta charset='windows-1252'><p>caf\xc3\xa9</p>"
    result = _parse(_write_html(tmp_path, content), content_type="text/html; charset=utf-8")

    assert result.documents[0].text == "café"
    assert result.metadata["html"]["encoding_source"] == "http_charset"


def test_html_bom_precedes_conflicting_http_charset(tmp_path):
    path = _write_html(
        tmp_path,
        b"\xef\xbb\xbf<p>caf\xc3\xa9</p>",
    )
    result = _parse(
        path,
        content_type="text/html; charset=windows-1252",
    )

    assert result.documents[0].text == "café"
    assert result.metadata["html"]["encoding"] == "utf-8-sig"
    assert result.metadata["html"]["encoding_source"] == "bom"


@pytest.mark.parametrize(
    "content_type",
    [
        "text/html; charset=\x00",
        "text/html; charset=",
        "text/html; charset",
        'text/html; charset="utf-8',
    ],
)
def test_html_malformed_charset_metadata_returns_controlled_failure(
    tmp_path,
    content_type,
):
    result = _parse(
        _write_html(tmp_path, "<p>text</p>"),
        content_type=content_type,
    )

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "HTML_INVALID_CHARSET_METADATA"


def test_html_malformed_content_type_returns_structured_unsupported(tmp_path):
    result = _parse(
        _write_html(tmp_path, "<p>text</p>"),
        content_type="malformed-content-type; charset=utf-8",
    )

    assert result.extraction_status == "unsupported"
    assert result.errors[0].error_code == "HTML_UNSUPPORTED_RESOURCE_METADATA"



def test_html11c_invalid_encoding_fails_without_replacement(tmp_path):
    result = _parse(_write_html(tmp_path, b"<p>bad \x81 byte</p>"))

    assert result.extraction_status == "failed"
    assert result.documents == []
    assert result.errors[0].error_code == "HTML_INVALID_ENCODING"


def test_html12_empty_html_returns_valid_empty_document(tmp_path):
    result = _parse(_write_html(tmp_path, b""))

    assert result.extraction_status == "success"
    assert result.documents[0].text == ""
    assert result.documents[0].blocks == []


def test_html13_missing_file_returns_structured_failure(tmp_path):
    result = _parse(tmp_path / "missing.html")

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "HTML_FILE_NOT_FOUND"


def test_html13b_unreadable_file_returns_structured_failure(tmp_path, monkeypatch):
    path = _write_html(tmp_path, "<p>text</p>")

    def deny_open(path, *_args, **_kwargs):
        del path, _args, _kwargs
        raise PermissionError

    monkeypatch.setattr(type(path), "open", deny_open)
    result = _parse(path)

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "HTML_FILE_ACCESS_DENIED"


def test_html13c_relative_storage_path_uses_parser_base_dir(tmp_path):
    path = _write_html(tmp_path, "<p>relative</p>")
    resource = _resource(path)
    resource.storage_path = path.name
    parser = HTMLParser(base_dir=tmp_path)

    result = parser.parse(
        resource,
        resource_id="2f1c1d57-3c22-4efb-8ec2-4e51b063c095",
    )

    assert result.extraction_status == "success"
    assert result.documents[0].text == "relative"


def test_html13d_relative_parser_base_dir_is_rejected():
    with pytest.raises(ValueError, match="base_dir must be an absolute path"):
        HTMLParser(base_dir="relative/path")


def test_html14_non_html_metadata_is_unsupported(tmp_path):
    result = _parse(
        _write_html(tmp_path, "plain text"),
        resource_type="txt",
        content_type="text/plain",
    )

    assert result.extraction_status == "unsupported"
    assert result.errors[0].error_code == "HTML_UNSUPPORTED_RESOURCE_METADATA"


def test_html14b_pdf_bytes_are_not_extracted_as_html(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj",
    ))

    assert result.extraction_status == "failed"
    assert result.errors[0].error_code == "HTML_INVALID_FORMAT"


def test_html_does_not_reject_text_with_pdf_signature_like_prefix(tmp_path):
    result = _parse(_write_html(tmp_path, b"%PDF-1.7 is ordinary text"))

    assert result.extraction_status == "success"
    assert result.documents[0].text == "%PDF-1.7 is ordinary text"


def test_html_mime_fallback_parser_accepts_unknown_resource_type(tmp_path):
    path = _write_html(tmp_path, "<p>text</p>")
    parser = HTMLParser(base_dir=tmp_path)
    resource = _resource(
        path,
        resource_type="unknown",
        content_type="text/html",
    )
    registry = ParserRegistry()
    registry.register(parser)

    selection = registry.select(resource)

    assert selection.selected
    assert selection.parser is parser
    result = parser.parse(
        resource,
        resource_id="2f1c1d57-3c22-4efb-8ec2-4e51b063c095",
    )
    assert result.extraction_status == "success"


def test_html_enforces_shared_text_size_limit_before_full_read(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(html_module, "MAX_TEXT_FILE_BYTES", 32)
    exact_path = _write_html(tmp_path, b"<p>x</p>" + b" " * 24)

    exact = _parse(exact_path)

    assert exact.extraction_status == "success"
    assert exact.documents[0].text == "x"

    oversized_path = _write_html(
        tmp_path,
        b"<p>x</p>" + b" " * 25,
        name="oversized.html",
    )
    real_open = type(oversized_path).open
    read_sizes = []

    class ReadTracker:
        def __init__(self, file):
            self.file = file

        def __enter__(self):
            self.file.__enter__()
            return self

        def __exit__(self, *args):
            return self.file.__exit__(*args)

        def read(self, size=-1):
            read_sizes.append(size)
            return self.file.read(size)

    def tracked_open(path, *args, **kwargs):
        return ReadTracker(real_open(path, *args, **kwargs))

    monkeypatch.setattr(type(oversized_path), "open", tracked_open)
    oversized = _parse(oversized_path)

    assert oversized.extraction_status == "failed"
    assert oversized.errors[0].error_code == "HTML_RESOURCE_LIMIT_EXCEEDED"
    assert read_sizes == [33]


def test_html15_style_noscript_and_template_are_removed(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<style>secret style</style>"
        "<noscript>secret noscript</noscript><template>secret template</template>"
        "<p>visible</p>",
    ))

    assert result.documents[0].text == "visible"
    assert all(
        unwanted not in result.documents[0].text
        for unwanted in ("secret style", "secret noscript", "secret template")
    )


def test_html15b_inline_script_is_an_extra_block_after_visible_text(tmp_path):
    result = _parse(_write_html(
        tmp_path,
        "<script>secret script</script><p>visible</p>",
    ))

    document = result.documents[0]
    assert document.text == "visible\nsecret script"
    assert [block["tag"] for block in document.blocks] == ["p", "script"]


def test_html16_html_entities_are_decoded(tmp_path):
    result = _parse(_write_html(tmp_path, "<p>Tom &amp; Jerry &lt;3</p>"))

    assert result.documents[0].text == "Tom & Jerry <3"


def test_html17_resource_id_is_preserved(tmp_path):
    resource_id = str(uuid4())
    result = HTMLParser().parse(
        _resource(_write_html(tmp_path, "<p>id</p>")),
        resource_id=resource_id,
    )

    assert result.source.resource_id == resource_id


def test_html18_parser_metadata_matches_interface(tmp_path):
    parser = HTMLParser()
    result = _parse(_write_html(tmp_path, "<p>metadata</p>"))

    assert isinstance(parser, Parser)
    assert parser.name == "html"
    assert parser.version == "1.2.0"
    assert parser.supported_resource_types == ("html", "htm")
    assert parser.supported_mime_types == ("text/html", "application/xhtml+xml")
    assert result.parser.name == parser.name
    assert result.parser.version == parser.version


def test_html19_raw_extraction_roundtrip_is_valid(tmp_path):
    result = _parse(_write_html(tmp_path, "<h1>Title</h1><p>Text</p>"))

    restored = RawExtraction.from_json(result.to_json())

    assert restored.to_dict() == result.to_dict()


def test_html20_text_offsets_and_locations_are_preserved(tmp_path):
    result = _parse(_write_html(tmp_path, "<h1>Heading</h1><p>Paragraph</p>"))

    document = result.documents[0]
    assert document.text == "Heading\nParagraph"
    for block in document.blocks:
        assert document.text[block["start"]:block["end"]] in {"Heading", "Paragraph"}
        assert block["source"] == "html"
        assert block["locator"]["element"] == block["tag"]
        assert block["locator"]["index"] == block["element_index"]
    assert document.structured_data[0]["locator"] == {
        "element": "h1",
        "index": 1,
    }


def test_html20b_title_location_is_preserved_in_metadata(tmp_path):
    result = _parse(_write_html(tmp_path, "<title>Page title</title>"))

    assert result.metadata["html"]["title"] == "Page title"
    assert result.metadata["html"]["title_locator"] == {
        "element": "title",
        "index": 1,
    }


def test_html21_parser_is_compatible_with_registry(tmp_path):
    parser = HTMLParser()
    registry = ParserRegistry()
    registry.register(parser)
    resource = _resource(_write_html(tmp_path, "<title>Page</title><p>Text</p>"))

    selection = registry.select(resource)

    assert selection.selected
    assert selection.parser is parser
    selected_parser = selection.parser
    assert selected_parser is not None
    result = selected_parser.parse(
        resource,
        resource_id="2f1c1d57-3c22-4efb-8ec2-4e51b063c095",
    )
    assert result.extraction_status == "success"
    assert result.documents[0].text == "Text"


def test_html22_xhtml_mime_is_supported(tmp_path):
    result = _parse(
        _write_html(tmp_path, "<p>XHTML</p>"),
        resource_type="html",
        content_type="application/xhtml+xml",
    )

    assert result.extraction_status == "success"


def test_html23_text_only_html_fragment_is_preserved(tmp_path):
    result = _parse(_write_html(tmp_path, "Text-only HTML content"))

    assert result.documents[0].text == "Text-only HTML content"
    assert result.documents[0].blocks[0]["kind"] == "body_text"
