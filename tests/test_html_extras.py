"""HTML parser 1.1.0: <pre> line structure, HTML comments and inline scripts."""

from __future__ import annotations

import re

import osint.processing.parsers.html as html_module
from osint.processing.content_extractor import ContentExtractionPolicy, extract_content
from osint.processing.models import CollectionInput, RawExtraction
from osint.processing.parsers import HTMLParser

RESOURCE_ID = "2f1c1d57-3c22-4efb-8ec2-4e51b063c095"
ALLOWED_KINDS = {"heading", "paragraph", "body_text"}


def _resource(path):
    size = path.stat().st_size
    return CollectionInput(
        source_url="https://example.test/page",
        final_url="https://example.test/page",
        discovered_from="https://example.test/",
        discovery_method="html_link",
        discovery_input="discovery.json",
        collected_at="2026-11-04T00:00:00+00:00",
        file_name=path.name,
        storage_path=str(path),
        content_type="text/html",
        resource_type="html",
        file_size=size,
        http_status=200,
        content_length=size,
        collection_status="success",
        validation_errors=[],
        storage_path_status="accessible",
        eligible_for_processing=True,
        ineligibility_reasons=[],
        raw_record={"source_url": "https://example.test/page"},
    )


def _parse(tmp_path, content):
    path = tmp_path / "page.html"
    path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return HTMLParser().parse(_resource(path), resource_id=RESOURCE_ID)


def _tags(result):
    return [block["tag"] for block in result.documents[0].blocks]


def _block_text(result, tag, index=1):
    document = result.documents[0]
    for block in document.blocks:
        if block["tag"] == tag and block["element_index"] == index:
            return document.text[block["start"]:block["end"]]
    raise AssertionError(f"no block {tag}-{index}")


# ---------------------------------------------------------------- <pre>

def test_pre_keeps_line_structure_as_its_own_block(tmp_path):
    result = _parse(tmp_path, "<pre>line one\nline two\nline three</pre>")

    document = result.documents[0]
    assert document.text == "line one\nline two\nline three"
    assert _tags(result) == ["pre"]
    block = document.blocks[0]
    assert block["kind"] == "body_text"
    assert block["block_id"] == "pre-1"
    assert block["locator"] == {"element": "pre", "index": 1}


def test_pre_normalizes_crlf_and_drops_leading_blank_lines_and_tail(tmp_path):
    result = _parse(tmp_path, b"<pre>\r\n\r\n  indented\r\nnext   \r\n\r\n</pre>")

    assert _block_text(result, "pre") == "  indented\nnext"


def test_pre_whitespace_only_or_empty_creates_no_block(tmp_path):
    result = _parse(tmp_path, "<pre>  \n\n </pre><pre></pre><p>kept</p>")

    assert _tags(result) == ["p"]


def test_pre_makes_line_anchored_patterns_work(tmp_path):
    result = _parse(tmp_path, (
        "<pre>\ninterface GigabitEthernet0/1\n"
        " ip address 10.0.0.2 255.255.255.0\n"
        "ip route 0.0.0.0 0.0.0.0 10.0.0.1\n</pre>"
    ))

    text = result.documents[0].text
    assert text is not None
    assert re.search(r"(?m)^ip route \d", text)
    assert re.search(r"(?m)^interface ", text)


def test_pre_with_nested_elements_and_comment_keeps_only_text(tmp_path):
    result = _parse(
        tmp_path,
        "<pre><code>a = 1\n<!-- hidden -->b = 2</code></pre>",
    )

    assert _block_text(result, "pre") == "a = 1\nb = 2"


def test_pre_splits_surrounding_body_text(tmp_path):
    result = _parse(tmp_path, "<body>before<pre>x\ny</pre>after</body>")

    assert result.documents[0].text == "before\nx\ny\nafter"
    assert _tags(result) == ["body", "pre", "body"]


def test_two_pre_blocks_are_numbered(tmp_path):
    result = _parse(tmp_path, "<pre>a</pre><pre>b</pre>")

    assert [b["block_id"] for b in result.documents[0].blocks] == ["pre-1", "pre-2"]


# ------------------------------------------------------------- comments

def test_comment_becomes_a_body_text_block_with_locator(tmp_path):
    result = _parse(tmp_path, "<p>visible</p><!-- TODO: password = Hunter2 -->")

    document = result.documents[0]
    assert document.text == "visible\nTODO: password = Hunter2"
    block = document.blocks[1]
    assert block["kind"] == "body_text"
    assert block["tag"] == "comment"
    assert block["block_id"] == "comment-1"
    assert block["locator"] == {"element": "comment", "index": 1}


def test_multiline_comment_keeps_newlines(tmp_path):
    result = _parse(tmp_path, "<!--\r\n  db_user=app\r\n  db_pass=secret\r\n-->")

    assert _block_text(result, "comment") == "  db_user=app\n  db_pass=secret"


def test_empty_and_whitespace_comments_are_skipped(tmp_path):
    result = _parse(tmp_path, "<!----><!--   \n  --><p>x</p>")

    assert _tags(result) == ["p"]


def test_comments_are_numbered_in_document_order(tmp_path):
    result = _parse(
        tmp_path,
        "<!-- first --><p>x</p><!-- second --><div><!-- third --></div>",
    )

    texts = [_block_text(result, "comment", i) for i in (1, 2, 3)]
    assert texts == ["first", "second", "third"]


def test_comment_in_head_is_extracted_but_title_is_not_body_text(tmp_path):
    result = _parse(
        tmp_path,
        "<html><head><title>T</title><!-- head note --></head>"
        "<body><p>x</p></body></html>",
    )

    assert result.documents[0].text == "x\nhead note"
    assert result.metadata["html"]["title"] == "T"


def test_comment_inside_style_noscript_template_is_ignored(tmp_path):
    result = _parse(
        tmp_path,
        "<style>/* <!-- no --> */</style>"
        "<noscript><!-- skipped --></noscript>"
        "<template><!-- skipped too --></template><p>x</p>",
    )

    assert result.documents[0].text == "x"


def test_conditional_comment_text_is_kept(tmp_path):
    result = _parse(tmp_path, "<!--[if IE]><p>old</p><![endif]-->")

    assert _block_text(result, "comment") == "[if IE]><p>old</p><![endif]"


# -------------------------------------------------------------- scripts

def test_inline_script_becomes_its_own_block(tmp_path):
    result = _parse(
        tmp_path,
        "<p>visible</p><script>\nvar key = 'sk_live_abc';\nrun();\n</script>",
    )

    document = result.documents[0]
    assert document.text == "visible\nvar key = 'sk_live_abc';\nrun();"
    block = document.blocks[1]
    assert (block["tag"], block["kind"]) == ("script", "body_text")
    assert block["locator"] == {"element": "script", "index": 1}


def test_script_with_only_src_or_blank_content_is_skipped(tmp_path):
    result = _parse(
        tmp_path,
        '<script src="app.js"></script><script>   \n </script><p>x</p>',
    )

    assert _tags(result) == ["p"]


def test_json_script_is_included(tmp_path):
    result = _parse(
        tmp_path,
        '<script type="application/json">{"api_key": "abc123"}</script>',
    )

    assert _block_text(result, "script") == '{"api_key": "abc123"}'


def test_script_text_does_not_leak_into_surrounding_paragraph(tmp_path):
    result = _parse(tmp_path, "<p>a<script>x=1</script>b</p>")

    assert _block_text(result, "p") == "ab"
    assert _block_text(result, "script") == "x=1"


def test_script_with_html_comment_marker_stays_one_script_block(tmp_path):
    result = _parse(tmp_path, "<script><!-- var a = 1; --></script>")

    assert _tags(result) == ["script"]
    assert "var a = 1;" in _block_text(result, "script")


def test_script_in_head_is_extracted(tmp_path):
    result = _parse(
        tmp_path,
        "<html><head><script>var cfg = 1;</script></head><body><p>x</p></body></html>",
    )

    assert result.documents[0].text == "x\nvar cfg = 1;"


def test_script_inside_template_or_noscript_is_ignored(tmp_path):
    result = _parse(
        tmp_path,
        "<template><script>one</script></template>"
        "<noscript><script>two</script></noscript><p>x</p>",
    )

    assert result.documents[0].text == "x"


def test_style_noscript_and_template_text_remain_excluded(tmp_path):
    result = _parse(
        tmp_path,
        "<style>S</style><noscript>N</noscript><template>T</template><p>x</p>",
    )

    assert result.documents[0].text == "x"


# ----------------------------------------------------- order and offsets

def test_extras_follow_body_blocks_in_document_order(tmp_path):
    result = _parse(
        tmp_path,
        "<!-- c1 --><script>s1</script><p>p1</p><!-- c2 --><p>p2</p>",
    )

    assert result.documents[0].text == "p1\np2\nc1\ns1\nc2"
    assert [(b["tag"], b["element_index"]) for b in result.documents[0].blocks] == [
        ("p", 1), ("p", 2), ("comment", 1), ("script", 1), ("comment", 2),
    ]


def test_blocks_are_contiguous_with_single_newline_separators(tmp_path):
    result = _parse(
        tmp_path,
        "<h1>H</h1><pre>a\nb</pre><!-- c --><script>s</script>",
    )

    document = result.documents[0]
    text = document.text
    assert text is not None
    previous_end = None
    for block in document.blocks:
        assert block["start"] < block["end"]
        if previous_end is not None:
            assert text[previous_end:block["start"]] == "\n"
        previous_end = block["end"]
    assert previous_end == len(text)


def test_existing_block_ids_do_not_change_when_extras_are_added(tmp_path):
    base = _parse(tmp_path, "<h1>H</h1><p>P</p>")
    extended = _parse(tmp_path, "<h1>H</h1><p>P</p><!-- c --><script>s</script>")

    base_ids = [b["block_id"] for b in base.documents[0].blocks]
    extended_ids = [b["block_id"] for b in extended.documents[0].blocks]
    assert extended_ids[:len(base_ids)] == base_ids
    assert extended_ids[len(base_ids):] == ["comment-1", "script-1"]


def test_no_new_block_kind_is_introduced(tmp_path):
    result = _parse(
        tmp_path,
        "<h1>H</h1><p>P</p><pre>x</pre><!-- c --><script>s</script>",
    )

    assert {b["kind"] for b in result.documents[0].blocks} <= ALLOWED_KINDS


def test_raw_extraction_roundtrip_with_extras(tmp_path):
    result = _parse(tmp_path, "<pre>a\nb</pre><!-- c --><script>s</script>")

    assert RawExtraction.from_json(result.to_json()).to_dict() == result.to_dict()


def test_parser_version_is_bumped(tmp_path):
    result = _parse(tmp_path, "<p>x</p>")

    assert HTMLParser().version == "1.2.0"
    assert result.parser.version == "1.2.0"


# --------------------------------------------------------------- limits

def test_oversized_script_is_skipped_and_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(html_module, "MAX_EXTRA_BLOCK_CHARS", 10)
    result = _parse(
        tmp_path,
        "<p>x</p><script>" + "a" * 11 + "</script><script>small</script>",
    )

    assert result.extraction_status == "success"
    assert result.documents[0].text == "x\nsmall"
    codes = [e.error_code for e in result.errors]
    assert codes == ["HTML_EXTRA_BLOCK_TOO_LARGE"]
    assert result.errors[0].severity == "warning"
    assert result.errors[0].locator == {"element": "script", "index": 1}
    assert _block_text(result, "script", 2) == "small"


def test_oversized_comment_is_skipped_and_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(html_module, "MAX_EXTRA_BLOCK_CHARS", 10)
    result = _parse(tmp_path, "<!-- " + "b" * 11 + " --><p>x</p>")

    assert result.documents[0].text == "x"
    assert result.errors[0].locator == {"element": "comment", "index": 1}


def test_script_exactly_at_the_limit_is_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(html_module, "MAX_EXTRA_BLOCK_CHARS", 10)
    result = _parse(tmp_path, "<script>" + "a" * 10 + "</script>")

    assert result.documents[0].text == "a" * 10
    assert not result.errors


def test_extra_block_count_limit_is_reported_once(tmp_path, monkeypatch):
    monkeypatch.setattr(html_module, "MAX_EXTRA_BLOCKS", 2)
    result = _parse(tmp_path, "<!-- a --><!-- b --><!-- c --><!-- d -->")

    assert result.documents[0].text == "a\nb"
    assert [e.error_code for e in result.errors] == [
        "HTML_EXTRA_BLOCKS_LIMIT_EXCEEDED",
    ]


# ------------------------------------------------ projection (content_extractor)

def test_content_extractor_projects_extras_without_gaps(tmp_path):
    result = _parse(
        tmp_path,
        "<h1>H</h1><pre>a\nb</pre><!-- note --><script>s=1</script>",
    )

    projected = extract_content(result, policy=ContentExtractionPolicy())

    assert projected.status == "success"
    assert projected.errors == [] or all(
        e.error_code == "CONTENT_SYNTHETIC_SEPARATOR" for e in projected.errors
    )
    text_units = [u for u in projected.projection.units if u.kind == "text"]
    assert "".join(u.text or "" for u in text_units) == result.documents[0].text
    assert {u.kind for u in projected.projection.units} <= {
        "text", "table", "structured_data",
    }


def test_content_extractor_marks_skipped_extra_as_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(html_module, "MAX_EXTRA_BLOCK_CHARS", 5)
    result = _parse(tmp_path, "<p>x</p><script>too long script</script>")

    projected = extract_content(result, policy=ContentExtractionPolicy())

    assert projected.status == "partial_success"
    assert "HTML_EXTRA_BLOCK_TOO_LARGE" in [e.error_code for e in projected.errors]


def test_old_parser_version_is_rejected_by_projection(tmp_path):
    result = _parse(tmp_path, "<p>x</p>")
    result.parser.version = "1.0.0"

    projected = extract_content(result, policy=ContentExtractionPolicy())

    assert projected.status == "skipped"
    assert "CONTENT_PARSER_VERSION_UNSUPPORTED" in [
        e.error_code for e in projected.errors
    ]
