import pytest

from osint.processing.models import (
    ContentProjection,
    ContentUnit,
    ParserInfo,
    RawExtraction,
    RawExtractionDocument,
    RawExtractionSource,
)
from osint.processing.normalization import (
    NormalizationPolicy,
    TEXT_NFC_LF_V1,
    normalize_projection,
    normalize_text,
)


@pytest.mark.parametrize(
    ("source", "expected"),
    (
        ("", ""),
        ("ế", "ế"),
        ("e\u0302\u0301", "ế"),
        ("E\u0302\u0301 e\u0302\u0301", "Ế ế"),
        ("a\u0323\u0302", "ậ"),
        ("Tiếng Việt, Hello! 中文 🙂", "Tiếng Việt, Hello! 中文 🙂"),
        ("\n", "\n"),
        ("\r\n", "\n"),
        ("\r", "\n"),
        ("a\r\nb\rc\n\n\r\n", "a\nb\nc\n\n\n"),
        ("  a  \t b , c!  \r\n\t ", "  a  \t b , c!  \n\t "),
    ),
)
def test_text_policy_is_deterministic_and_idempotent(source, expected):
    original = source
    result = normalize_text(source, policy=TEXT_NFC_LF_V1)
    assert result.text == expected
    assert result.policy.name == "text_nfc_lf"
    assert result.policy.version == "1"
    assert result == normalize_text(source, policy=TEXT_NFC_LF_V1)
    assert normalize_text(result.text, policy=TEXT_NFC_LF_V1).text == expected
    assert source == original


def test_canonically_equivalent_vietnamese_strings_match():
    assert normalize_text("ế", policy=TEXT_NFC_LF_V1) == normalize_text(
        "e\u0302\u0301", policy=TEXT_NFC_LF_V1
    )


@pytest.mark.parametrize("value", (None, 42, b"abc", [], True))
def test_non_string_text_is_rejected(value):
    with pytest.raises(TypeError, match="text must be a string"):
        normalize_text(value, policy=TEXT_NFC_LF_V1)


@pytest.mark.parametrize(
    "policy",
    (
        NormalizationPolicy("text_nfc_lf", "2"),
        NormalizationPolicy("different", "1"),
        NormalizationPolicy("text_nfc_lf_v1", "1"),
    ),
)
def test_unsupported_policy_is_rejected(policy):
    with pytest.raises(ValueError, match="Unsupported normalization policy"):
        normalize_text("text", policy=policy)
    with pytest.raises(ValueError, match="Unsupported normalization policy"):
        normalize_projection(ContentProjection(), content_ids=[], policy=policy)


def test_policy_must_be_explicit_and_typed():
    with pytest.raises(TypeError):
        normalize_text("text")
    with pytest.raises(TypeError, match="NormalizationPolicy"):
        normalize_text("text", policy="text_nfc_lf_v1")


def _fixtures():
    text = " e\u0302\u0301\r\nA  "
    raw = RawExtraction(
        source=RawExtractionSource(
            resource_id="2f1c1d57-3c22-4efb-8ec2-4e51b063c095",
            file_type="txt",
            mime_type="text/plain",
        ),
        parser=ParserInfo(name="txt", version="1"),
        extraction_status="success",
        documents=[RawExtractionDocument(
            document_id="doc",
            kind="txt_document",
            ordinal=1,
            locator={"document": 1},
            text=text,
            blocks=[{"block_id": "b1", "start": 1, "end": 4}],
            tables=[{"rows": [{"value": "e\u0302\u0301"}]}],
            links=[{"href": "https://example.test/e\u0302", "text": "e\u0302"}],
            structured_data=[{"value": {"e\u0302": "x\r\n"}}],
        )],
        metadata={"original": "e\u0302\r"},
    )
    projection = ContentProjection(units=[
        ContentUnit(
            content_id="prose",
            kind="text",
            text=text,
            data=None,
            locator={"block_id": "b1", "start": 1, "end": 4},
            source_document_id="doc",
        ),
        ContentUnit(
            content_id="unselected",
            kind="text",
            text="e\u0302\u0301\r\n",
            data=None,
            locator={"line": 2},
            source_document_id="doc",
        ),
        ContentUnit(
            content_id="structured",
            kind="structured_data",
            text=None,
            data={"e\u0302": ["x\r\n", 1, None, "=A1"]},
            locator={"cell": "A1"},
            source_document_id="doc",
        ),
    ])
    return raw, projection


def test_projection_normalizes_only_selected_prose_and_preserves_source():
    raw, projection = _fixtures()
    before_raw = raw.to_dict()
    before_projection = projection.to_dict()
    result = normalize_projection(
        projection, content_ids=["prose"], policy=TEXT_NFC_LF_V1
    )
    assert result.policy == TEXT_NFC_LF_V1
    assert result.normalized_content_ids == ("prose",)
    assert result.projection.units[0].text == " ế\nA  "
    assert result.projection.units[0].locator == before_projection["units"][0]["locator"]
    assert result.projection.units[1].to_dict() == before_projection["units"][1]
    assert result.projection.units[2].to_dict() == before_projection["units"][2]
    assert raw.to_dict() == before_raw
    assert projection.to_dict() == before_projection
    document = raw.documents[0]
    assert document.text[document.blocks[0]["start"]:document.blocks[0]["end"]] == "e\u0302\u0301"
    result.projection.units[0].locator["start"] = 99
    result.projection.units[2].data["e\u0302"].append("changed")
    assert projection.to_dict() == before_projection


def test_projection_selection_order_is_source_order_and_repeatable():
    _, projection = _fixtures()
    first = normalize_projection(
        projection, content_ids=["unselected", "prose"], policy=TEXT_NFC_LF_V1
    )
    assert first.normalized_content_ids == ("prose", "unselected")
    second = normalize_projection(
        first.projection, content_ids=["prose", "unselected"], policy=TEXT_NFC_LF_V1
    )
    assert second.projection.to_dict() == first.projection.to_dict()
    empty = normalize_projection(projection, content_ids=[], policy=TEXT_NFC_LF_V1)
    assert empty.normalized_content_ids == ()
    assert empty.projection.to_dict() == projection.to_dict()
    assert empty.projection is not projection


@pytest.mark.parametrize(
    ("ids", "message"),
    (
        (["missing"], "Unknown content_ids"),
        (["prose", "prose"], "duplicates"),
        (["structured"], "not a text unit"),
        ([""], "non-empty strings"),
        ([3], "non-empty strings"),
    ),
)
def test_invalid_projection_selection_fails_without_mutating_input(ids, message):
    _, projection = _fixtures()
    before = projection.to_dict()
    with pytest.raises(ValueError, match=message):
        normalize_projection(projection, content_ids=ids, policy=TEXT_NFC_LF_V1)
    assert projection.to_dict() == before


def test_invalid_projection_arguments_fail_explicitly():
    with pytest.raises(TypeError, match="ContentProjection"):
        normalize_projection(None, content_ids=[], policy=TEXT_NFC_LF_V1)
    with pytest.raises(TypeError, match="list or tuple"):
        normalize_projection(ContentProjection(), content_ids="prose", policy=TEXT_NFC_LF_V1)
