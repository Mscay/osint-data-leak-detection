"""P51: họ tên/ngày sinh/quê quán kèm nhãn trong nội dung trang web là thông tin công khai; ở tệp tài liệu vẫn là nghi lộ lọt."""
from __future__ import annotations

from test_p31_report import ev, res, tier_of

LABELED = "personal_information.labeled_field"


def labeled(value: str = "Hà Đức Minh", **kw):
    return res(LABELED, [ev(value)], category="personal_information", hint="low", **kw)


def test_labeled_personal_field_in_page_text_is_public_tier() -> None:
    assert tier_of(labeled()) == [("public_info", "visible_page_text")]
    assert tier_of(labeled("12/03/1975", file_type="html")) == [("public_info", "visible_page_text")]


def test_labeled_personal_field_in_documents_and_metadata_stays_exposure() -> None:
    assert tier_of(labeled(file_type="pdf", url="http://s/ds.pdf")) == [("exposure", "non_page_resource")]
    assert tier_of(labeled(file_type="xlsx", url="http://s/ds.xlsx")) == [("exposure", "non_page_resource")]
    assert tier_of(res(LABELED, [ev("Hà Đức Minh", origin="metadata", target="metadata")], category="personal_information", hint="low")) == [
        ("exposure", "non_content_origin")
    ]


def test_other_personal_information_rules_are_unchanged() -> None:
    assert tier_of(res("personal_information.document_author_metadata", [ev("Nguyen Van An")], category="personal_information", hint="low"))[0][0] == "exposure"
