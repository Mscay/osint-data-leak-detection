"""P62a: cột Giá trị không bị bẻ từng ký tự; câu tóm tắt không đánh đồng 'tài nguyên có phát hiện' với nghi lộ lọt."""
from __future__ import annotations

from osint.report import html_report as hr


def test_value_cell_has_min_width_and_no_char_breaking() -> None:
    css = hr.__dict__.get("CSS") or ""
    src = open(hr.__file__, encoding="utf-8").read()
    assert "td.value{min-width:170px;max-width:360px;overflow-wrap:break-word;word-break:normal}" in src or "td.value{min-width:170px" in css


def test_insight_counts_resources_of_exposure_findings_only() -> None:
    exposure = [
        {"severity": "medium", "category_id": "ip_address", "resources": [{"resource_id": "a"}, {"resource_id": "b"}]},
        {"severity": "low", "category_id": "ip_address", "resources": [{"resource_id": "b"}]},
    ]
    text = hr._insights(exposure, [], {}, {"resources_with_findings": 997}, True)
    assert "2 phát hiện nghi lộ lọt, xuất hiện trong 2 tài nguyên" in text
    assert "997" not in text.split("Nhóm có")[0]
