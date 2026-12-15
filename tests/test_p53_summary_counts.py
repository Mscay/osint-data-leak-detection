"""P53: dòng tóm tắt của GUI dùng cùng cách đếm với báo cáo (nghi lộ lọt, mức nghiêm trọng)."""

from __future__ import annotations

from types import SimpleNamespace

from osint.pipeline import summarize


def _result(stats: dict) -> SimpleNamespace:
    return SimpleNamespace(stats=stats, run_fully_scanned=True, blockers=())


def test_summary_counts_exposure_by_severity_like_report() -> None:
    stats = {
        "findings": 381,
        "by_tier": {"exposure": 146, "public_info": 235},
        "exposure_by_severity": {"high": 144, "medium": 2, "low": 0},
        "exposure_by_confidence": {"high": 0, "medium": 2, "low": 144},
        "by_confidence": {"high": 13, "medium": 211, "low": 157},
        "resources_with_findings": 144,
    }
    text = summarize(_result(stats))
    assert "Phát hiện: 381 (nghi lộ lọt 146, thông tin công khai 235)" in text
    assert "mức nghiêm trọng: cao 144, trung bình 2, thấp 0" in text
    assert "độ chắc chắn của mẫu: cao 0, trung bình 2, thấp 144" in text
    assert "cao 13" not in text


def test_summary_keeps_legacy_format_without_tier_stats() -> None:
    text = summarize(_result({"findings": 4, "by_confidence": {"high": 1, "medium": 2, "low": 1}}))
    assert "Phát hiện: 4 (cao 1, trung bình 2, thấp 1)" in text


def test_findings_stats_have_exposure_counts() -> None:
    from tests.test_p31_report import EMAIL, build, ev, res

    found = build(
        res(EMAIL, [ev("an@x.vn")], hint="high"),
        res("hostname.labeled_hostname", [ev("db01.corp", 50)], category="hostname", hint="low"),
    )
    exposure = sum(found.stats["exposure_by_severity"].values())
    assert exposure == found.stats["by_tier"]["exposure"] == sum(found.stats["exposure_by_confidence"].values())
    assert sum(found.stats["by_severity"].values()) == found.stats["findings"]
