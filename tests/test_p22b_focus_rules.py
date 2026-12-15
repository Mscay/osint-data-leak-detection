"""P22b – kiểm thử sinh Rule tùy chỉnh (focus)."""

from __future__ import annotations

import re
import time
import unicodedata
from typing import Any

import pytest

from osint.detection.focus_rules import (
    EXTENSION_CATEGORIES,
    MAX_FOCUS_ITEMS,
    MAX_INPUT_LINES,
    MAX_LINE_LENGTH,
    MAX_NAME_LENGTH,
    FocusItem,
    build_focus_rule_set,
    parse_focus_items,
)
from osint.detection.rule_models import RuleSet

TARGET = "https://Portal.Example.org:8443/x"
TIME_LIMIT_SECONDS = 2.0


def rules_by_id(rule_set: RuleSet) -> dict[str, Any]:
    return {rule.rule_id: rule for rule in rule_set.rules}


def pattern_of(rule: Any) -> re.Pattern[str]:
    matcher = rule.matcher
    flags = 0 if matcher.case_sensitive else re.IGNORECASE
    return re.compile(matcher.value, flags)


def name_rule(name: str) -> Any:
    rule_set = build_focus_rule_set(TARGET, parse_focus_items(f"name: {name}"))
    (rule,) = rule_set.rules
    return rule


def ext_rule(ext: str) -> Any:
    rule_set = build_focus_rule_set(TARGET, parse_focus_items(f"extension: {ext}"))
    (rule,) = rule_set.rules
    return rule


# ------------------------------------------------------------------ parse


def test_parse_empty_inputs() -> None:
    assert parse_focus_items(None) == ()
    assert parse_focus_items("") == ()
    assert parse_focus_items("  \n \n") == ()
    assert parse_focus_items([]) == ()


def test_parse_basic_and_order() -> None:
    items = parse_focus_items("extension: .bak\nname: Nguyễn Văn A\next: zip")
    assert items == (
        FocusItem("extension", "bak"),
        FocusItem("name", "Nguyễn Văn A"),
        FocusItem("extension", "zip"),
    )


def test_parse_accepts_list_of_lines() -> None:
    assert parse_focus_items([".bak".join(["extension: ", ""])]) == (FocusItem("extension", "bak"),)


@pytest.mark.parametrize("label", ["extension", "EXTENSION", "Ext", " ext ", "name", "Name", "tên", "Tên", "ten"])
def test_parse_kind_aliases_are_case_insensitive(label: str) -> None:
    value = "bak" if label.strip().lower().startswith("e") else "Nguyễn Văn A"
    assert len(parse_focus_items(f"{label}: {value}")) == 1


def test_parse_full_width_colon() -> None:
    assert parse_focus_items("extension：.bak") == (FocusItem("extension", "bak"),)


def test_parse_deduplicates_after_normalization() -> None:
    items = parse_focus_items("extension: .BAK\nextension: bak\nname: Nguyễn Văn A\nname:  nguyễn   văn a ")
    assert [i.kind for i in items] == ["extension", "name"]


@pytest.mark.parametrize("line", ["keyword: mật khẩu", "Keyword: x", "từ khóa: x", "tu khoa: x"])
def test_parse_keyword_is_recognized_but_unsupported(line: str) -> None:
    with pytest.raises(ValueError, match="not supported yet"):
        parse_focus_items(line)


@pytest.mark.parametrize(
    "line",
    ["bak", "extension .bak", "color: red", ": bak", "extension:", "name:   ", "extension: ."],
)
def test_parse_rejects_malformed_lines(line: str) -> None:
    with pytest.raises(ValueError):
        parse_focus_items(line)


def test_parse_rejects_control_and_invisible_characters() -> None:
    for bad in ("extension: ba​k", "name: Nguyễn\u0000 Văn A", "name: Nguyễn\tVăn A", "name: Nguyễn Văn‮A"):
        with pytest.raises(ValueError):
            parse_focus_items(bad)


def test_parse_rejects_non_string_lines() -> None:
    with pytest.raises(TypeError):
        parse_focus_items(["extension: bak", 5])  # type: ignore[list-item]


def test_parse_limits() -> None:
    with pytest.raises(ValueError):
        parse_focus_items("extension: bak\n" * (MAX_INPUT_LINES + 1))
    with pytest.raises(ValueError):
        parse_focus_items("name: " + "a" * MAX_LINE_LENGTH)
    names = [f"name: {a}{b} {c}{d}" for a in "abcde" for b in "fghij" for c in "klmno" for d in "pqrst"]
    parse_focus_items("\n".join(names[:MAX_FOCUS_ITEMS]))
    with pytest.raises(ValueError):
        parse_focus_items("\n".join(names[: MAX_FOCUS_ITEMS + 1]))


# ------------------------------------------------------------------ extension


@pytest.mark.parametrize("raw,expected", [(".bak", "bak"), ("BAK", "bak"), (" .Tar.GZ ", "tar.gz"), ("zip", "zip")])
def test_extension_normalization(raw: str, expected: str) -> None:
    assert parse_focus_items(f"extension: {raw}") == (FocusItem("extension", expected),)


@pytest.mark.parametrize(
    "raw",
    ["xyz", ".exe", ".pdf", "a/b", "b.a.k", "..bak", "ba k", "bak.", ".b-ak", "toolongextensionname", "tar.gz.gz", "*.bak", "bak$"],
)
def test_extension_rejects_unknown_or_malformed(raw: str) -> None:
    with pytest.raises(ValueError):
        parse_focus_items(f"extension: {raw}")


def test_extension_error_lists_supported_values() -> None:
    with pytest.raises(ValueError, match=r"\.bak"):
        parse_focus_items("extension: .xyz")


@pytest.mark.parametrize("ext", sorted(EXTENSION_CATEGORIES))
def test_extension_rule_matches_and_rejects(ext: str) -> None:
    rule = ext_rule(ext)
    pattern = pattern_of(rule)
    assert rule.category_id == EXTENSION_CATEGORIES[ext]
    assert rule.rule_id == f"{EXTENSION_CATEGORIES[ext]}.focus_ext_{ext.replace('.', '_')}"
    assert pattern.search(f"site.{ext}")
    assert pattern.search(f"SITE.{ext.upper()}")
    assert pattern.search(f"a.b.{ext}")
    assert pattern.search(f".{ext}")
    assert not pattern.search(f"site.{ext}x")
    assert not pattern.search(f"site.{ext}.txt")
    assert not pattern.search(f"site{ext}")
    assert not pattern.search(f"site.{ext}\nmore")


def test_extension_dot_is_literal() -> None:
    pattern = pattern_of(ext_rule("tar.gz"))
    assert pattern.search("a.tar.gz")
    assert not pattern.search("a.tarXgz")
    assert not pattern.search("a.gz")


def test_extension_rule_shape() -> None:
    rule = ext_rule("bak")
    targets = [(scope.target, getattr(scope, "component", None)) for scope in rule.scope]
    assert targets == [("source_url", "basename"), ("final_url", "basename"), ("local_file_name", None)]
    assert rule.origin == "target_specific"
    assert rule.evidence.sensitive_value is False
    assert [t.host for t in rule.applicability.targets] == ["portal.example.org"]
    assert rule.matcher.case_sensitive is False


# ------------------------------------------------------------------ name


@pytest.mark.parametrize(
    "bad",
    ["An", "Nguyễn", "A B", "Nguyễn Văn A1", "Nguyễn_Văn A", "a.* b", "(?i)Nguyen Van", "Nguyễn Văn <A>", "a b c d e f g h i j", "Nguyễn Văn / A", "- -", ". ."],
)
def test_name_rejects_unsafe_or_too_generic(bad: str) -> None:
    with pytest.raises(ValueError):
        parse_focus_items(f"name: {bad}")


def test_name_length_limit() -> None:
    parse_focus_items("name: " + ("Nguyễn " * 5).strip())
    with pytest.raises(ValueError):
        parse_focus_items("name: " + " ".join(["aaaaaaaaaaaa"] * 9))
    assert MAX_NAME_LENGTH == 100


@pytest.mark.parametrize(
    "text",
    [
        "Nguyễn Văn A",
        "NGUYỄN VĂN A",
        "nguyễn văn a",
        "Nguyễn   Văn  A",
        "Nguyễn\nVăn\tA",
        "Nguyễn Văn A",
        "Nguyen Van A",
        "NGUYEN VAN A",
        unicodedata.normalize("NFD", "Nguyễn Văn A"),
        "Họ tên: Nguyễn Văn A, sinh năm 1990",
        "(Nguyễn Văn A)",
        "Tác giả:Nguyễn Văn A.",
        "Nguyễn Văn A_x",
    ],
)
def test_name_should_match(text: str) -> None:
    assert pattern_of(name_rule("Nguyễn Văn A")).search(text)


@pytest.mark.parametrize(
    "text",
    [
        "Nguyễn Văn An",
        "Nguyễn Văn Anh",
        "Nguyễn Văn A1",
        "xNguyễn Văn A",
        "1Nguyễn Văn A",
        "Nguyễn Văn",
        "Văn A Nguyễn",
        "Nguyễn-Văn A",
        "Nguyễn Văn Ă",
        unicodedata.normalize("NFD", "Nguyễn Văn Ă"),
        "",
    ],
)
def test_name_should_not_match(text: str) -> None:
    assert not pattern_of(name_rule("Nguyễn Văn A")).search(text)


def test_name_without_accents_matches_only_unaccented_text() -> None:
    pattern = pattern_of(name_rule("Nguyen Van A"))
    assert pattern.search("Nguyen Van A")
    assert pattern.search("NGUYEN VAN A")
    assert not pattern.search("Nguyễn Văn A")


def test_name_with_punctuation_is_escaped() -> None:
    pattern = pattern_of(name_rule("Trần V. Bình"))
    assert pattern.search("Trần V. Bình")
    assert not pattern.search("Trần VX Bình")
    assert pattern_of(name_rule("Lê Thị-Hoa")).search("lê thị-hoa")
    assert not pattern_of(name_rule("Lê Thị-Hoa")).search("Lê ThịXHoa")
    assert pattern_of(name_rule("Ô Brien")).search("Ô Brien")
    assert pattern_of(name_rule("O'Brien Pat")).search("o'brien pat")


def test_name_d_stroke_is_stripped_in_unaccented_variant() -> None:
    pattern = pattern_of(name_rule("Đặng Văn Đức"))
    assert pattern.search("Đặng Văn Đức")
    assert pattern.search("Dang Van Duc")
    assert pattern.search("ĐẶNG VĂN ĐỨC")


def test_name_rule_shape_and_privacy() -> None:
    rule = name_rule("Nguyễn Văn A")
    assert rule.category_id == "personal_information"
    assert rule.origin == "target_specific"
    assert rule.evidence.sensitive_value is True
    assert [scope.target for scope in rule.scope] == ["content", "metadata"]
    assert rule.confidence_hint == "low"
    text_fields = " ".join([rule.rule_id, rule.name, rule.description, *rule.false_positive_notes])
    for part in ("Nguyễn", "Nguyen", "nguyễn", "Văn"):
        assert part not in text_fields
    assert re.fullmatch(r"personal_information\.focus_name_[0-9a-f]{8}", rule.rule_id)


def test_name_rule_id_is_stable_and_case_insensitive() -> None:
    assert name_rule("Nguyễn Văn A").rule_id == name_rule("NGUYỄN VĂN A").rule_id
    assert name_rule("Nguyễn Văn A").rule_id != name_rule("Nguyễn Văn B").rule_id


def test_name_matcher_fits_schema_limit_in_worst_case() -> None:
    worst = " ".join(["ễễễễễễễễễễễễ"] * 7)  # 7 từ, mỗi từ 12 ký tự có dấu kép
    assert len(worst) <= MAX_NAME_LENGTH
    rule = name_rule(worst)
    assert len(rule.matcher.value) <= 1000


# ------------------------------------------------------------------ build


def test_build_two_kinds_together() -> None:
    items = parse_focus_items("extension: .bak\nname: Nguyễn Văn A\nextension: sql\nname: Trần Thị B")
    rule_set = build_focus_rule_set(TARGET, items)
    assert rule_set.rule_set_id == "focus_portal_example_org"
    ids = [rule.rule_id for rule in rule_set.rules]
    assert len(ids) == len(set(ids)) == 4
    assert [rule.rule_id.split(".")[0] for rule in rule_set.rules] == [
        "backup_file",
        "personal_information",
        "database_dump",
        "personal_information",
    ]
    assert [rule.name for rule in rule_set.rules if rule.category_id == "personal_information"] == [
        "Họ tên người cần tìm #1 (tùy chỉnh)",
        "Họ tên người cần tìm #2 (tùy chỉnh)",
    ]


def test_build_target_normalization_and_set_id() -> None:
    items = parse_focus_items("extension: bak")
    assert build_focus_rule_set("Portal.Example.ORG", items).rule_set_id == "focus_portal_example_org"
    assert build_focus_rule_set("https://a-b.example.org/x", items).rule_set_id == "focus_a__b_example_org"


@pytest.mark.parametrize("target", ["", "localhost", "192.168.1.1", "*.example.org", "a.com\n.b.com", "ftp://a.example.org"])
def test_build_rejects_bad_target(target: str) -> None:
    with pytest.raises(ValueError):
        build_focus_rule_set(target, parse_focus_items("extension: bak"))


def test_build_rejects_empty_items() -> None:
    with pytest.raises(ValueError):
        build_focus_rule_set(TARGET, ())
    with pytest.raises(ValueError):
        build_focus_rule_set(TARGET, [])


def test_build_rejects_wrong_item_types_and_kinds() -> None:
    with pytest.raises(TypeError):
        build_focus_rule_set(TARGET, ["extension: bak"])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        build_focus_rule_set(TARGET, [FocusItem("keyword", "x")])
    with pytest.raises(ValueError):
        build_focus_rule_set(TARGET, [FocusItem("extension", "xyz")])
    with pytest.raises(ValueError):
        build_focus_rule_set(TARGET, [FocusItem("name", "An")])


def test_build_rejects_too_many_items() -> None:
    items = [FocusItem("extension", ext) for ext in sorted(EXTENSION_CATEGORIES)][: MAX_FOCUS_ITEMS + 1]
    assert len(items) == MAX_FOCUS_ITEMS + 1
    with pytest.raises(ValueError):
        build_focus_rule_set(TARGET, items)


def test_build_is_deterministic() -> None:
    items = parse_focus_items("extension: bak\nname: Nguyễn Văn A")
    assert build_focus_rule_set(TARGET, items).to_dict() == build_focus_rule_set(TARGET, items).to_dict()


def test_build_round_trips_through_p20() -> None:
    items = parse_focus_items("extension: bak\nname: Nguyễn Văn A")
    rule_set = build_focus_rule_set(TARGET, items)
    assert RuleSet.from_dict(rule_set.to_dict()).to_dict() == rule_set.to_dict()


def test_every_supported_extension_builds_a_valid_rule_set() -> None:
    for ext in sorted(EXTENSION_CATEGORIES):
        assert len(build_focus_rule_set(TARGET, parse_focus_items(f"extension: {ext}")).rules) == 1


# ------------------------------------------------------------------ hiệu năng / ReDoS


ADVERSARIAL = [
    "a" * 100_000,
    "Nguyễn " * 14_000,
    "Nguyễn Văn " * 9_000,
    ("Nguyễn" + " " * 50) * 1_900,
    "̀" * 100_000,
    "." * 100_000,
    "bak." * 25_000,
    "x" * 99_999 + ".bak",
    "x" * 100_000 + "\n",
]


@pytest.mark.parametrize("sample", ADVERSARIAL)
def test_generated_patterns_run_in_bounded_time(sample: str) -> None:
    rule_set = build_focus_rule_set(
        TARGET,
        parse_focus_items("name: Nguyễn Văn A\nname: Đặng Văn Đức\nextension: bak\nextension: tar.gz"),
    )
    for rule in rule_set.rules:
        pattern = pattern_of(rule)
        start = time.perf_counter()
        pattern.search(sample)
        assert time.perf_counter() - start < TIME_LIMIT_SECONDS
