"""P23 – kiểm thử Rule Loader."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

from osint.detection.rule_loader import (
    MAX_FILE_BYTES,
    MAX_MESSAGE_LENGTH,
    RuleLoadError,
    RuleLoadIssue,
    RuleLoadResult,
    load_rule_sets,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE_COMMON = REPO_ROOT / "rules" / "common" / "email_address.json"
BASE_TARGET = REPO_ROOT / "rules" / "targets" / "example_portal.json"


def _load_json(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def make_common_set(set_id: str, suffixes: list[str]) -> dict[str, Any]:
    """RuleSet chung hợp lệ, dựng từ Rule thật của dự án (đổi id, giữ nội dung)."""
    data = _load_json(BASE_COMMON)
    template = data["rules"][0]
    category = template["category_id"]
    rules = []
    for suffix in suffixes:
        rule = copy.deepcopy(template)
        rule["rule_id"] = f"{category}.{suffix}"
        rules.append(rule)
    data["rule_set_id"] = set_id
    data["rules"] = rules
    return data


def make_target_set(set_id: str) -> dict[str, Any]:
    data = _load_json(BASE_TARGET)
    data["rule_set_id"] = set_id
    return data


def write_json(root: Path, rel: str, data: Any) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def write_text(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture()
def good_root(tmp_path: Path) -> Path:
    write_json(tmp_path, "rules/common/a.json", make_common_set("set_a", ["one", "two"]))
    write_json(tmp_path, "rules/targets/t.json", make_target_set("target_t"))
    return tmp_path


def issues_of(root: Path) -> tuple[RuleLoadIssue, ...]:
    with pytest.raises(RuleLoadError) as info:
        load_rule_sets(root)
    return info.value.issues


def codes(root: Path) -> list[str]:
    return [issue.code for issue in issues_of(root)]


# ---------------------------------------------------------------- thành công


def test_loads_valid_tree(good_root: Path) -> None:
    result = load_rule_sets(good_root)
    assert isinstance(result, RuleLoadResult)
    assert [rs.rule_set_id for rs in result.rule_sets] == ["set_a", "target_t"]
    assert dict(result.sources) == {
        "set_a": "rules/common/a.json",
        "target_t": "rules/targets/t.json",
    }


def test_result_is_immutable(good_root: Path) -> None:
    result = load_rule_sets(good_root)
    with pytest.raises(TypeError):
        result.sources["x"] = "y"  # type: ignore[index]
    with pytest.raises(AttributeError):
        result.rule_sets = ()  # type: ignore[misc]


def test_targets_directory_may_be_empty(tmp_path: Path) -> None:
    write_json(tmp_path, "rules/common/a.json", make_common_set("set_a", ["one"]))
    (tmp_path / "rules" / "targets").mkdir(parents=True)
    assert [rs.rule_set_id for rs in load_rule_sets(tmp_path).rule_sets] == ["set_a"]


def test_order_is_by_rule_set_id_not_file_name(tmp_path: Path) -> None:
    write_json(tmp_path, "rules/common/a.json", make_common_set("zzz", ["one"]))
    write_json(tmp_path, "rules/common/b.json", make_common_set("aaa", ["two"]))
    (tmp_path / "rules" / "targets").mkdir(parents=True)
    assert [rs.rule_set_id for rs in load_rule_sets(tmp_path).rule_sets] == ["aaa", "zzz"]


def test_non_json_files_and_subdirectories_are_ignored(good_root: Path) -> None:
    write_text(good_root, "rules/common/readme.txt", "not json {{{")
    write_text(good_root, "rules/common/.gitkeep", "")
    write_text(good_root, "rules/common/sub/broken.json", "{broken")
    assert len(load_rule_sets(good_root).rule_sets) == 2


def test_uppercase_json_extension_is_loaded(tmp_path: Path) -> None:
    write_json(tmp_path, "rules/common/A.JSON", make_common_set("set_a", ["one"]))
    (tmp_path / "rules" / "targets").mkdir(parents=True)
    assert len(load_rule_sets(tmp_path).rule_sets) == 1


def test_loading_does_not_modify_files(good_root: Path) -> None:
    before = {p: p.read_bytes() for p in good_root.rglob("*.json")}
    load_rule_sets(good_root)
    assert {p: p.read_bytes() for p in good_root.rglob("*.json")} == before


def test_loading_twice_gives_equal_results(good_root: Path) -> None:
    first = load_rule_sets(good_root)
    second = load_rule_sets(good_root)
    assert [rs.to_dict() for rs in first.rule_sets] == [rs.to_dict() for rs in second.rule_sets]
    assert dict(first.sources) == dict(second.sources)


# ---------------------------------------------------------------- L01 – L04


def test_l01_invalid_utf8(good_root: Path) -> None:
    (good_root / "rules/common/bad.json").write_bytes(b"{\"a\": \"\xff\"}")
    assert codes(good_root) == ["L01"]


def test_l01_bom_rejected(good_root: Path) -> None:
    payload = json.dumps(make_common_set("set_b", ["x"])).encode("utf-8")
    (good_root / "rules/common/bom.json").write_bytes(b"\xef\xbb\xbf" + payload)
    assert codes(good_root) == ["L01"]


def test_l01_file_too_large(good_root: Path) -> None:
    (good_root / "rules/common/big.json").write_bytes(b" " * (MAX_FILE_BYTES + 1))
    assert codes(good_root) == ["L01"]


def test_l01_file_at_size_limit_is_not_a_size_error(good_root: Path) -> None:
    (good_root / "rules/common/edge.json").write_bytes(b" " * MAX_FILE_BYTES)
    assert codes(good_root) == ["L02"]  # chỉ toàn khoảng trắng: JSON không hợp lệ


@pytest.mark.parametrize(
    "text",
    ["{broken", "", "{\"a\": 1,}", "[1, 2", "{'a': 1}"],
)
def test_l02_invalid_json(good_root: Path, text: str) -> None:
    write_text(good_root, "rules/common/bad.json", text)
    assert codes(good_root) == ["L02"]


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_l02_json_constants_rejected(good_root: Path, constant: str) -> None:
    write_text(good_root, "rules/common/bad.json", f'{{"x": {constant}}}')
    assert codes(good_root) == ["L02"]


def test_l02_deep_nesting_does_not_crash(good_root: Path) -> None:
    write_text(good_root, "rules/common/deep.json", "[" * 100000 + "]" * 100000)
    assert codes(good_root)[0] in {"L02", "L04"}


@pytest.mark.parametrize(
    "text",
    [
        '{"a": 1, "a": 2}',
        '{"rules": [{"x": 1, "x": 2}]}',
        '{"outer": {"inner": {"k": 1, "k": 1}}}',
    ],
)
def test_l03_duplicate_keys_at_any_depth(good_root: Path, text: str) -> None:
    write_text(good_root, "rules/common/dup.json", text)
    assert codes(good_root) == ["L03"]


def test_l03_duplicate_key_inside_real_rule(good_root: Path) -> None:
    text = (good_root / "rules/common/a.json").read_text(encoding="utf-8")
    broken = re.sub(r'"rule_version": (\d+),', r'"rule_version": \1, "rule_version": 99,', text, count=1)
    assert broken != text
    write_text(good_root, "rules/common/dup.json", broken)
    issue = [i for i in issues_of(good_root) if i.path.endswith("dup.json")][0]
    assert issue.code == "L03"
    assert "rule_version" in issue.message


@pytest.mark.parametrize("text", ["[]", "[1]", '"text"', "42", "null", "true"])
def test_l04_top_level_must_be_object(good_root: Path, text: str) -> None:
    write_text(good_root, "rules/common/bad.json", text)
    assert codes(good_root) == ["L04"]


# ---------------------------------------------------------------- L05


def test_l05_schema_violation_reported_with_file(good_root: Path) -> None:
    data = make_common_set("set_b", ["x"])
    data["rules"][0]["matcher"]["value"] = ""
    write_json(good_root, "rules/common/bad.json", data)
    issues = issues_of(good_root)
    assert [i.code for i in issues] == ["L05"]
    assert issues[0].path == "rules/common/bad.json"


def test_l05_unknown_key_rejected(good_root: Path) -> None:
    data = make_common_set("set_b", ["x"])
    data["unexpected"] = 1
    write_json(good_root, "rules/common/bad.json", data)
    assert codes(good_root) == ["L05"]


def test_l05_wrong_type(good_root: Path) -> None:
    data = make_common_set("set_b", ["x"])
    data["rules"] = "not a list"
    write_json(good_root, "rules/common/bad.json", data)
    assert codes(good_root) == ["L05"]


def test_l05_empty_object(good_root: Path) -> None:
    write_text(good_root, "rules/common/bad.json", "{}")
    assert codes(good_root) == ["L05"]


# ---------------------------------------------------------------- L06


def test_l06_target_rule_in_common_directory(good_root: Path) -> None:
    write_json(good_root, "rules/common/misplaced.json", make_target_set("target_m"))
    issues = issues_of(good_root)
    l06 = [i for i in issues if i.code == "L06"]
    assert l06 and all(i.rule_id for i in l06)
    assert all(i.path == "rules/common/misplaced.json" for i in l06)


def test_l06_common_rule_in_targets_directory(good_root: Path) -> None:
    write_json(good_root, "rules/targets/misplaced.json", make_common_set("set_m", ["m"]))
    assert {i.code for i in issues_of(good_root)} == {"L06"}


# ---------------------------------------------------------------- L07 – L09


def test_l07_duplicate_rule_set_id(good_root: Path) -> None:
    write_json(good_root, "rules/common/b.json", make_common_set("set_a", ["three"]))
    issues = issues_of(good_root)
    assert [i.code for i in issues] == ["L07"]
    assert issues[0].path == "rules/common/b.json"
    assert "rules/common/a.json" in issues[0].message


def test_l08_duplicate_rule_id_across_sets(good_root: Path) -> None:
    write_json(good_root, "rules/common/b.json", make_common_set("set_b", ["two"]))
    issues = issues_of(good_root)
    assert [i.code for i in issues] == ["L08"]
    assert issues[0].rule_id is not None and issues[0].rule_id.endswith(".two")
    assert "rules/common/a.json" in issues[0].message


def test_l08_duplicate_rule_id_between_target_files(good_root: Path) -> None:
    write_json(good_root, "rules/targets/u.json", make_target_set("target_u"))
    issues = issues_of(good_root)
    assert {i.code for i in issues} == {"L08"}
    assert all(i.path == "rules/targets/u.json" for i in issues)


def test_l09_missing_common_directory(tmp_path: Path) -> None:
    (tmp_path / "rules" / "targets").mkdir(parents=True)
    issues = issues_of(tmp_path)
    assert [(i.code, i.path) for i in issues] == [("L09", "rules/common")]


def test_l09_missing_targets_directory(tmp_path: Path) -> None:
    write_json(tmp_path, "rules/common/a.json", make_common_set("set_a", ["one"]))
    issues = issues_of(tmp_path)
    assert [(i.code, i.path) for i in issues] == [("L09", "rules/targets")]


def test_l09_missing_rules_directory(tmp_path: Path) -> None:
    assert sorted(i.path for i in issues_of(tmp_path)) == ["rules/common", "rules/targets"]


def test_l09_common_without_json_files(tmp_path: Path) -> None:
    (tmp_path / "rules" / "common").mkdir(parents=True)
    (tmp_path / "rules" / "targets").mkdir(parents=True)
    write_text(tmp_path, "rules/common/notes.txt", "x")
    assert codes(tmp_path) == ["L09"]


def test_l09_path_is_a_file_not_directory(tmp_path: Path) -> None:
    write_text(tmp_path, "rules/common", "I am a file")
    (tmp_path / "rules" / "targets").mkdir(parents=True)
    assert codes(tmp_path) == ["L09"]


# ---------------------------------------------------------------- hành vi chung


def test_all_issues_are_collected_in_one_error(good_root: Path) -> None:
    write_text(good_root, "rules/common/b1.json", "{broken")
    write_text(good_root, "rules/common/b2.json", '{"a": 1, "a": 2}')
    write_text(good_root, "rules/common/b3.json", "[]")
    write_json(good_root, "rules/common/b4.json", make_common_set("set_a", ["q"]))
    assert codes(good_root) == ["L02", "L03", "L04", "L07"]


def test_valid_files_do_not_hide_errors_in_other_files(good_root: Path) -> None:
    write_text(good_root, "rules/common/bad.json", "{broken")
    with pytest.raises(RuleLoadError):
        load_rule_sets(good_root)


def test_issue_order_is_deterministic(good_root: Path) -> None:
    write_text(good_root, "rules/common/z.json", "{broken")
    write_text(good_root, "rules/common/b.json", "[]")
    first = [str(i) for i in issues_of(good_root)]
    second = [str(i) for i in issues_of(good_root)]
    assert first == second
    assert [i.path for i in issues_of(good_root)] == ["rules/common/b.json", "rules/common/z.json"]


def test_error_message_lists_every_issue(good_root: Path) -> None:
    write_text(good_root, "rules/common/b.json", "{broken")
    write_text(good_root, "rules/common/c.json", "[]")
    with pytest.raises(RuleLoadError) as info:
        load_rule_sets(good_root)
    message = str(info.value)
    assert "b.json" in message and "c.json" in message
    assert "2 rule loading issue(s)" in message


def test_message_is_truncated(good_root: Path) -> None:
    key = "k" * 5000
    write_text(good_root, "rules/common/long.json", f'{{"{key}": 1, "{key}": 2}}')
    issue = issues_of(good_root)[0]
    assert len(issue.message) <= MAX_MESSAGE_LENGTH


def test_str_of_issue_contains_code_path_and_rule_id() -> None:
    text = str(RuleLoadIssue(path="rules/common/a.json", code="L08", message="m", rule_id="x.y"))
    assert text == "L08 rules/common/a.json [x.y]: m"


def test_string_root_is_accepted(good_root: Path) -> None:
    assert len(load_rule_sets(str(good_root)).rule_sets) == 2


# ---------------------------------------------------------------- Rule thật của dự án


def test_project_rules_load_without_errors() -> None:
    result = load_rule_sets()
    ids = [rs.rule_set_id for rs in result.rule_sets]
    assert ids == sorted(ids)
    assert len(ids) == len(set(ids))


def test_project_common_rules_count() -> None:
    result = load_rule_sets()
    common = [rs for rs in result.rule_sets if result.sources[rs.rule_set_id].startswith("rules/common/")]
    assert len(common) == 17
    assert sum(len(rs.rules) for rs in common) == 47


def test_project_target_sets_are_the_example_only() -> None:
    result = load_rule_sets()
    targets = [rs.rule_set_id for rs in result.rule_sets if result.sources[rs.rule_set_id].startswith("rules/targets/")]
    assert targets == ["target_example_portal"]


def test_project_rule_ids_are_globally_unique() -> None:
    result = load_rule_sets()
    rule_ids = [rule.rule_id for rs in result.rule_sets for rule in rs.rules]
    assert len(rule_ids) == len(set(rule_ids))


def test_fixtures_are_not_loaded_as_rules() -> None:
    result = load_rule_sets()
    assert all(not source.startswith("tests/") for source in result.sources.values())
