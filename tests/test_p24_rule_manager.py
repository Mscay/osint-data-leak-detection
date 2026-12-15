"""P24 – kiểm thử Rule Manager."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from osint.detection.focus_rules import build_focus_rule_set, parse_focus_items
from osint.detection.rule_loader import RuleLoadError, load_rule_sets
from osint.detection.rule_manager import (
    ALL_SOURCES,
    REASON_DISABLED,
    REASON_TARGET_MISMATCH,
    SOURCE_COMMON,
    SOURCE_FOCUS,
    SOURCE_TARGET_FILE,
    SOURCE_TARGET_GENERATED,
    RuleSelection,
    RuleSelectionError,
    SelectedRule,
    host_matches,
    prepare_rules,
    select_rules,
)
from osint.detection.rule_models import RuleSet
from osint.detection.target_rules import build_target_rule_set

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE_COMMON = REPO_ROOT / "rules" / "common" / "email_address.json"
BASE_TARGET = REPO_ROOT / "rules" / "targets" / "example_portal.json"
PORTAL = "portal.example.org"
FOCUS = "extension: .bak\nname: Nguyễn Văn A"


def _load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def common_set(set_id: str, suffixes: list[str]) -> dict[str, Any]:
    data = _load(BASE_COMMON)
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


def target_file_set(set_id: str, hosts: list[str], suffix: str = "tf") -> dict[str, Any]:
    data = _load(BASE_TARGET)
    data["rule_set_id"] = set_id
    data["rules"] = [data["rules"][1]]
    rule = data["rules"][0]
    rule["rule_id"] = f"email_address.{suffix}"
    rule["applicability"]["targets"] = [{"host": h} for h in hosts]
    return data


def write_json(root: Path, rel: str, data: Any) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def make_root(tmp_path: Path, *, common: list[dict[str, Any]], targets: list[dict[str, Any]]) -> Path:
    (tmp_path / "rules" / "targets").mkdir(parents=True, exist_ok=True)
    for index, data in enumerate(common):
        write_json(tmp_path, f"rules/common/c{index}.json", data)
    for index, data in enumerate(targets):
        write_json(tmp_path, f"rules/targets/t{index}.json", data)
    return tmp_path


def ids(selection: RuleSelection) -> list[str]:
    return [selected.rule.rule_id for selected in selection.rules]


# ------------------------------------------------------------------ host_matches


@pytest.mark.parametrize(
    "pattern,host,expected",
    [
        ("portal.example.org", "portal.example.org", True),
        ("portal.example.org", "Portal.Example.ORG", True),
        ("example.org", "portal.example.org", False),
        ("portal.example.org", "example.org", False),
        ("portal.example.org", "other.example.org", False),
        ("*.example.org", "portal.example.org", True),
        ("*.example.org", "a.b.example.org", True),
        ("*.example.org", "example.org", False),
        ("*.example.org", "evil-example.org", False),
        ("*.example.org", "example.org.evil.com", False),
        ("*.example.org", "xn--bcher-kva.example.org", True),
        ("*.gov.vn", "a.gov.vn", True),
        ("*.gov.vn", "gov.vn", False),
        ("*.gov.vn", "xgov.vn", False),
    ],
)
def test_host_matches(pattern: str, host: str, expected: bool) -> None:
    assert host_matches(pattern, host) is expected


@pytest.mark.parametrize("pattern", ["", "*", "*.", "a*.com", "*.*.com", "**.a.com", "a.com*", "a b.com", "*.a b.com"])
def test_host_matches_rejects_invalid_pattern(pattern: str) -> None:
    with pytest.raises(ValueError):
        host_matches(pattern, "portal.example.org")


def test_host_matches_rejects_bad_host_and_types() -> None:
    with pytest.raises(ValueError):
        host_matches("a.com", "")
    with pytest.raises(ValueError):
        host_matches("a.com", "a .com")
    with pytest.raises(TypeError):
        host_matches("a.com", None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        host_matches(1, "a.com")  # type: ignore[arg-type]


# ------------------------------------------------------------------ select_rules (thư mục tạm)


def test_selection_orders_sources_and_rules(tmp_path: Path) -> None:
    root = make_root(
        tmp_path,
        common=[common_set("set_b", ["b1", "b2"]), common_set("set_a", ["a1"])],
        targets=[target_file_set("tf_set", [PORTAL])],
    )
    loaded = load_rule_sets(root)
    target_set = build_target_rule_set(PORTAL)
    focus_set = build_focus_rule_set(PORTAL, parse_focus_items(FOCUS))
    selection = select_rules(PORTAL, loaded, target_set=target_set, focus_set=focus_set)
    assert [s.source for s in selection.rules] == (
        [SOURCE_COMMON] * 3 + [SOURCE_TARGET_FILE] + [SOURCE_TARGET_GENERATED] * 2 + [SOURCE_FOCUS] * 2
    )
    assert [s.rule_set_id for s in selection.rules][:3] == ["set_a", "set_b", "set_b"]
    assert ids(selection)[1:3] == ["email_address.b1", "email_address.b2"]
    assert selection.counts_by_source == {
        SOURCE_COMMON: 3,
        SOURCE_TARGET_FILE: 1,
        SOURCE_TARGET_GENERATED: 2,
        SOURCE_FOCUS: 2,
    }
    assert selection.target_host == PORTAL
    assert selection.skipped == ()


def test_source_order_wins_over_rule_set_id_order(tmp_path: Path) -> None:
    root = make_root(
        tmp_path,
        common=[common_set("zzz_common", ["z1"])],
        targets=[target_file_set("aaa_target", [PORTAL])],
    )
    selection = select_rules(PORTAL, load_rule_sets(root))
    assert [(s.rule_set_id, s.source) for s in selection.rules] == [
        ("zzz_common", SOURCE_COMMON),
        ("aaa_target", SOURCE_TARGET_FILE),
    ]


def test_target_input_is_normalized(tmp_path: Path) -> None:
    root = make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[target_file_set("tf", [PORTAL])])
    selection = select_rules("https://Portal.Example.org:8443/x", load_rule_sets(root))
    assert selection.target_host == PORTAL
    assert SOURCE_TARGET_FILE in {s.source for s in selection.rules}


def test_target_file_rule_skipped_when_host_differs(tmp_path: Path) -> None:
    root = make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[target_file_set("tf", [PORTAL])])
    selection = select_rules("other.org", load_rule_sets(root))
    assert ids(selection) == ["email_address.a1"]
    assert [(s.rule_id, s.source, s.reason) for s in selection.skipped] == [
        ("email_address.tf", SOURCE_TARGET_FILE, REASON_TARGET_MISMATCH)
    ]


@pytest.mark.parametrize(
    "hosts,target,applies",
    [
        ([PORTAL], PORTAL, True),
        (["example.org"], PORTAL, False),
        (["*.example.org"], PORTAL, True),
        (["*.example.org"], "example.org", False),
        (["example.org", "*.example.org"], PORTAL, True),
        (["example.org", "*.example.org"], "example.org", True),
        (["a.org", "b.org"], "b.org", True),
        (["*.example.org"], "evil-example.org", False),
    ],
)
def test_target_file_applicability_semantics(tmp_path: Path, hosts: list[str], target: str, applies: bool) -> None:
    root = make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[target_file_set("tf", hosts)])
    selection = select_rules(target, load_rule_sets(root))
    assert ("email_address.tf" in ids(selection)) is applies
    assert (any(s.rule_id == "email_address.tf" for s in selection.skipped)) is (not applies)


def test_disabled_rule_is_skipped_with_reason(tmp_path: Path) -> None:
    data = common_set("set_a", ["a1", "a2"])
    data["rules"][1]["enabled"] = False
    root = make_root(tmp_path, common=[data], targets=[])
    selection = select_rules(PORTAL, load_rule_sets(root))
    assert ids(selection) == ["email_address.a1"]
    assert [(s.rule_id, s.reason) for s in selection.skipped] == [("email_address.a2", REASON_DISABLED)]


def test_deprecated_rule_is_not_selected(tmp_path: Path) -> None:
    data = common_set("set_a", ["a1", "a2"])
    data["rules"][1]["enabled"] = False
    data["rules"][1]["status"] = "deprecated"
    selection = select_rules(PORTAL, load_rule_sets(make_root(tmp_path, common=[data], targets=[])))
    assert ids(selection) == ["email_address.a1"]


def test_no_rules_selected_is_an_error(tmp_path: Path) -> None:
    data = common_set("set_a", ["a1"])
    data["rules"][0]["enabled"] = False
    root = make_root(tmp_path, common=[data], targets=[])
    with pytest.raises(RuleSelectionError, match="no rules selected"):
        select_rules(PORTAL, load_rule_sets(root))


def test_sources_filter(tmp_path: Path) -> None:
    root = make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[target_file_set("tf", [PORTAL])])
    loaded = load_rule_sets(root)
    focus_set = build_focus_rule_set(PORTAL, parse_focus_items(FOCUS))
    only_focus = select_rules(PORTAL, loaded, focus_set=focus_set, sources={SOURCE_FOCUS})
    assert {s.source for s in only_focus.rules} == {SOURCE_FOCUS}
    assert only_focus.skipped == ()
    common_only = select_rules(PORTAL, loaded, focus_set=focus_set, sources=[SOURCE_COMMON])
    assert {s.source for s in common_only.rules} == {SOURCE_COMMON}


def test_sources_without_any_rule_is_an_error(tmp_path: Path) -> None:
    loaded = load_rule_sets(make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[]))
    with pytest.raises(RuleSelectionError):
        select_rules(PORTAL, loaded, sources={SOURCE_FOCUS})


@pytest.mark.parametrize("sources", ["common", [], set(), ["nope"], ["common", "nope"]])
def test_invalid_sources(tmp_path: Path, sources: Any) -> None:
    loaded = load_rule_sets(make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[]))
    with pytest.raises(ValueError):
        select_rules(PORTAL, loaded, sources=sources)


def test_generated_set_for_other_host_is_rejected(tmp_path: Path) -> None:
    loaded = load_rule_sets(make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[]))
    other_target = build_target_rule_set("other.example.org")
    other_focus = build_focus_rule_set("other.example.org", parse_focus_items(FOCUS))
    with pytest.raises(ValueError, match="not built for target"):
        select_rules(PORTAL, loaded, target_set=other_target)
    with pytest.raises(ValueError, match="not built for target"):
        select_rules(PORTAL, loaded, focus_set=other_focus)


def test_generated_set_with_common_origin_is_rejected(tmp_path: Path) -> None:
    loaded = load_rule_sets(make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[]))
    with pytest.raises(ValueError, match="origin"):
        select_rules(PORTAL, loaded, focus_set=loaded.rule_sets[0])


def test_generated_set_wrong_type(tmp_path: Path) -> None:
    loaded = load_rule_sets(make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[]))
    with pytest.raises(TypeError):
        select_rules(PORTAL, loaded, focus_set={"rules": []})  # type: ignore[arg-type]


def test_rule_id_collision_between_file_and_generated(tmp_path: Path) -> None:
    generated = build_target_rule_set(PORTAL)
    clone = generated.to_dict()
    clone["rule_set_id"] = "tf_clone"
    root = make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[clone])
    with pytest.raises(RuleSelectionError) as info:
        select_rules(PORTAL, load_rule_sets(root), target_set=generated)
    text = str(info.value)
    assert "domain_subdomain.portal_example_org_subdomain" in text
    assert "email_address.portal_example_org_email" in text
    assert len(info.value.issues) == 2


def test_rule_set_id_collision(tmp_path: Path) -> None:
    generated = build_target_rule_set(PORTAL)
    clone = generated.to_dict()
    for rule in clone["rules"]:
        rule["rule_id"] = rule["rule_id"] + "_x"
    root = make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[clone])
    with pytest.raises(RuleSelectionError, match="rule_set_id"):
        select_rules(PORTAL, load_rule_sets(root), target_set=generated)


def test_collision_is_reported_even_when_source_is_filtered_out(tmp_path: Path) -> None:
    generated = build_target_rule_set(PORTAL)
    clone = generated.to_dict()
    clone["rule_set_id"] = "tf_clone"
    root = make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[clone])
    with pytest.raises(RuleSelectionError):
        select_rules(PORTAL, load_rule_sets(root), target_set=generated, sources={SOURCE_COMMON})


def test_selection_is_immutable_and_deterministic(tmp_path: Path) -> None:
    root = make_root(tmp_path, common=[common_set("set_a", ["a1", "a2"])], targets=[target_file_set("tf", [PORTAL])])
    loaded = load_rule_sets(root)
    first = select_rules(PORTAL, loaded)
    second = select_rules(PORTAL, loaded)
    assert ids(first) == ids(second)
    assert first.skipped == second.skipped
    with pytest.raises(AttributeError):
        first.target_host = "x"  # type: ignore[misc]
    assert isinstance(first.rules, tuple) and isinstance(first.skipped, tuple)
    assert isinstance(first.rules[0], SelectedRule)


def test_invalid_target_is_rejected(tmp_path: Path) -> None:
    loaded = load_rule_sets(make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[]))
    for bad in ("", "localhost", "192.168.1.1", "*.example.org"):
        with pytest.raises(ValueError):
            select_rules(bad, loaded)


# ------------------------------------------------------------------ Rule thật của dự án


DISABLED_BY_DESIGN = ("national_id.cccd_unlabeled", SOURCE_COMMON, REASON_DISABLED)


def _skipped(selection: RuleSelection) -> set[tuple[str, str, str]]:
    return {(s.rule_id, s.source, s.reason) for s in selection.skipped}


def test_project_rules_for_example_portal() -> None:
    # 43 Rule chung, trong đó 1 Rule tắt mặc định theo thiết kế P21 (national_id.cccd_unlabeled).
    selection = select_rules(PORTAL, load_rule_sets())
    assert selection.counts_by_source[SOURCE_COMMON] == 46
    assert selection.counts_by_source[SOURCE_TARGET_FILE] == 2
    assert _skipped(selection) == {DISABLED_BY_DESIGN}


def test_project_rules_for_unrelated_target() -> None:
    selection = select_rules("other.org", load_rule_sets())
    assert selection.counts_by_source[SOURCE_COMMON] == 46
    assert selection.counts_by_source[SOURCE_TARGET_FILE] == 0
    skipped = _skipped(selection)
    assert DISABLED_BY_DESIGN in skipped
    assert {(source, reason) for _, source, reason in skipped - {DISABLED_BY_DESIGN}} == {
        (SOURCE_TARGET_FILE, REASON_TARGET_MISMATCH)
    }
    assert len(selection.skipped) == 3


def test_example_portal_does_not_apply_to_its_own_subdomain() -> None:
    selection = select_rules("sub.portal.example.org", load_rule_sets())
    assert selection.counts_by_source[SOURCE_TARGET_FILE] == 0


def test_project_example_rule_ids_do_not_collide_with_generated() -> None:
    selection = prepare_rules(PORTAL, FOCUS)
    all_ids = ids(selection)
    assert len(all_ids) == len(set(all_ids))


# ------------------------------------------------------------------ prepare_rules


def test_prepare_rules_full_flow() -> None:
    selection = prepare_rules("https://Portal.Example.org/x", FOCUS)
    assert selection.target_host == PORTAL
    assert selection.counts_by_source == {
        SOURCE_COMMON: 46,
        SOURCE_TARGET_FILE: 2,
        SOURCE_TARGET_GENERATED: 2,
        SOURCE_FOCUS: 2,
    }


def test_prepare_rules_matches_manual_assembly() -> None:
    manual = select_rules(
        PORTAL,
        load_rule_sets(),
        target_set=build_target_rule_set(PORTAL),
        focus_set=build_focus_rule_set(PORTAL, parse_focus_items(FOCUS)),
    )
    assert ids(prepare_rules(PORTAL, FOCUS)) == ids(manual)


def test_prepare_rules_without_focus_uses_no_focus_rules() -> None:
    for empty in (None, "", "  \n"):
        selection = prepare_rules(PORTAL, empty)
        assert selection.counts_by_source[SOURCE_FOCUS] == 0
        assert selection.counts_by_source[SOURCE_TARGET_GENERATED] == 2


def test_prepare_rules_focus_only() -> None:
    selection = prepare_rules(PORTAL, FOCUS, sources={SOURCE_FOCUS})
    assert {s.source for s in selection.rules} == {SOURCE_FOCUS}
    assert len(selection.rules) == 2


def test_prepare_rules_focus_only_without_focus_is_an_error() -> None:
    with pytest.raises(RuleSelectionError):
        prepare_rules(PORTAL, None, sources={SOURCE_FOCUS})


def test_prepare_rules_can_skip_generated_target_rules() -> None:
    selection = prepare_rules(PORTAL, FOCUS, sources={SOURCE_COMMON, SOURCE_TARGET_FILE, SOURCE_FOCUS})
    assert selection.counts_by_source[SOURCE_TARGET_GENERATED] == 0


def test_prepare_rules_org_domain() -> None:
    selection = prepare_rules(PORTAL, None, org_domain="example.org")
    generated = [s for s in selection.rules if s.source == SOURCE_TARGET_GENERATED]
    assert len(generated) == 2


def test_prepare_rules_propagates_errors_unchanged(tmp_path: Path) -> None:
    with pytest.raises(RuleLoadError):
        prepare_rules(PORTAL, None, root=tmp_path)
    with pytest.raises(ValueError, match="not supported yet"):
        prepare_rules(PORTAL, "keyword: x")
    with pytest.raises(ValueError):
        prepare_rules("localhost", None)
    with pytest.raises(ValueError):
        prepare_rules(PORTAL, None, org_domain="other.org")


def test_prepare_rules_with_custom_root(tmp_path: Path) -> None:
    root = make_root(tmp_path, common=[common_set("set_a", ["a1"])], targets=[])
    selection = prepare_rules(PORTAL, None, root=root)
    assert selection.counts_by_source[SOURCE_COMMON] == 1


def test_all_sources_constant() -> None:
    assert ALL_SOURCES == (SOURCE_COMMON, SOURCE_TARGET_FILE, SOURCE_TARGET_GENERATED, SOURCE_FOCUS)
    assert isinstance(build_target_rule_set(PORTAL), RuleSet)
