"""P26 – kiểm thử Rule Evaluator (kế hoạch quét)."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any

import pytest

from osint.detection.detection_input import (
    COVERAGE_COMPLETE,
    COVERAGE_NOT_SCANNED,
    DetectionInput,
    DetectionUnit,
)
from osint.detection.rule_evaluator import (
    ORIGIN_CONTENT,
    ORIGIN_FILE_NAME,
    ORIGIN_METADATA,
    ORIGIN_URL,
    SKIP_CONTENT_COMPONENT_UNSUPPORTED,
    SKIP_DATA_FIELDS_UNSUPPORTED,
    SKIP_FILE_TYPE_MISMATCH,
    SKIP_FILE_TYPE_UNKNOWN,
    RuleSkip,
    ScanItem,
    ScanPlan,
    _url_components,
    plan_scan,
)
from osint.detection.rule_models import DetectionRule

RESOURCE_ID = "123e4567-e89b-42d3-a456-426614174000"
NFD_NAME = "Nguyễn"
NFC_NAME = "Nguyễn"


def make_rule(rule_id: str, scope: list[dict[str, Any]], *, file_types: tuple[str, ...] = (), evidence_type: str | None = None) -> DetectionRule:
    return DetectionRule.from_dict(
        {
            "schema_version": "1.0",
            "rule_id": rule_id,
            "rule_version": 1,
            "name": "Rule thử",
            "description": "Rule dùng cho kiểm thử P26.",
            "category_id": rule_id.split(".")[0],
            "evidence_type": evidence_type,
            "origin": "common",
            "scope": scope,
            "matcher": {"type": "regex", "value": "x", "case_sensitive": True},
            "validators": [],
            "applicability": {"targets": [], "file_types": list(file_types)},
            "evidence": {"sensitive_value": False},
            "confidence_hint": "low",
            "false_positive_notes": ["Chỉ dùng trong kiểm thử."],
            "enabled": True,
            "status": "active",
            "metadata": {},
        }
    )


def unit(index: int, kind: str, *, text: str | None = None, data: Any = None, document: str | None = None) -> DetectionUnit:
    return DetectionUnit(index=index, kind=kind, text=text, data=data, locator=None, source_document_id=document)


def make_input(**overrides: Any) -> DetectionInput:
    values: dict[str, Any] = {
        "resource_id": RESOURCE_ID,
        "source_url": "https://Example.test/files/report.bak",
        "final_url": "https://example.test/files/report.bak",
        "base_url": "https://example.test/files/report.bak",
        "local_file_name": "report.bak",
        "file_type": "pdf",
        "mime_type": "application/pdf",
        "content_hash": None,
        "coverage": COVERAGE_COMPLETE,
        "reasons": (),
        "units": (),
        "metadata": MappingProxyType({"http": MappingProxyType({}), "document": MappingProxyType({}), "normalized": MappingProxyType({})}),
    }
    values.update(overrides)
    return DetectionInput(**values)


def metadata(document: dict[str, Any]) -> Any:
    return MappingProxyType({"http": MappingProxyType({}), "document": MappingProxyType(document), "normalized": MappingProxyType({})})


BACKUP = make_rule(
    "backup_file.suffix",
    [{"target": "source_url", "component": "basename"}, {"target": "final_url", "component": "basename"}, {"target": "local_file_name"}],
)


def items(plan: ScanPlan, rule_id: str) -> list[ScanItem]:
    return list(plan.items_for(rule_id))


# ------------------------------------------------------------------ tách URL


@pytest.mark.parametrize(
    "url,expected",
    [
        (
            "https://User:Pa%40ss@Example.TEST:8443/a%20b/c%C3%A9.bak?x=%41&y=1#frag",
            {"host": "example.test", "userinfo": "User:Pa%40ss", "path": "/a b/cé.bak", "basename": "cé.bak", "query": "x=%41&y=1"},
        ),
        ("https://example.test/dir/", {"host": "example.test", "path": "/dir/"}),
        ("https://example.test/", {"host": "example.test", "path": "/"}),
        ("https://example.test", {"host": "example.test"}),
        ("https://example.test/.git/config", {"host": "example.test", "path": "/.git/config", "basename": "config"}),
        ("http://[2001:DB8::1]:80/x", {"host": "2001:db8::1", "path": "/x", "basename": "x"}),
        ("http://192.168.1.10/a.sql", {"host": "192.168.1.10", "path": "/a.sql", "basename": "a.sql"}),
        ("https://example.test/a%2Fb", {"host": "example.test", "path": "/a/b", "basename": "a/b"}),
        ("https://example.test/%FF.bak", {"host": "example.test", "path": "/�.bak", "basename": "�.bak"}),
        ("https://example.test/?q=1", {"host": "example.test", "path": "/", "query": "q=1"}),
        ("https://@example.test/x", {"host": "example.test", "path": "/x", "basename": "x"}),
    ],
)
def test_url_components(url: str, expected: dict[str, str]) -> None:
    assert _url_components(url) == expected


def test_url_components_unparsable_url_gives_nothing() -> None:
    assert _url_components("http://[::1/x") == {}


def test_url_components_are_nfc() -> None:
    result = _url_components("https://example.test/" + NFD_NAME + ".bak")
    assert result["basename"] == NFC_NAME + ".bak"
    assert result["path"] == "/" + NFC_NAME + ".bak"
    percent = _url_components("https://example.test/Nguye%CC%82%CC%83n.bak")
    assert percent["basename"] == NFC_NAME + ".bak"


# ------------------------------------------------------------------ URL và tên file


def test_url_and_file_name_items() -> None:
    plan = plan_scan(make_input(final_url="https://example.test/other/x.old"), [BACKUP])
    got = items(plan, "backup_file.suffix")
    assert [(i.origin, i.target, i.component, i.text) for i in got] == [
        (ORIGIN_URL, "source_url", "basename", "report.bak"),
        (ORIGIN_URL, "final_url", "basename", "x.old"),
        (ORIGIN_FILE_NAME, "local_file_name", None, "report.bak"),
    ]
    assert all(dict(i.location) == {} for i in got)


def test_final_url_equal_to_source_url_is_scanned_once() -> None:
    same = "https://example.test/a/report.bak"
    got = items(plan_scan(make_input(source_url=same, final_url=same), [BACKUP]), "backup_file.suffix")
    assert [i.target for i in got] == ["source_url", "local_file_name"]


def test_missing_urls_and_file_name_give_no_items() -> None:
    plan = plan_scan(make_input(source_url=None, final_url=None, local_file_name=None), [BACKUP])
    assert items(plan, "backup_file.suffix") == []
    assert items(plan_scan(make_input(local_file_name=""), [BACKUP]), "backup_file.suffix")[-1].target != "local_file_name"


def test_directory_url_has_no_basename_item() -> None:
    plan = plan_scan(make_input(source_url="https://example.test/backup.bak/", final_url="https://example.test/backup.bak/"), [BACKUP])
    assert [i.target for i in items(plan, "backup_file.suffix")] == ["local_file_name"]


def test_file_name_is_nfc() -> None:
    plan = plan_scan(make_input(local_file_name=NFD_NAME + ".bak"), [BACKUP])
    assert items(plan, "backup_file.suffix")[-1].text == NFC_NAME + ".bak"


def test_url_components_host_path_userinfo_query() -> None:
    rules = [
        make_rule("ip_address.host_rule", [{"target": "source_url", "component": "host"}, {"target": "final_url", "component": "host"}]),
        make_rule("git_metadata.path_rule", [{"target": "source_url", "component": "path"}]),
        make_rule("credentials_secrets.userinfo_rule", [{"target": "source_url", "component": "userinfo"}]),
        make_rule("credentials_secrets.query_rule", [{"target": "source_url", "component": "query"}]),
    ]
    source = "https://u:p@Example.test:81/.git/config?token=1"
    plan = plan_scan(make_input(source_url=source, final_url="https://other.test/"), rules)
    assert [(i.target, i.text) for i in items(plan, "ip_address.host_rule")] == [("source_url", "example.test"), ("final_url", "other.test")]
    assert [i.text for i in items(plan, "git_metadata.path_rule")] == ["/.git/config"]
    assert [i.text for i in items(plan, "credentials_secrets.userinfo_rule")] == ["u:p"]
    assert [i.text for i in items(plan, "credentials_secrets.query_rule")] == ["token=1"]


# ------------------------------------------------------------------ nội dung


CONTENT_RULE = make_rule(
    "credentials_secrets.content_rule",
    [{"target": "content", "unit_kinds": ["text", "table", "structured_data"], "data_fields": [], "component": None}],
)
TEXT_ONLY_RULE = make_rule("phone_number.text_only", [{"target": "content", "unit_kinds": ["text"], "data_fields": [], "component": None}])


def table_data() -> dict[str, Any]:
    return {
        "kind": "csv",
        "rows": [
            {"record_index": 0, "is_header": True, "cells": [{"column_index": 0, "value": "Họ tên"}, {"column_index": 1, "value": "SĐT"}]},
            {"record_index": 1, "is_header": False, "cells": [{"column_index": 0, "value": NFD_NAME}, {"column_index": 1, "value": ""}, {"column_index": 2, "value": 5}]},
        ],
    }


def test_text_unit_is_one_item_with_location() -> None:
    di = make_input(units=(unit(3, "text", text="Nội dung\nhai dòng", document="page-1"),))
    got = items(plan_scan(di, [CONTENT_RULE]), "credentials_secrets.content_rule")
    assert len(got) == 1
    assert (got[0].origin, got[0].target, got[0].component) == (ORIGIN_CONTENT, "content", None)
    assert got[0].text == "Nội dung\nhai dòng"
    assert dict(got[0].location) == {"unit_index": 3, "unit_kind": "text", "source_document_id": "page-1"}


def test_text_unit_is_nfc_and_empty_text_skipped() -> None:
    di = make_input(units=(unit(0, "text", text=NFD_NAME), unit(1, "text", text=""), unit(2, "text", text=None)))
    got = items(plan_scan(di, [CONTENT_RULE]), "credentials_secrets.content_rule")
    assert [i.text for i in got] == [NFC_NAME]


def test_table_cells_are_separate_items_with_positions() -> None:
    di = make_input(units=(unit(1, "table", data=table_data()),))
    got = items(plan_scan(di, [CONTENT_RULE]), "credentials_secrets.content_rule")
    assert [(i.text, i.location["record_index"], i.location["column_index"], i.location["is_header"]) for i in got] == [
        ("Họ tên", 0, 0, True),
        ("SĐT", 0, 1, True),
        (NFC_NAME, 1, 0, False),
    ]
    assert all(i.location["unit_index"] == 1 and i.location["unit_kind"] == "table" for i in got)


def test_table_with_unexpected_shape_does_not_crash() -> None:
    di = make_input(units=(unit(0, "table", data={"kind": "csv", "rows": ["x", {"cells": "y"}, {"cells": [1, {"value": "ok"}]}]}),))
    got = items(plan_scan(di, [CONTENT_RULE]), "credentials_secrets.content_rule")
    assert [i.text for i in got] == ["ok"]
    di = make_input(units=(unit(0, "table", data={"foo": ["bar"]}), unit(1, "table", data=None)))
    assert [i.text for i in items(plan_scan(di, [CONTENT_RULE]), "credentials_secrets.content_rule")] == ["bar"]


def test_structured_data_leaves_have_paths_and_skip_schema_kind() -> None:
    data = {"kind": "json_value", "value": {"b": ["x", {"c": NFD_NAME}], "a": "y", "n": 1, "e": ""}, "links": [{"kind": "link", "href": "/p/q"}]}
    di = make_input(units=(unit(5, "structured_data", data=data),))
    got = items(plan_scan(di, [CONTENT_RULE]), "credentials_secrets.content_rule")
    assert [(i.location["data_path"], i.text) for i in got] == [
        ("$.value.b[0]", "x"),
        ("$.value.b[1].c", NFC_NAME),
        ("$.value.a", "y"),
        ("$.links[0].kind", "link"),
        ("$.links[0].href", "/p/q"),
    ]


def test_structured_data_scalar_string_and_deep_nesting() -> None:
    di = make_input(units=(unit(0, "structured_data", data="plain"),))
    assert [(i.location["data_path"], i.text) for i in items(plan_scan(di, [CONTENT_RULE]), "credentials_secrets.content_rule")] == [("$", "plain")]
    deep: Any = "bottom"
    for _ in range(5000):
        deep = {"k": deep}
    di = make_input(units=(unit(0, "structured_data", data=deep),))
    got = items(plan_scan(di, [CONTENT_RULE]), "credentials_secrets.content_rule")
    assert len(got) == 1 and got[0].text == "bottom"


def test_unit_kinds_filter_and_unit_order() -> None:
    units = (
        unit(0, "text", text="t0"),
        unit(1, "table", data=table_data()),
        unit(2, "structured_data", data={"v": "s"}),
        unit(3, "text", text="t3"),
    )
    di = make_input(units=units)
    plan = plan_scan(di, [CONTENT_RULE, TEXT_ONLY_RULE])
    assert [i.text for i in items(plan, "phone_number.text_only")] == ["t0", "t3"]
    all_kinds = [i.location["unit_index"] for i in items(plan, "credentials_secrets.content_rule")]
    assert all_kinds == sorted(all_kinds) and set(all_kinds) == {0, 1, 2, 3}


def test_not_scanned_resource_still_gives_url_items_but_no_content() -> None:
    di = make_input(coverage=COVERAGE_NOT_SCANNED, reasons=("no_content_units",), units=())
    plan = plan_scan(di, [BACKUP, CONTENT_RULE])
    assert plan.coverage == COVERAGE_NOT_SCANNED and plan.reasons == ("no_content_units",)
    assert items(plan, "credentials_secrets.content_rule") == []
    assert len(items(plan, "backup_file.suffix")) == 3


# ------------------------------------------------------------------ metadata


EMAIL_RULE = make_rule(
    "email_address.meta_rule",
    [{"target": "metadata", "fields": ["document.pdf.author", "document.pdf.keywords", "document.docx.core_properties.author", "document.pdf.missing"]}],
)


def test_metadata_items() -> None:
    meta = metadata({"pdf": {"author": NFD_NAME, "keywords": ["a", "", 3, "b"]}, "docx": {"core_properties": {"author": "Lê C"}}})
    got = items(plan_scan(make_input(metadata=meta), [EMAIL_RULE]), "email_address.meta_rule")
    assert [(i.origin, i.target, i.text, i.location["field"], i.location["value_index"]) for i in got] == [
        (ORIGIN_METADATA, "metadata", NFC_NAME, "document.pdf.author", 0),
        (ORIGIN_METADATA, "metadata", "a", "document.pdf.keywords", 0),
        (ORIGIN_METADATA, "metadata", "b", "document.pdf.keywords", 1),
        (ORIGIN_METADATA, "metadata", "Lê C", "document.docx.core_properties.author", 0),
    ]


def test_rule_with_content_and_metadata_scope_yields_both_in_scope_order() -> None:
    rule = make_rule(
        "email_address.both_rule",
        [
            {"target": "content", "unit_kinds": ["text"], "data_fields": [], "component": None},
            {"target": "metadata", "fields": ["document.pdf.author"]},
        ],
    )
    di = make_input(units=(unit(0, "text", text="mail"),), metadata=metadata({"pdf": {"author": "A"}}))
    assert [(i.origin, i.text) for i in items(plan_scan(di, [rule]), "email_address.both_rule")] == [(ORIGIN_CONTENT, "mail"), (ORIGIN_METADATA, "A")]


# ------------------------------------------------------------------ bỏ qua có lý do


def test_data_fields_rule_is_skipped() -> None:
    rule = make_rule(
        "credentials_secrets.data_fields_rule",
        [{"target": "content", "unit_kinds": ["structured_data"], "data_fields": ["password"], "component": None}],
    )
    plan = plan_scan(make_input(units=(unit(0, "structured_data", data={"password": "x"}),)), [rule, CONTENT_RULE])
    assert plan.skipped == (RuleSkip("credentials_secrets.data_fields_rule", SKIP_DATA_FIELDS_UNSUPPORTED),)
    assert plan.applicable_rule_ids == ("credentials_secrets.content_rule",)
    with pytest.raises(KeyError):
        plan.items_for("credentials_secrets.data_fields_rule")


def test_content_component_rule_is_skipped() -> None:
    rule = make_rule(
        "internal_path.content_path_rule",
        [{"target": "content", "unit_kinds": ["text"], "data_fields": [], "component": "path"}],
        evidence_type="url_path",
    )
    plan = plan_scan(make_input(), [rule])
    assert plan.skipped == (RuleSkip("internal_path.content_path_rule", SKIP_CONTENT_COMPONENT_UNSUPPORTED),)
    assert plan.applicable_rule_ids == ()


def test_skipped_rule_does_not_hide_its_url_scope_silently() -> None:
    rule = make_rule(
        "internal_path.mixed_rule",
        [{"target": "content", "unit_kinds": ["text"], "data_fields": [], "component": "path"}, {"target": "source_url", "component": "path"}],
        evidence_type="url_path",
    )
    plan = plan_scan(make_input(), [rule])
    assert [s.reason for s in plan.skipped] == [SKIP_CONTENT_COMPONENT_UNSUPPORTED]


def test_file_types_filter() -> None:
    pdf_rule = make_rule("backup_file.pdf_only", [{"target": "local_file_name"}], file_types=("pdf", "docx"))
    plan = plan_scan(make_input(file_type="PDF"), [pdf_rule])
    assert plan.applicable_rule_ids == ("backup_file.pdf_only",)
    plan = plan_scan(make_input(file_type="xlsx"), [pdf_rule])
    assert plan.skipped == (RuleSkip("backup_file.pdf_only", SKIP_FILE_TYPE_MISMATCH),)
    plan = plan_scan(make_input(file_type=None), [pdf_rule])
    assert plan.skipped == (RuleSkip("backup_file.pdf_only", SKIP_FILE_TYPE_UNKNOWN),)
    plan = plan_scan(make_input(file_type=None), [BACKUP])
    assert plan.applicable_rule_ids == ("backup_file.suffix",)


def test_unknown_rule_id_raises_key_error() -> None:
    with pytest.raises(KeyError):
        plan_scan(make_input(), [BACKUP]).items_for("backup_file.nothing")


# ------------------------------------------------------------------ hợp đồng chung


def test_plan_carries_coverage_and_is_deterministic() -> None:
    di = make_input(units=(unit(0, "text", text="a"), unit(1, "table", data=table_data())), reasons=("processing:partial",), coverage="partial")
    first = plan_scan(di, [BACKUP, CONTENT_RULE])
    second = plan_scan(di, [BACKUP, CONTENT_RULE])
    assert (first.coverage, first.reasons) == ("partial", ("processing:partial",))
    assert items(first, "credentials_secrets.content_rule") == items(second, "credentials_secrets.content_rule")
    assert items(first, "credentials_secrets.content_rule") == items(first, "credentials_secrets.content_rule")
    assert first.applicable_rule_ids == ("backup_file.suffix", "credentials_secrets.content_rule")


def test_items_are_lazy_and_locations_read_only() -> None:
    di = make_input(units=(unit(0, "text", text="a"),))
    plan = plan_scan(di, [CONTENT_RULE])
    generator = plan.items_for("credentials_secrets.content_rule")
    assert iter(generator) is generator
    item = next(generator)
    with pytest.raises(TypeError):
        item.location["unit_index"] = 9  # type: ignore[index]
    with pytest.raises(AttributeError):
        item.text = "x"  # type: ignore[misc]


def test_input_is_not_modified() -> None:
    data = {"kind": "x", "v": [NFD_NAME]}
    di = make_input(units=(unit(0, "structured_data", data=data),))
    list(plan_scan(di, [CONTENT_RULE]).items_for("credentials_secrets.content_rule"))
    assert data == {"kind": "x", "v": [NFD_NAME]}
    assert di.units[0].data == {"kind": "x", "v": [NFD_NAME]}


def test_duplicate_rule_ids_and_bad_arguments() -> None:
    with pytest.raises(ValueError):
        plan_scan(make_input(), [BACKUP, BACKUP])
    with pytest.raises(TypeError):
        plan_scan({"x": 1}, [BACKUP])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        plan_scan(make_input(), "backup_file.suffix")  # type: ignore[arg-type]


def test_no_rules_gives_empty_plan() -> None:
    plan = plan_scan(make_input(), [])
    assert plan.applicable_rule_ids == () and plan.skipped == ()


def test_cache_does_not_leak_between_plans() -> None:
    a = plan_scan(make_input(units=(unit(0, "text", text="một"),)), [CONTENT_RULE])
    b = plan_scan(make_input(units=(unit(0, "text", text="hai"),)), [CONTENT_RULE])
    assert items(a, "credentials_secrets.content_rule")[0].text == "một"
    assert items(b, "credentials_secrets.content_rule")[0].text == "hai"
