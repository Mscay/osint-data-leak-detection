import copy
import json

import pytest

from osint.detection.rule_models import (
    MAX_JSON_DEPTH, DetectionRule, RuleApplicability, RuleEvidenceHints, RuleMatcher, RuleScope,
    RuleSet, RuleTarget, RuleValidatorRef,
)


def minimal(category="email_address"):
    return {
        "schema_version": "1.0", "rule_id": f"{category}.example",
        "rule_version": 1, "name": "Example", "description": "Description",
        "category_id": category, "origin": "common",
        "scope": [{"target": "content", "unit_kinds": ["text"]}],
        "matcher": {"type": "literal", "value": "example"},
    }


EXAMPLES = [
    {
        "schema_version": "1.0",
        "rule_id": "internal_path.url_admin_route",
        "rule_version": 1,
        "name": "URL path có dạng route quản trị",
        "description": "Candidate URL path bắt đầu bằng /admin trong source URL, final URL hoặc link trong nội dung.",
        "category_id": "internal_path",
        "evidence_type": "url_path",
        "origin": "common",
        "scope": [
            {"target": "source_url", "component": "path"},
            {"target": "final_url", "component": "path"},
            {"target": "content", "unit_kinds": ["structured_data"], "data_fields": ["href"], "component": "path"},
        ],
        "matcher": {"type": "regex", "value": "^/admin(/|$)", "case_sensitive": False},
        "false_positive_notes": ["Trang giới thiệu có thể dùng /admin cho mục tin tức."],
    },
    {
        "schema_version": "1.0",
        "rule_id": "internal_path.filesystem_unix_dirs",
        "rule_version": 1,
        "name": "Filesystem path kiểu Unix",
        "description": "Candidate filesystem path trong nội dung hoặc metadata.",
        "category_id": "internal_path",
        "evidence_type": "filesystem_path",
        "origin": "common",
        "scope": [
            {"target": "content", "unit_kinds": ["text"]},
            {"target": "metadata", "fields": ["document.pdf.creator", "document.pdf.producer"]},
        ],
        "matcher": {"type": "regex", "value": r"(?:^|\s)/(?:home|var|etc)/\S+"},
    },
    {
        "schema_version": "1.0",
        "rule_id": "backup_file.bak_suffix",
        "rule_version": 1,
        "name": "Hậu tố backup",
        "description": "Candidate tài nguyên có tên cuối URL kết thúc bằng .bak hoặc .old.",
        "category_id": "backup_file",
        "origin": "target_specific",
        "applicability": {"targets": [{"host": "*.example.gov.vn"}]},
        "scope": [
            {"target": "source_url", "component": "basename"},
            {"target": "final_url", "component": "basename"},
        ],
        "matcher": {"type": "regex", "value": r"\.(bak|old)$", "case_sensitive": False},
        "confidence_hint": "medium",
        "false_positive_notes": ["Tên file không chứng minh nội dung là bản sao lưu."],
    },
]


@pytest.mark.parametrize("example", EXAMPLES)
def test_examples_roundtrip_and_canonical(example):
    rule = DetectionRule.from_dict(example)
    assert DetectionRule.from_dict(rule.to_dict()) == rule
    assert DetectionRule.from_json(rule.to_json()) == rule
    assert list(rule.to_dict()) == list(DetectionRule._ORDER)
    assert "severity" not in rule.to_dict()
    assert not any(hasattr(rule, name) for name in ("fetch", "probe", "crawl"))


def test_defaults_and_deep_copy():
    value = minimal()
    value["metadata"] = {"nested": [{"key": "original"}]}
    value["validators"] = [{"name": "check", "params": {"values": [1]}}]
    rule = DetectionRule.from_dict(value)
    value["metadata"]["nested"][0]["key"] = "changed"
    value["validators"][0]["params"]["values"].append(2)
    output = rule.to_dict()
    output["metadata"]["nested"][0]["key"] = "changed again"
    output["validators"][0]["params"]["values"].append(3)
    assert rule.metadata == {"nested": [{"key": "original"}]}
    assert rule.validators[0].params == {"values": [1]}
    assert (rule.evidence_type, rule.confidence_hint, rule.enabled, rule.status) == (None, None, True, "active")
    assert rule.applicability.to_dict() == {"targets": [], "file_types": []}
    assert rule.evidence.to_dict() == {"sensitive_value": False}
    assert rule.false_positive_notes == []
    assert RuleSet.from_dict({"schema_version": "1.0", "rule_set_id": "empty", "name": "n", "description": "d", "rules": []}).rules == []


@pytest.mark.parametrize("scope", [
    [{"target": "source_url", "component": "path"}],
    [{"target": "source_url", "component": "basename"}, {"target": "final_url", "component": "basename"}],
    [{"target": "local_file_name"}, {"target": "metadata", "fields": ["http.content_type"]}],
])
def test_group_b_valid_scopes(scope):
    rule = minimal("backup_file")
    rule["scope"] = scope
    assert DetectionRule.from_dict(rule)


def test_v07_eight_valid_scopes_and_defensive_maximum():
    rule = minimal("credentials_secrets")
    rule["scope"] = [
        {"target": "content", "unit_kinds": ["text"]},
        {"target": "metadata", "fields": ["http.content_type"]},
        *[{"target": target, "component": component}
          for target in ("source_url", "final_url")
          for component in ("userinfo", "query", "path")],
    ]
    assert len(DetectionRule.from_dict(rule).scope) == 8
    rule["scope"] = [{"target": "content", "unit_kinds": ["text"]}] * 21
    with pytest.raises(ValueError, match=r"rule\.scope.*20"):
        DetectionRule.from_dict(rule)
    rule["schema_version"] = 1.0
    rule["unknown"] = True
    del rule["matcher"]
    with pytest.raises(ValueError, match=r"rule\.scope.*20"):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("category,component", [
    ("credentials_secrets", "userinfo"), ("credentials_secrets", "query"),
    ("credentials_secrets", "path"), ("ip_address", "host"),
])
def test_url_components(category, component):
    rule = minimal(category)
    rule["scope"] = [{"target": "source_url", "component": component}]
    assert DetectionRule.from_dict(rule)


@pytest.mark.parametrize("field,value,error", [
    ("schema_version", "2.0", ValueError), ("schema_version", 1.0, TypeError),
    ("rule_id", "EMAIL.invalid", ValueError), ("rule_id", "wrong.example", ValueError),
    ("rule_id", "bad-format", ValueError),
    ("rule_version", True, TypeError), ("rule_version", 0, ValueError),
    ("rule_version", 1.0, TypeError), ("rule_version", "1", TypeError),
    ("name", "", ValueError), ("description", "", ValueError),
    ("category_id", "missing", ValueError), ("evidence_type", "url_path", ValueError),
    ("origin", "other", ValueError), ("confidence_hint", "certain", ValueError),
    ("false_positive_notes", [""], ValueError), ("false_positive_notes", [1], TypeError),
    ("enabled", 1, TypeError), ("status", "deleted", ValueError),
    ("metadata", [], TypeError), ("metadata", {"a": float("nan")}, ValueError),
    ("metadata", {"a": float("inf")}, ValueError), ("metadata", {1: "x"}, TypeError),
    ("metadata", {"a": {1}}, TypeError), ("metadata", {"a": object()}, TypeError),
], ids=[
    "schema-unsupported", "schema-type", "rule-id-uppercase", "rule-id-prefix",
    "rule-id-format", "version-bool", "version-zero", "version-float",
    "version-string", "name-empty", "description-empty", "category-unknown",
    "evidence-for-other-category", "origin-invalid", "confidence-invalid",
    "notes-empty", "notes-type", "enabled-type", "status-invalid", "metadata-type",
    "metadata-nan", "metadata-infinity", "metadata-key-type", "metadata-set",
    "metadata-object",
])
def test_v01_v02_v03_v04_v05_v06_v13_v16_v17_v18_v19_v20(field, value, error):
    rule = minimal()
    rule[field] = value
    with pytest.raises(error, match=field):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("evidence_type", [None, "invalid"])
def test_v06_internal_path_evidence_required(evidence_type):
    rule = minimal("internal_path")
    rule["evidence_type"] = evidence_type
    with pytest.raises(ValueError, match="evidence_type"):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("scopes,message", [
    ([], "must not be empty"),
    ([{"target": "content", "unit_kinds": ["text"]}] * 2, "duplicate target and component"),
], ids=["empty", "duplicate"])
def test_v07_empty_and_duplicate(scopes, message):
    rule = minimal()
    rule["scope"] = scopes
    with pytest.raises(ValueError, match=message):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("category,scope,message", [
    ("backup_file", {"target": "content", "unit_kinds": ["text"]}, "does not allow content"),
    ("email_address", {"target": "local_file_name"}, "does not allow local_file_name"),
    ("email_address", {"target": "source_url", "component": "host"}, "not permitted for this category"),
    ("email_address", {"target": "content", "unit_kinds": ["text"], "component": "path"}, "component is not permitted"),
    ("internal_path", {"target": "source_url", "component": "host"}, "not permitted for this category"),
], ids=["backup-content", "email-local-file", "email-source-host", "email-content-component", "internal-source-host"])
def test_v08_category_scope_rejected(category, scope, message):
    rule = minimal(category)
    rule["scope"] = [scope]
    if category == "internal_path":
        rule["evidence_type"] = "url_path"
    with pytest.raises(ValueError, match=message):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("evidence,scope,message", [
    ("url_path", {"target": "metadata", "fields": ["http.content_type"]}, "target is incompatible with url_path"),
    ("url_path", {"target": "content", "unit_kinds": ["text"]}, "component is required to be path for url_path"),
    ("filesystem_path", {"target": "source_url", "component": "path"}, "target is incompatible with filesystem_path"),
    ("filesystem_path", {"target": "final_url", "component": "path"}, "target is incompatible with filesystem_path"),
], ids=["url-metadata", "url-content-no-component", "filesystem-source", "filesystem-final"])
def test_v09_internal_path_incompatible_scope(evidence, scope, message):
    rule = minimal("internal_path")
    rule["evidence_type"] = evidence
    rule["scope"] = [scope]
    with pytest.raises(ValueError, match=message):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("evidence,scope", [
    ("url_path", {"target": "content", "unit_kinds": ["text"], "component": "host"}),
    ("url_path", {"target": "source_url", "component": "host"}),
    ("filesystem_path", {"target": "content", "unit_kinds": ["text"], "component": "path"}),
], ids=["url-content-host", "url-source-host", "filesystem-content-path"])
def test_v08_internal_path_component_rejected_before_v09(evidence, scope):
    rule = minimal("internal_path")
    rule["evidence_type"] = evidence
    rule["scope"] = [scope]
    with pytest.raises(ValueError, match=r"rule\.scope\[0\]\.component is not permitted"):
        DetectionRule.from_dict(rule)


def test_v09_two_evidence_types_cannot_be_merged():
    url, filesystem = map(DetectionRule.from_dict, EXAMPLES[:2])
    assert url.category_id == filesystem.category_id
    assert url.evidence_type != filesystem.evidence_type
    for base, extra in ((EXAMPLES[0], EXAMPLES[1]["scope"][1]), (EXAMPLES[1], EXAMPLES[0]["scope"][0])):
        combined = copy.deepcopy(base)
        combined["scope"].append(extra)
        expected = "target is incompatible with url_path" if base is EXAMPLES[0] else "target is incompatible with filesystem_path"
        with pytest.raises(ValueError, match=expected):
            DetectionRule.from_dict(combined)


def test_v09_nested_component_error_has_full_path():
    rule = minimal("internal_path")
    rule["evidence_type"] = "url_path"
    with pytest.raises(ValueError, match=r"rule\.scope\[0\]\.component is required to be path for url_path"):
        DetectionRule.from_dict(rule)


def test_v10_group_b_metadata_only_rejected():
    rule = minimal("backup_file")
    rule["scope"] = [{"target": "metadata", "fields": ["http.content_type"]}]
    with pytest.raises(ValueError, match="resource-level target"):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("matcher,error", [
    ({"type": "unknown", "value": "x"}, ValueError),
    ({"type": "regex", "value": "("}, ValueError),
    ({"type": "regex", "value": "a*"}, ValueError),
    ({"type": "literal", "value": ""}, ValueError),
    ({"type": "literal", "value": "a" * 1001}, ValueError),
    ({"type": "literal", "value": "a", "case_sensitive": 1}, TypeError),
])
def test_v11_matcher_rejected(matcher, error):
    rule = minimal()
    rule["matcher"] = matcher
    with pytest.raises(error, match="matcher"):
        DetectionRule.from_dict(rule)


def test_v11_literal_whitespace_is_not_empty():
    assert RuleMatcher("literal", " ").value == " "


@pytest.mark.parametrize("validators,message", [
    ([{"name": f"v{i}"} for i in range(10)], None),
    ([{"name": f"v{i}"} for i in range(11)], "exceeds 10"),
    ([{"name": "x"}, {"name": "x"}], "duplicate names"),
], ids=["ten-accepted", "eleven-rejected", "duplicate-rejected"])
def test_v12_validators_max_and_duplicate(validators, message):
    rule = minimal()
    rule["validators"] = validators
    if message is None:
        assert len(DetectionRule.from_dict(rule).validators) == 10
    else:
        with pytest.raises(ValueError, match=message):
            DetectionRule.from_dict(rule)


@pytest.mark.parametrize("origin,targets", [("common", [{"host": "example.com"}]), ("target_specific", [])])
def test_v13_origin_targets(origin, targets):
    rule = minimal()
    rule.update(origin=origin, applicability={"targets": targets})
    with pytest.raises(ValueError, match="applicability.targets"):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("host", ["https://example.com", "example.com:8080", "example.com/path", "Example.com", "a b", "a.*.com", "-bad.test", "a" * 64])
def test_v14_invalid_host(host):
    with pytest.raises(ValueError, match="host"):
        RuleTarget.from_dict({"host": host})


@pytest.mark.parametrize("file_types,error", [(["PDF"], ValueError), (["pdf", "pdf"], ValueError), (["p df"], ValueError), ([""], ValueError), ([1], TypeError), ("pdf", TypeError)])
def test_v15_file_types(file_types, error):
    with pytest.raises(error, match="file_types"):
        RuleApplicability.from_dict({"file_types": file_types})


def test_v18_deprecated_requires_disabled():
    rule = minimal()
    rule["status"] = "deprecated"
    with pytest.raises(ValueError, match="enabled"):
        DetectionRule.from_dict(rule)
    rule["enabled"] = False
    assert DetectionRule.from_dict(rule).status == "deprecated"


@pytest.mark.parametrize("value,error", [
    ({"a": float("nan")}, ValueError), ({"a": float("inf")}, ValueError),
    ({1: "x"}, TypeError), ({"x": set()}, TypeError), ({"x": object()}, TypeError),
])
def test_v19_validator_params(value, error):
    with pytest.raises(error, match="params"):
        RuleValidatorRef.from_dict({"name": "valid", "params": value})


@pytest.mark.parametrize("field", DetectionRule._REQUIRED)
def test_v20_missing_required(field):
    rule = minimal()
    del rule[field]
    with pytest.raises(ValueError, match=field):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("key", ["severity", "fetch", "probe"])
def test_v20_unknown_fields(key):
    rule = minimal()
    rule[key] = True
    with pytest.raises(ValueError, match=key):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("cls,value,path", [
    (DetectionRule, None, "rule"), (DetectionRule, [], "rule"),
    (RuleMatcher, None, "matcher"), (RuleTarget, [], "target"),
    (RuleScope, None, "scope"), (RuleSet, [], "rule_set"),
])
def test_v20_bad_object_type(cls, value, path):
    with pytest.raises(TypeError, match=path):
        cls.from_dict(value)


def test_v20_json_and_nested_unknown():
    with pytest.raises(ValueError, match="json"):
        DetectionRule.from_json("{")
    rule = minimal()
    rule["matcher"]["extra"] = 1
    with pytest.raises(ValueError, match="rule.matcher.*extra"):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("scope", [
    {"target": "content"},
    {"target": "content", "unit_kinds": ["other"]},
    {"target": "content", "unit_kinds": ["text", "text"]},
    {"target": "content", "unit_kinds": ["text"], "data_fields": ["href"]},
    {"target": "content", "unit_kinds": ["text"], "fields": []},
])
def test_v30_content_validation(scope):
    with pytest.raises(ValueError, match="scope"):
        RuleScope.from_dict(scope)


@pytest.mark.parametrize("fields", [[], ["title"], ["document."], ["http.a", "http.a"]])
def test_v31_metadata_paths(fields):
    with pytest.raises(ValueError, match="fields"):
        RuleScope.from_dict({"target": "metadata", "fields": fields})


@pytest.mark.parametrize("scope", [
    {"target": "source_url"}, {"target": "final_url", "component": "fragment"},
])
def test_v32_url_component(scope):
    with pytest.raises(ValueError, match="component"):
        RuleScope.from_dict(scope)


def test_v33_local_file_name_disallows_component_even_null():
    with pytest.raises(ValueError, match="component"):
        RuleScope.from_dict({"target": "local_file_name", "component": None})


def test_v40_ruleset_validation_and_roundtrip():
    rule = DetectionRule.from_dict(minimal())
    ruleset = RuleSet("1.0", "example", "Name", "Description", [rule])
    assert RuleSet.from_json(ruleset.to_json()) == ruleset
    with pytest.raises(ValueError, match=rule.rule_id):
        RuleSet("1.0", "example", "Name", "Description", [rule, rule])
    with pytest.raises(ValueError, match="rule_set_id"):
        RuleSet("1.0", "UPPER", "Name", "Description", [])
    with pytest.raises(TypeError, match="rules"):
        RuleSet(**{"schema_version": "1.0", "rule_set_id": "example", "name": "Name", "description": "Description", "rules": [{}]})


@pytest.mark.parametrize("field,length,valid", [
    ("rule_id", 100, True), ("rule_id", 101, False),
    ("name", 200, True), ("name", 201, False),
    ("pattern", 1000, True), ("pattern", 1001, False),
    ("host-label", 63, True), ("host-label", 64, False),
    ("host", 253, True), ("host", 254, False),
], ids=["rule-id-100", "rule-id-101", "name-200", "name-201",
        "pattern-1000", "pattern-1001", "label-63", "label-64",
        "host-253", "host-254"])
def test_boundaries(field, length, valid):
    rule = minimal()
    if field == "rule_id":
        rule[field] = "email_address." + "a" * (length - len("email_address."))
    elif field == "name":
        rule[field] = "a" * length
    elif field == "pattern":
        rule["matcher"]["value"] = "a" * length
    host = ".".join(["a" * 63] * 3 + ["b" * (length - 192)]) if field == "host" else "a" * length

    def build():
        return RuleTarget(host) if field.startswith("host") else DetectionRule.from_dict(rule)

    if valid:
        assert build()
    else:
        with pytest.raises(ValueError, match="matcher.value" if field == "pattern" else ("host" if field.startswith("host") else field)):
            build()


def test_direct_nested_types_and_canonical_scope():
    with pytest.raises(TypeError, match="matcher"):
        DetectionRule(**{**minimal(), "scope": [RuleScope("content", ["text"])]})
    scope = RuleScope.from_dict({"target": "content", "unit_kinds": ["text"]})
    assert scope.to_dict() == {"target": "content", "unit_kinds": ["text"], "data_fields": [], "component": None}
    assert RuleScope.from_dict(scope.to_dict()) == scope
    assert RuleEvidenceHints.from_json(json.dumps({"sensitive_value": True})).sensitive_value


def test_v20_top_level_types_checked_before_nested_values():
    rule = minimal()
    rule["schema_version"] = 1.0
    rule["matcher"]["type"] = "invalid"
    with pytest.raises(TypeError, match=r"rule\.schema_version"):
        DetectionRule.from_dict(rule)


@pytest.mark.parametrize("name", ["", "UPPER", "1first", "invalid-name"])
def test_v12_validator_name(name):
    with pytest.raises(ValueError, match="name"):
        RuleValidatorRef.from_dict({"name": name})


@pytest.mark.parametrize("cls,data,field", [
    (RuleTarget, {"host": "example.com", "port": 80}, "port"),
    (RuleValidatorRef, {"name": "check", "extra": None}, "extra"),
    (RuleEvidenceHints, {"sensitive_value": False, "extra": None}, "extra"),
    (RuleApplicability, {"file_types": [], "extra": None}, "extra"),
    (RuleMatcher, {"type": "literal", "value": "x", "extra": None}, "extra"),
])
def test_v20_nested_unknown_fields(cls, data, field):
    with pytest.raises(ValueError, match=field):
        cls.from_dict(data)


def test_v19_cycle_is_rejected_with_field_path():
    value = {}
    value["self"] = value
    rule = minimal()
    rule["metadata"] = value
    with pytest.raises(ValueError, match=r"rule\.metadata\.self"):
        DetectionRule.from_dict(rule)


def _nested(depth):
    value = {}
    for _ in range(depth):
        value = {"nested": value}
    return value


@pytest.mark.parametrize("field,method", [
    ("metadata", "constructor"), ("metadata", "from_dict"),
    ("params", "constructor"), ("params", "from_dict"),
], ids=["metadata-constructor", "metadata-from-dict", "params-constructor", "params-from-dict"])
def test_json_depth_3000_is_value_error(field, method):
    value = _nested(3000)
    with pytest.raises(ValueError, match=rf"{field}.*maximum JSON depth {MAX_JSON_DEPTH}"):
        if field == "params":
            if method == "constructor":
                RuleValidatorRef("check", value)
            else:
                RuleValidatorRef.from_dict({"name": "check", "params": value})
        else:
            data = minimal()
            data["metadata"] = value
            if method == "constructor":
                data["scope"] = [RuleScope("content", ["text"])]
                data["matcher"] = RuleMatcher("literal", "x")
                DetectionRule(**data)
            else:
                DetectionRule.from_dict(data)


@pytest.mark.parametrize("depth,valid", [(32, True), (33, False)], ids=["depth-32", "depth-33"])
def test_json_depth_boundary(depth, valid):
    params = _nested(depth)
    if valid:
        assert RuleValidatorRef("check", params)
    else:
        with pytest.raises(ValueError, match="params.*depth 32"):
            RuleValidatorRef("check", params)


def test_from_json_converts_json_loads_recursion_error(monkeypatch):
    def fail_loads(*args, **kwargs):
        raise RecursionError("parser recursion")
    monkeypatch.setattr(json, "loads", fail_loads)
    with pytest.raises(ValueError, match="json"):
        DetectionRule.from_json("{}")


def test_from_json_deep_metadata_is_value_error():
    rule = minimal()
    rule["metadata"] = "depth-placeholder"
    text = json.dumps(rule).replace('"depth-placeholder"', '{"nested":' * 100000 + '{}' + '}' * 100000)
    with pytest.raises(ValueError):
        DetectionRule.from_json(text)


def test_from_json_rejects_metadata_above_depth_limit_with_path():
    rule = minimal()
    rule["metadata"] = _nested(33)
    with pytest.raises(ValueError, match=r"rule\.metadata.*depth 32"):
        DetectionRule.from_json(json.dumps(rule))


def test_from_json_converts_from_dict_recursion_error(monkeypatch):
    def fail_from_dict(cls, value):
        raise RecursionError("conversion failed")
    monkeypatch.setattr(RuleValidatorRef, "from_dict", classmethod(fail_from_dict))
    with pytest.raises(ValueError, match="json.*recursion"):
        RuleValidatorRef.from_json("{}")


def test_json_object_converts_copy_recursion_error(monkeypatch):
    import osint.detection.rule_models as models
    def fail_copy(value):
        raise RecursionError("copy failed")
    monkeypatch.setattr(models, "deepcopy", fail_copy)
    with pytest.raises(ValueError, match="validator.params.*recursion"):
        RuleValidatorRef("check", {})


def test_rule_copy_model_converts_recursion_error(monkeypatch):
    import osint.detection.rule_models as models
    data = minimal()
    data["scope"] = [RuleScope("content", ["text"])]
    data["matcher"] = RuleMatcher("literal", "example")
    data["applicability"] = RuleApplicability()

    def fail_non_dict(value):
        if not isinstance(value, dict):
            raise RecursionError("copy failed")
        return copy.deepcopy(value)

    monkeypatch.setattr(models, "deepcopy", fail_non_dict)
    with pytest.raises(ValueError, match=r"rule\.scope"):
        DetectionRule(**data)


def test_ruleset_copy_model_converts_recursion_error(monkeypatch):
    import osint.detection.rule_models as models
    rule = DetectionRule.from_dict(minimal())

    def fail_non_dict(value):
        if not isinstance(value, dict):
            raise RecursionError("copy failed")
        return copy.deepcopy(value)

    monkeypatch.setattr(models, "deepcopy", fail_non_dict)
    with pytest.raises(ValueError, match=r"rule_set\.rules"):
        RuleSet("1.0", "example", "Name", "Description", [rule])


@pytest.mark.parametrize("field", ["schema_version", "rule_set_id", "name", "description", "rules"])
def test_ruleset_missing_required(field):
    data = {"schema_version": "1.0", "rule_set_id": "id", "name": "name", "description": "description", "rules": []}
    del data[field]
    with pytest.raises(ValueError, match=field):
        RuleSet.from_dict(data)


def test_ruleset_invalid_schema_version():
    data = {"schema_version": "2.0", "rule_set_id": "id", "name": "name", "description": "description", "rules": []}
    with pytest.raises(ValueError, match=r"rule_set\.schema_version"):
        RuleSet.from_dict(data)


def test_ruleset_nested_rule_error_path():
    rule = minimal()
    rule["matcher"]["type"] = "invalid"
    data = {"schema_version": "1.0", "rule_set_id": "id", "name": "name", "description": "description", "rules": [rule]}
    with pytest.raises(ValueError, match=r"rule_set\.rules\[0\]\.matcher\.type"):
        RuleSet.from_dict(data)


def test_from_json_bytes_and_invalid_utf8():
    rule = DetectionRule.from_dict(minimal())
    assert DetectionRule.from_json(rule.to_json().encode("utf-8")) == rule
    with pytest.raises(ValueError, match="json"):
        DetectionRule.from_json(b"\xff")


@pytest.mark.parametrize("scope,field", [
    ({"target": "metadata", "fields": ["http.content_type"], "component": "path"}, "component"),
    ({"target": "source_url", "component": "path", "fields": ["http.content_type"]}, "fields"),
    ({"target": "final_url", "component": "path", "fields": ["http.content_type"]}, "fields"),
], ids=["metadata-component", "source-fields", "final-fields"])
def test_scope_rejects_fields_outside_target(scope, field):
    with pytest.raises(ValueError, match=field):
        RuleScope.from_dict(scope)
