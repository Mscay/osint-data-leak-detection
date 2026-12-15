"""P20 rule contracts: wrong Python types raise TypeError; invalid values raise ValueError."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
import json
import math
import re
from typing import Any, ClassVar, TypeVar

from .categories import (
    GROUP_SENSITIVE_FILES, SCOPE_TARGETS, URL_COMPONENTS, get_category,
    is_valid_category_id,
)

SUPPORTED_SCHEMA_VERSIONS = ("1.0",)
RULE_ORIGINS = ("common", "target_specific")
RULE_STATUSES = ("active", "deprecated")
CONFIDENCE_HINTS = ("low", "medium", "high")
MATCHER_TYPES = ("regex", "literal")
EVIDENCE_TYPES = ("filesystem_path", "url_path")
CONTENT_UNIT_KINDS = ("text", "table", "structured_data")
MAX_RULE_ID_LENGTH = 100
MAX_NAME_LENGTH = 200
MAX_PATTERN_LENGTH = 1000
MAX_SCOPE_ENTRIES = 20
MAX_VALIDATORS = 10
MAX_JSON_DEPTH = 32
_T = TypeVar("_T")

_RULE_ID = re.compile(r"^[a-z_]+\.[a-z0-9_]+$")
_RULE_SET_ID = re.compile(r"^[a-z0-9_]+$")
_VALIDATOR_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
_METADATA_PATH = re.compile(r"^(http|document|normalized)(\.[A-Za-z0-9_]+)+$")
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SCOPE_FIELDS = {
    "content": ("target", "unit_kinds", "data_fields", "component"),
    "metadata": ("target", "fields"),
    "source_url": ("target", "component"),
    "final_url": ("target", "component"),
    "local_file_name": ("target",),
}


def _object(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TypeError(f"{path} must be an object")
    if any(not isinstance(key, str) for key in value):
        raise TypeError(f"{path} keys must be strings")
    return value


def _fields(value: Any, path: str, allowed: tuple[str, ...], required: tuple[str, ...]) -> dict[str, Any]:
    data = _object(value, path)
    unknown = sorted(set(data) - set(allowed))
    if unknown:
        raise ValueError(f"{path} contains unknown fields: {', '.join(unknown)}")
    for key in required:
        if key not in data:
            raise ValueError(f"{path}.{key} is required")
    return data


def _typed(value: Any, expected: type, path: str) -> None:
    if not isinstance(value, expected) or (expected is int and type(value) is not int):
        raise TypeError(f"{path} must be {expected.__name__}")


def _string(value: Any, path: str, *, maximum: int | None = None) -> None:
    _typed(value, str, path)
    if not value.strip():
        raise ValueError(f"{path} must be non-empty")
    if maximum is not None and len(value) > maximum:
        raise ValueError(f"{path} exceeds {maximum} characters")


def _choice(value: Any, choices: tuple[str, ...], path: str) -> None:
    _typed(value, str, path)
    if value not in choices:
        raise ValueError(f"{path} has an unsupported value")


def _strings(value: Any, path: str, *, unique: bool = False) -> None:
    _typed(value, list, path)
    for index, item in enumerate(value):
        _string(item, f"{path}[{index}]")
    if unique and len(set(value)) != len(value):
        raise ValueError(f"{path} must not contain duplicates")


def _json_value(value: Any, path: str, active: set[int] | None = None, depth: int = 0) -> None:
    if active is None:
        active = set()
    if depth > MAX_JSON_DEPTH:
        raise ValueError(f"{path} exceeds maximum JSON depth {MAX_JSON_DEPTH}")
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError(f"{path} must contain finite numbers")
        return
    if isinstance(value, (dict, list)):
        if id(value) in active:
            raise ValueError(f"{path} must not contain cycles")
        active.add(id(value))
        try:
            if isinstance(value, dict):
                _object(value, path)
                for key, child in value.items():
                    _json_value(child, f"{path}.{key}", active, depth + 1)
            else:
                for index, child in enumerate(value):
                    _json_value(child, f"{path}[{index}]", active, depth + 1)
        finally:
            active.remove(id(value))
        return
    raise TypeError(f"{path} must contain JSON values")


def _json_object(value: Any, path: str) -> dict[str, Any]:
    try:
        _object(value, path)
        _json_value(value, path)
        return deepcopy(value)
    except RecursionError as exc:
        raise ValueError(f"{path} exceeds Python recursion limit") from exc


def _copy_model(value: _T, path: str) -> _T:
    try:
        return deepcopy(value)
    except RecursionError as exc:
        raise ValueError(f"{path} exceeds Python recursion limit") from exc


def _construct(cls: type, kwargs: dict[str, Any], path: str, default: str) -> Any:
    try:
        return cls(**kwargs)
    except (TypeError, ValueError) as exc:
        message = str(exc)
        if message.startswith(default):
            message = path + message[len(default):]
        raise type(exc)(message) from exc


class JsonContract:
    """Local JSON API for strict P20 models."""

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError

    @classmethod
    def from_dict(cls, value: Any) -> JsonContract:
        _object(value, "json")
        raise NotImplementedError

    def to_json(self, *, indent: int | None = None) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, allow_nan=False, indent=indent)

    @classmethod
    def from_json(cls, value: str | bytes | bytearray) -> Any:
        if not isinstance(value, (str, bytes, bytearray)):
            raise TypeError("json must be str, bytes or bytearray")
        try:
            data = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
            raise ValueError("json is invalid") from exc
        try:
            return cls.from_dict(data)
        except RecursionError as exc:
            raise ValueError("json exceeds Python recursion limit") from exc


@dataclass
class RuleMatcher(JsonContract):
    """Regex empty-string detection is a best-effort check."""

    type: str
    value: str
    case_sensitive: bool = True

    def __post_init__(self) -> None:
        _choice(self.type, MATCHER_TYPES, "matcher.type")
        _typed(self.value, str, "matcher.value")
        if not self.value or len(self.value) > MAX_PATTERN_LENGTH:
            raise ValueError(f"matcher.value must contain 1 to {MAX_PATTERN_LENGTH} characters")
        _typed(self.case_sensitive, bool, "matcher.case_sensitive")
        if self.type == "regex":
            try:
                compiled = re.compile(self.value, 0 if self.case_sensitive else re.IGNORECASE)
                matches_empty = compiled.search("") is not None
            except (re.error, OverflowError, RecursionError) as exc:
                raise ValueError("matcher.value is an invalid regex") from exc
            if matches_empty:
                raise ValueError("matcher.value must not match the empty string")

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "value": self.value, "case_sensitive": self.case_sensitive}

    @classmethod
    def from_dict(cls, value: Any, *, _path: str = "matcher") -> RuleMatcher:
        data = _fields(value, _path, ("type", "value", "case_sensitive"), ("type", "value"))
        return _construct(cls, dict(data), _path, "matcher")


@dataclass
class RuleValidatorRef(JsonContract):
    name: str
    params: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _string(self.name, "validator.name")
        if not _VALIDATOR_NAME.fullmatch(self.name):
            raise ValueError("validator.name has invalid format")
        self.params = _json_object(self.params, "validator.params")

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "params": deepcopy(self.params)}

    @classmethod
    def from_dict(cls, value: Any, *, _path: str = "validator") -> RuleValidatorRef:
        data = _fields(value, _path, ("name", "params"), ("name",))
        return _construct(cls, dict(data), _path, "validator")


@dataclass
class RuleTarget(JsonContract):
    host: str

    def __post_init__(self) -> None:
        _string(self.host, "target.host")
        hostname = self.host[2:] if self.host.startswith("*.") else self.host
        if len(self.host) > 253 or not hostname or any(
            not _HOST_LABEL.fullmatch(label) for label in hostname.split(".")
        ):
            raise ValueError("target.host has invalid format")

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host}

    @classmethod
    def from_dict(cls, value: Any, *, _path: str = "target") -> RuleTarget:
        data = _fields(value, _path, ("host",), ("host",))
        return _construct(cls, dict(data), _path, "target")


@dataclass
class RuleApplicability(JsonContract):
    targets: list[RuleTarget] = field(default_factory=list)
    file_types: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        _typed(self.targets, list, "applicability.targets")
        for index, target in enumerate(self.targets):
            _typed(target, RuleTarget, f"applicability.targets[{index}]")
        _strings(self.file_types, "applicability.file_types", unique=True)
        for index, value in enumerate(self.file_types):
            if value != value.lower() or any(character.isspace() for character in value):
                raise ValueError(f"applicability.file_types[{index}] must be lowercase without whitespace")
        self.targets = _copy_model(self.targets, "applicability.targets")
        self.file_types = list(self.file_types)

    def to_dict(self) -> dict[str, Any]:
        return {"targets": [target.to_dict() for target in self.targets], "file_types": list(self.file_types)}

    @classmethod
    def from_dict(cls, value: Any, *, _path: str = "applicability") -> RuleApplicability:
        data = _fields(value, _path, ("targets", "file_types"), ())
        targets = data.get("targets", [])
        _typed(targets, list, f"{_path}.targets")
        return _construct(cls, {
            "targets": [RuleTarget.from_dict(item, _path=f"{_path}.targets[{index}]") for index, item in enumerate(targets)],
            "file_types": data.get("file_types", []),
        }, _path, "applicability")


@dataclass
class RuleEvidenceHints(JsonContract):
    sensitive_value: bool = False

    def __post_init__(self) -> None:
        _typed(self.sensitive_value, bool, "evidence.sensitive_value")

    def to_dict(self) -> dict[str, Any]:
        return {"sensitive_value": self.sensitive_value}

    @classmethod
    def from_dict(cls, value: Any, *, _path: str = "evidence") -> RuleEvidenceHints:
        data = _fields(value, _path, ("sensitive_value",), ())
        return _construct(cls, dict(data), _path, "evidence")


@dataclass
class RuleScope(JsonContract):
    target: str
    unit_kinds: list[str] = field(default_factory=list)
    data_fields: list[str] = field(default_factory=list)
    fields: list[str] = field(default_factory=list)
    component: str | None = None

    def __post_init__(self) -> None:
        _choice(self.target, SCOPE_TARGETS, "scope.target")
        for name in ("unit_kinds", "data_fields", "fields"):
            _strings(getattr(self, name), f"scope.{name}", unique=True)
        if self.component is not None:
            _choice(self.component, URL_COMPONENTS, "scope.component")
        if self.target == "content":
            if not self.unit_kinds or any(kind not in CONTENT_UNIT_KINDS for kind in self.unit_kinds):
                raise ValueError("scope.unit_kinds must contain supported kinds")
            if self.data_fields and "structured_data" not in self.unit_kinds:
                raise ValueError("scope.data_fields requires structured_data")
            if self.fields:
                raise ValueError("scope.fields is not allowed for content")
        elif self.target == "metadata":
            if not self.fields or any(not _METADATA_PATH.fullmatch(item) for item in self.fields):
                raise ValueError("scope.fields must contain valid metadata paths")
            if self.unit_kinds or self.data_fields or self.component is not None:
                raise ValueError("scope.target metadata has incompatible fields or component")
        elif self.target in ("source_url", "final_url"):
            if self.component is None:
                raise ValueError("scope.component is required for URL scope")
            if self.unit_kinds or self.data_fields or self.fields:
                raise ValueError("scope.target URL has incompatible fields")
        elif self.unit_kinds or self.data_fields or self.fields or self.component is not None:
            raise ValueError("scope.component and other fields are not allowed for local_file_name")
        self.unit_kinds = list(self.unit_kinds)
        self.data_fields = list(self.data_fields)
        self.fields = list(self.fields)

    def to_dict(self) -> dict[str, Any]:
        return {name: deepcopy(getattr(self, name)) for name in _SCOPE_FIELDS[self.target]}

    @classmethod
    def from_dict(cls, value: Any, *, _path: str = "scope") -> RuleScope:
        data = _object(value, _path)
        if "target" not in data:
            raise ValueError(f"{_path}.target is required")
        _choice(data["target"], SCOPE_TARGETS, f"{_path}.target")
        _fields(data, _path, _SCOPE_FIELDS[data["target"]], ("target",))
        return _construct(cls, dict(data), _path, "scope")


@dataclass
class DetectionRule(JsonContract):
    schema_version: str
    rule_id: str
    rule_version: int
    name: str
    description: str
    category_id: str
    origin: str
    scope: list[RuleScope]
    matcher: RuleMatcher
    evidence_type: str | None = None
    validators: list[RuleValidatorRef] = field(default_factory=list)
    applicability: RuleApplicability = field(default_factory=RuleApplicability)
    evidence: RuleEvidenceHints = field(default_factory=RuleEvidenceHints)
    confidence_hint: str | None = None
    false_positive_notes: list[str] = field(default_factory=list)
    enabled: bool = True
    status: str = "active"
    metadata: dict[str, Any] = field(default_factory=dict)

    _ORDER: ClassVar[tuple[str, ...]] = (
        "schema_version", "rule_id", "rule_version", "name", "description",
        "category_id", "evidence_type", "origin", "scope", "matcher", "validators",
        "applicability", "evidence", "confidence_hint", "false_positive_notes",
        "enabled", "status", "metadata",
    )
    _REQUIRED: ClassVar[tuple[str, ...]] = (
        "schema_version", "rule_id", "rule_version", "name", "description",
        "category_id", "origin", "scope", "matcher",
    )

    def __post_init__(self) -> None:
        _typed(self.scope, list, "rule.scope")
        if len(self.scope) > MAX_SCOPE_ENTRIES:
            raise ValueError(f"rule.scope exceeds {MAX_SCOPE_ENTRIES} entries")
        for name in ("schema_version", "rule_id", "name", "description", "category_id", "origin", "status"):
            _typed(getattr(self, name), str, f"rule.{name}")
        _typed(self.rule_version, int, "rule.rule_version")
        for name in ("evidence_type", "confidence_hint"):
            if getattr(self, name) is not None:
                _typed(getattr(self, name), str, f"rule.{name}")
        for index, scope_item in enumerate(self.scope):
            _typed(scope_item, RuleScope, f"rule.scope[{index}]")
        _typed(self.matcher, RuleMatcher, "rule.matcher")
        _typed(self.validators, list, "rule.validators")
        for index, validator_item in enumerate(self.validators):
            _typed(validator_item, RuleValidatorRef, f"rule.validators[{index}]")
        _typed(self.applicability, RuleApplicability, "rule.applicability")
        _typed(self.evidence, RuleEvidenceHints, "rule.evidence")
        _typed(self.false_positive_notes, list, "rule.false_positive_notes")
        _typed(self.enabled, bool, "rule.enabled")
        _object(self.metadata, "rule.metadata")

        _choice(self.schema_version, SUPPORTED_SCHEMA_VERSIONS, "rule.schema_version")
        _string(self.rule_id, "rule.rule_id", maximum=MAX_RULE_ID_LENGTH)
        if not _RULE_ID.fullmatch(self.rule_id):
            raise ValueError("rule.rule_id has invalid format")
        if self.rule_version < 1:
            raise ValueError("rule.rule_version must be at least 1")
        _string(self.name, "rule.name", maximum=MAX_NAME_LENGTH)
        _string(self.description, "rule.description")
        if not is_valid_category_id(self.category_id):
            raise ValueError("rule.category_id is unknown")
        if self.evidence_type is not None:
            _choice(self.evidence_type, EVIDENCE_TYPES, "rule.evidence_type")
        _choice(self.origin, RULE_ORIGINS, "rule.origin")
        if not self.scope:
            raise ValueError("rule.scope must not be empty")
        if len(self.validators) > MAX_VALIDATORS:
            raise ValueError(f"rule.validators exceeds {MAX_VALIDATORS} entries")
        names = [item.name for item in self.validators]
        if len(names) != len(set(names)):
            raise ValueError("rule.validators contains duplicate names")
        if self.confidence_hint is not None:
            _choice(self.confidence_hint, CONFIDENCE_HINTS, "rule.confidence_hint")
        _strings(self.false_positive_notes, "rule.false_positive_notes")
        _choice(self.status, RULE_STATUSES, "rule.status")
        self.metadata = _json_object(self.metadata, "rule.metadata")

        if self.rule_id.split(".", 1)[0] != self.category_id:
            raise ValueError("rule.rule_id prefix must equal rule.category_id")
        if (self.category_id == "internal_path") != (self.evidence_type is not None):
            raise ValueError("rule.evidence_type is required only for internal_path")
        pairs = [(item.target, item.component) for item in self.scope]
        if len(pairs) != len(set(pairs)):
            raise ValueError("rule.scope contains duplicate target and component")
        category = get_category(self.category_id)
        for index, item in enumerate(self.scope):
            path = f"rule.scope[{index}]"
            if item.target == "content":
                if not category.allows_content:
                    raise ValueError(f"{path}.target does not allow content")
                if item.component is not None and not (
                    self.category_id == "internal_path"
                    and self.evidence_type == "url_path"
                    and item.component == "path"
                ):
                    raise ValueError(f"{path}.component is not permitted")
            elif item.target == "metadata" and not category.allows_metadata:
                raise ValueError(f"{path}.target does not allow metadata")
            elif item.target in ("source_url", "final_url") and item.component not in category.url_components:
                raise ValueError(f"{path}.component is not permitted for this category")
            elif item.target == "local_file_name" and not category.allows_local_file_name:
                raise ValueError(f"{path}.target does not allow local_file_name")
            if self.category_id == "internal_path":
                if self.evidence_type == "filesystem_path":
                    if item.target not in ("content", "metadata"):
                        raise ValueError(f"{path}.target is incompatible with filesystem_path")
                    if item.component is not None:
                        raise ValueError(f"{path}.component is incompatible with filesystem_path")
                else:
                    if item.target not in ("source_url", "final_url", "content"):
                        raise ValueError(f"{path}.target is incompatible with url_path")
                    if item.component != "path":
                        raise ValueError(f"{path}.component is required to be path for url_path")
        if category.group == GROUP_SENSITIVE_FILES and not any(
            item.target in ("source_url", "final_url", "local_file_name") for item in self.scope
        ):
            raise ValueError("rule.scope requires a resource-level target for this category")
        if (self.origin == "common") != (not self.applicability.targets):
            raise ValueError("rule.applicability.targets does not match rule.origin")
        if self.status == "deprecated" and self.enabled:
            raise ValueError("rule.enabled must be false when rule.status is deprecated")
        self.scope = _copy_model(self.scope, "rule.scope")
        self.matcher = _copy_model(self.matcher, "rule.matcher")
        self.validators = _copy_model(self.validators, "rule.validators")
        self.applicability = _copy_model(self.applicability, "rule.applicability")
        self.evidence = _copy_model(self.evidence, "rule.evidence")
        self.false_positive_notes = list(self.false_positive_notes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version, "rule_id": self.rule_id,
            "rule_version": self.rule_version, "name": self.name,
            "description": self.description, "category_id": self.category_id,
            "evidence_type": self.evidence_type, "origin": self.origin,
            "scope": [item.to_dict() for item in self.scope], "matcher": self.matcher.to_dict(),
            "validators": [item.to_dict() for item in self.validators],
            "applicability": self.applicability.to_dict(), "evidence": self.evidence.to_dict(),
            "confidence_hint": self.confidence_hint, "false_positive_notes": list(self.false_positive_notes),
            "enabled": self.enabled, "status": self.status, "metadata": deepcopy(self.metadata),
        }

    @classmethod
    def from_dict(cls, value: Any, *, _path: str = "rule") -> DetectionRule:
        data = _object(value, _path)
        if "scope" in data:
            _typed(data["scope"], list, f"{_path}.scope")
            if len(data["scope"]) > MAX_SCOPE_ENTRIES:
                raise ValueError(f"{_path}.scope exceeds {MAX_SCOPE_ENTRIES} entries")
        _fields(data, _path, cls._ORDER, cls._REQUIRED)
        scope = data["scope"]
        for name in ("schema_version", "rule_id", "name", "description", "category_id", "origin", "status"):
            if name in data:
                _typed(data[name], str, f"{_path}.{name}")
        _typed(data["rule_version"], int, f"{_path}.rule_version")
        for name in ("evidence_type", "confidence_hint"):
            if name in data and data[name] is not None:
                _typed(data[name], str, f"{_path}.{name}")
        for index, item in enumerate(scope):
            _object(item, f"{_path}.scope[{index}]")
        _object(data["matcher"], f"{_path}.matcher")
        validators = data.get("validators", [])
        _typed(validators, list, f"{_path}.validators")
        for index, item in enumerate(validators):
            _object(item, f"{_path}.validators[{index}]")
        for name in ("applicability", "evidence", "metadata"):
            if name in data:
                _object(data[name], f"{_path}.{name}")
        if "false_positive_notes" in data:
            _typed(data["false_positive_notes"], list, f"{_path}.false_positive_notes")
        if "enabled" in data:
            _typed(data["enabled"], bool, f"{_path}.enabled")
        kwargs = dict(data)
        kwargs["scope"] = [RuleScope.from_dict(item, _path=f"{_path}.scope[{index}]") for index, item in enumerate(scope)]
        kwargs["matcher"] = RuleMatcher.from_dict(data["matcher"], _path=f"{_path}.matcher")
        kwargs["validators"] = [RuleValidatorRef.from_dict(item, _path=f"{_path}.validators[{index}]") for index, item in enumerate(validators)]
        kwargs["applicability"] = RuleApplicability.from_dict(data.get("applicability", {}), _path=f"{_path}.applicability")
        kwargs["evidence"] = RuleEvidenceHints.from_dict(data.get("evidence", {}), _path=f"{_path}.evidence")
        return _construct(cls, kwargs, _path, "rule")


@dataclass
class RuleSet(JsonContract):
    schema_version: str
    rule_set_id: str
    name: str
    description: str
    rules: list[DetectionRule]

    def __post_init__(self) -> None:
        _choice(self.schema_version, SUPPORTED_SCHEMA_VERSIONS, "rule_set.schema_version")
        _string(self.rule_set_id, "rule_set.rule_set_id", maximum=MAX_RULE_ID_LENGTH)
        if not _RULE_SET_ID.fullmatch(self.rule_set_id):
            raise ValueError("rule_set.rule_set_id has invalid format")
        _string(self.name, "rule_set.name")
        _string(self.description, "rule_set.description")
        _typed(self.rules, list, "rule_set.rules")
        seen: set[str] = set()
        for index, rule in enumerate(self.rules):
            _typed(rule, DetectionRule, f"rule_set.rules[{index}]")
            if rule.rule_id in seen:
                raise ValueError(f"rule_set.rules contains duplicate rule_id {rule.rule_id}")
            seen.add(rule.rule_id)
        self.rules = _copy_model(self.rules, "rule_set.rules")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version, "rule_set_id": self.rule_set_id,
            "name": self.name, "description": self.description,
            "rules": [rule.to_dict() for rule in self.rules],
        }

    @classmethod
    def from_dict(cls, value: Any, *, _path: str = "rule_set") -> RuleSet:
        names = ("schema_version", "rule_set_id", "name", "description", "rules")
        data = _fields(value, _path, names, names)
        _typed(data["rules"], list, f"{_path}.rules")
        kwargs = dict(data)
        kwargs["rules"] = [DetectionRule.from_dict(item, _path=f"{_path}.rules[{index}]") for index, item in enumerate(data["rules"])]
        return _construct(cls, kwargs, _path, "rule_set")
