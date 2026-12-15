"""P21d – Rule v2 và validator dựng sẵn; dữ liệu mồi nhử/giá trị lấy từ gói thử TC12 (toàn bộ là dữ liệu giả)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from osint.detection.builtin_validators import (
    BUILTIN_CONTEXT_VALIDATORS,
    BUILTIN_VALIDATORS,
    default_registry,
    not_documented_example,
    not_netmask,
    not_placeholder_value,
    not_reserved_email_domain,
    not_software_name,
)
from osint.detection.detection_input import COVERAGE_COMPLETE, DetectionInput, DetectionUnit
from osint.detection.regex_matching import match_plan
from osint.detection.rule_evaluator import plan_scan
from osint.detection.rule_models import DetectionRule
from osint.detection.validators import (
    VALIDATION_PASSED,
    VALIDATION_UNVALIDATED,
    ValidatorRegistry,
    validate_results,
)

RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "common"
EMPTY: dict[str, Any] = {}


def raw_rule(rule_id: str) -> dict[str, Any]:
    data = json.loads((RULES_DIR / f"{rule_id.split('.', 1)[0]}.json").read_text(encoding="utf-8"))
    return next(rule for rule in data["rules"] if rule["rule_id"] == rule_id)


def load_rule(rule_id: str) -> DetectionRule:
    return DetectionRule.from_dict(raw_rule(rule_id))


def make_input(*texts: str) -> DetectionInput:
    units = tuple(
        DetectionUnit(index=i, kind="text", text=text, data=None, locator=None, source_document_id=None)
        for i, text in enumerate(texts)
    )
    return DetectionInput(
        resource_id="123e4567-e89b-42d3-a456-426614174000",
        source_url="https://example.test/a.html",
        final_url="https://example.test/a.html",
        base_url="https://example.test/a.html",
        local_file_name="a.html",
        file_type="html",
        mime_type="text/html",
        content_hash=None,
        coverage=COVERAGE_COMPLETE,
        reasons=(),
        units=units,
        metadata=MappingProxyType({"http": MappingProxyType({}), "document": MappingProxyType({}), "normalized": MappingProxyType({})}),
    )


def kept(rule_id: str, *texts: str, registry: ValidatorRegistry | None = None) -> list[str]:
    """Giá trị còn lại sau P27 + P28 (validator dựng sẵn)."""
    rule = load_rule(rule_id)
    plan = plan_scan(make_input(*texts), [rule])
    results = validate_results(match_plan(plan, [rule]), [rule], registry or default_registry())
    return [m.match.value for r in results for m in r.matches]


# ---------------------------------------------------------------- validator đơn lẻ

@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("********", False),
        ("xxxxxxxx", False),
        ("XXXXXX", False),
        ("••••••••", False),
        ("......", False),
        ("YOUR_API_KEY_HERE", False),
        ("your-password", False),
        ("my_secret", False),
        ("changeme", False),
        ("change_me_now", False),
        ("replace_me", False),
        ("TOKEN_HERE", False),
        ("${DB_PASS}", False),
        ("$DB_PASS", False),
        ("{{ secret }}", False),
        ("%(password)s", False),
        ('"********"', False),
        ("", False),
        ("Tr0ub4dor&3xK9", True),
        ("FKAPI_9f8e7d6c5b4a3921e0d1", True),
        ("Adm1nBackup#2024", True),
        ("xylophone9", True),
        ("sampleton1", True),
        ("Passw0rd!", True),
    ],
)
def test_not_placeholder_value(value: str, expected: bool) -> None:
    assert not_placeholder_value(value, EMPTY) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("AKIAIOSFODNN7EXAMPLE", False),
        ("ASIAIOSFODNN7EXAMPLE", False),
        ("akiaiosfodnn7example", False),
        ("AKIAJ7Q2XZ4MN5TB6UVW", True),
    ],
)
def test_not_documented_example(value: str, expected: bool) -> None:
    assert not_documented_example(value, EMPTY) is expected


def test_not_documented_example_custom_suffixes() -> None:
    assert not_documented_example("AKIAAAAAAAAAAAAADEMO", {"suffixes": ["DEMO"]}) is False
    assert not_documented_example("AKIAIOSFODNN7EXAMPLE", {"suffixes": ["DEMO"]}) is True


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("info@example.com", False),
        ("a.b@mail.example.org", False),
        ("x@EXAMPLE.NET", False),
        ("x@host.test", False),
        ("x@corp.invalid", False),
        ("x@box.localhost", False),
        ("hung.le.test@example.vn", True),
        ("info@counterexample.com", True),
        ("info@company.com", True),
        ("no-at-sign", True),
    ],
)
def test_not_reserved_email_domain(value: str, expected: bool) -> None:
    assert not_reserved_email_domain(value, EMPTY) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("255.255.255.0", False),
        ("255.255.0.0", False),
        ("255.255.255.252", False),
        ("255.255.255.255", False),
        ("255.0.0.0", False),
        ("0.0.0.255", False),
        ("0.0.255.255", False),
        ("255.1.2.3", True),
        ("255.255.0.255", True),
        ("10.0.0.2", True),
        ("0.0.0.0", True),
        ("10.20.30.40", True),
        ("192.168.10.1", True),
        ("not.an.ip.addr", True),
        ("1.2.3", True),
        ("256.1.1.1", True),
    ],
)
def test_not_netmask(value: str, expected: bool) -> None:
    assert not_netmask(value, EMPTY) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("python-docx", False),
        ("Python-DOCX 1.1", False),
        ("ReportLab PDF Library - www.reportlab.com", False),
        ("openpyxl", False),
        ("Microsoft Word", False),
        ("Nguyễn Thị Hoa", True),
        ("Trần Văn Nam", True),
        ("Admin", True),
    ],
)
def test_not_software_name(value: str, expected: bool) -> None:
    assert not_software_name(value, EMPTY) is expected


@pytest.mark.parametrize(
    "call",
    [
        lambda: not_documented_example("x", {"suffixes": "EXAMPLE"}),
        lambda: not_documented_example("x", {"suffixes": [1]}),
        lambda: not_reserved_email_domain("a@b.c", {"domains": [""]}),
        lambda: not_software_name("x", {"names": None}),
    ],
)
def test_invalid_params_raise_value_error(call: Any) -> None:
    with pytest.raises(ValueError):
        call()


def test_default_registry_has_every_builtin_and_is_fresh() -> None:
    first, second = default_registry(), default_registry()
    assert set(first.names()) == set(BUILTIN_VALIDATORS) | set(BUILTIN_CONTEXT_VALIDATORS)
    assert first is not second
    first.register("extra_check", lambda value, params: True)
    assert "extra_check" not in second.names()


def test_every_validator_named_by_a_common_rule_is_builtin() -> None:
    names = set()
    for path in RULES_DIR.glob("*.json"):
        for rule in json.loads(path.read_text(encoding="utf-8"))["rules"]:
            names.update(ref["name"] for ref in rule["validators"])
    assert names <= set(BUILTIN_VALIDATORS) | set(BUILTIN_CONTEXT_VALIDATORS)
    assert names  # Rule v2 phải dùng ít nhất một validator


def test_bad_params_in_a_rule_keep_the_match_as_unvalidated() -> None:
    rule_data = raw_rule("credentials_secrets.aws_access_key_id")
    rule_data = {**rule_data, "validators": [{"name": "not_documented_example", "params": {"suffixes": "EXAMPLE"}}]}
    rule = DetectionRule.from_dict(rule_data)
    plan = plan_scan(make_input("AKIAIOSFODNN7EXAMPLE"), [rule])
    (result,) = validate_results(match_plan(plan, [rule]), [rule], default_registry())
    assert [m.validation for m in result.matches] == [VALIDATION_UNVALIDATED]
    assert result.validators_complete is False


# --------------------------------------------------------- Rule v2 qua P27 + P28

def test_generic_assignment_evidence_is_the_value_and_decoys_are_dropped() -> None:
    text = (
        'password: ******** | api_key: YOUR_API_KEY_HERE | api_key = "FKAPI_9f8e7d6c5b4a3921e0d1" | '
        "admin password: Adm1nBackup#2024 | password: ${DB_PASS}"
    )
    assert kept("credentials_secrets.generic_assignment", text) == ["FKAPI_9f8e7d6c5b4a3921e0d1", "Adm1nBackup#2024"]


def test_generic_assignment_matches_are_marked_passed() -> None:
    rule = load_rule("credentials_secrets.generic_assignment")
    plan = plan_scan(make_input("password: Abc12345"), [rule])
    (result,) = validate_results(match_plan(plan, [rule]), [rule], default_registry())
    assert [m.validation for m in result.matches] == [VALIDATION_PASSED]


def test_without_registry_nothing_is_dropped_but_matches_are_unvalidated() -> None:
    values = kept("credentials_secrets.generic_assignment", "password: ********", registry=ValidatorRegistry())
    assert values == ["********"]


def test_aws_documented_example_key_is_dropped() -> None:
    text = "Khóa ví dụ: AKIAIOSFODNN7EXAMPLE; khóa thật giả: AKIAJ7Q2XZ4MN5TB6UVW"
    assert kept("credentials_secrets.aws_access_key_id", text) == ["AKIAJ7Q2XZ4MN5TB6UVW"]


def test_email_reserved_domain_is_dropped() -> None:
    text = "info@example.com, hung.le.test@example.vn, a@b.test"
    assert kept("email_address.address_standard", text) == ["hung.le.test@example.vn"]


def test_ipv4_netmask_is_dropped_but_hosts_are_kept() -> None:
    text = "ip address 10.0.0.2 255.255.255.0 gateway 192.168.10.1 wildcard 0.0.0.255"
    assert kept("ip_address.ipv4", text) == ["10.0.0.2", "192.168.10.1"]


def test_landline_does_not_match_the_tail_of_an_ip_and_netmask() -> None:
    assert kept("phone_number.landline_vn", "ip address 10.0.0.2 255.255.255.0") == []
    assert kept("phone_number.landline_vn", "ĐT: 024 3825 1234") == ["024 3825 1234"]


def test_mobile_is_not_matched_inside_a_dotted_number_but_plain_phone_still_is() -> None:
    assert kept("phone_number.mobile_vn", "10.0.0.2 255.255.255.0 và 0912345678") == ["0912345678"]
    assert kept("phone_number.mobile_vn", "Tel.0912345678") == ["0912345678"]


def test_labeled_field_evidence_is_the_whole_value_until_next_label() -> None:
    text = "Họ và tên: Lê Văn Hùng Ngày sinh: 15/03/1985  Nơi thường trú: 12 Phố X, Hà Nội"
    assert kept("personal_information.labeled_field", text) == ["Lê Văn Hùng", "15/03/1985", "12 Phố X, Hà Nội"]


def test_labeled_field_stops_at_line_end_and_ignores_empty_values() -> None:
    assert kept("personal_information.labeled_field", "Họ và tên: Trần B\nGhi chú thêm") == ["Trần B"]
    assert kept("personal_information.labeled_field", "Họ và tên: ........", "Ngày sinh: ____", "Họ và tên:") == []


def test_labeled_field_value_is_capped_at_one_hundred_characters() -> None:
    (value,) = kept("personal_information.labeled_field", "Họ tên: " + "a" * 300)
    assert len(value) == 100


def test_labeled_field_value_has_no_trailing_space() -> None:
    (value,) = kept("personal_information.labeled_field", "Họ tên: Nguyễn Văn A   ")
    assert value == "Nguyễn Văn A"


# -------------------------------------------------------- metadata và tên tệp

def test_author_rule_scope_excludes_pdf_creator_and_has_software_validator() -> None:
    rule = raw_rule("personal_information.document_author_metadata")
    assert "document.pdf.creator" not in rule["scope"][0]["fields"]
    assert rule["rule_version"] == 3
    assert rule["validators"] == [{"name": "not_software_name", "params": {}}]


def test_email_rule_metadata_scope_excludes_pdf_creator() -> None:
    fields = [f for scope in raw_rule("email_address.address_standard")["scope"] for f in scope.get("fields", [])]
    assert "document.pdf.creator" not in fields
    assert "document.pdf.author" in fields


def _key_name(name: str) -> bool:
    rule = raw_rule("private_key_file.known_key_name")["matcher"]
    flags = 0 if rule["case_sensitive"] else re.IGNORECASE
    return re.search(rule["value"], name, flags) is not None


@pytest.mark.parametrize(
    "name",
    ["id_rsa", "id_ed25519", "server.key", "Server.KEY", "my-private.key", "server-prod.key", "ssl_host.key", "putty.ppk", "cert.pfx", "store.p12"],
)
def test_known_key_names_still_match(name: str) -> None:
    assert _key_name(name)


@pytest.mark.parametrize("name", ["presentation.key", "slides.key", "a.key", "key.html", "monkey", "id_rsa.pub", "server.pem"])
def test_keynote_and_unrelated_names_do_not_match(name: str) -> None:
    assert not _key_name(name)


def test_new_regexes_are_fast_on_adversarial_input() -> None:
    n = 100_000
    inputs = {
        "dots": "." * n,
        "underscores": "_" * n,
        "key_words": "server_" * (n // 7),
        "label_spaces": "Họ và tên: " + "a " * (n // 2),
        "label_repeat": "Họ và tên: a " * (n // 12),
        "phone_dots": "0." * (n // 2),
        "zero_dot_digit": "0.2" * (n // 3),
    }
    for rule_id in (
        "private_key_file.known_key_name",
        "personal_information.labeled_field",
        "phone_number.landline_vn",
        "phone_number.mobile_vn",
        "credentials_secrets.generic_assignment",
    ):
        matcher = raw_rule(rule_id)["matcher"]
        pattern = re.compile(matcher["value"], 0 if matcher["case_sensitive"] else re.IGNORECASE)
        for name, text in inputs.items():
            start = time.perf_counter()
            pattern.search(text)
            assert time.perf_counter() - start < 2.0, f"{rule_id} chậm với {name}"
