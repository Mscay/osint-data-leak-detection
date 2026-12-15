"""P21e – Rule mới (mật khẩu tiếng Việt, JWT, Bearer, mã số thuế, tài khoản, thẻ) và Rule v3 dùng validator ngữ cảnh.

Dữ liệu lấy từ gói thử TC12 (G01-G04, D06, D08); toàn bộ là dữ liệu giả."""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import MappingProxyType

import pytest

from osint.detection.builtin_validators import default_registry
from osint.detection.detection_input import COVERAGE_COMPLETE, DetectionInput, DetectionUnit
from osint.detection.regex_matching import match_plan
from osint.detection.rule_evaluator import plan_scan
from osint.detection.rule_models import DetectionRule
from osint.detection.validators import ValidatorRegistry, validate_results

RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "common"


def load_rule(rule_id: str) -> DetectionRule:
    data = json.loads((RULES_DIR / f"{rule_id.split('.', 1)[0]}.json").read_text(encoding="utf-8"))
    return DetectionRule.from_dict(next(rule for rule in data["rules"] if rule["rule_id"] == rule_id))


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
    rule = load_rule(rule_id)
    plan = plan_scan(make_input(*texts), [rule])
    results = validate_results(match_plan(plan, [rule]), [rule], registry or default_registry())
    return [m.match.value for r in results for m in r.matches]


# ---------------------------------------------------------------- mật khẩu tiếng Việt (G01, G08)

@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Mật khẩu: Abc@12345", ["Abc@12345"]),
        ("Mật khẩu: Abc@12345 (nhãn tiếng Việt)", ["Abc@12345"]),
        ("mat khau = Zx9!qwerty", ["Zx9!qwerty"]),
        ("MẬT KHẨU：Secret99x", ["Secret99x"]),
        ("Mật khẩu (admin): Pa55w0rd!", ["Pa55w0rd!"]),
        ('Mật mã: "Tr0ub4dor&3"', ["Tr0ub4dor&3"]),
        ("Mật khẩu: ********", []),
        ("Mật khẩu: YOUR_PASSWORD_HERE", []),
        ("Mật khẩu: ${DB_PASS}", []),
        ("Mật khẩu: abc", []),
        ("Quên mật khẩu? Nhấn vào đây", []),
        ("Mật khẩu của bạn phải dài", []),
    ],
)
def test_vi_password_labeled(text: str, expected: list[str]) -> None:
    assert kept("credentials_secrets.vi_password_labeled", text) == expected


def test_vi_password_without_validators_keeps_placeholders() -> None:
    assert kept("credentials_secrets.vi_password_labeled", "Mật khẩu: ********", registry=ValidatorRegistry()) == ["********"]


# ---------------------------------------------------------------- JWT / Bearer (G02)

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlZmFrZQ"


def test_jwt_matches_whole_token() -> None:
    assert kept("credentials_secrets.jwt", f"Token: {JWT}") == [JWT]
    assert kept("credentials_secrets.jwt", f"Authorization: Bearer {JWT}") == [JWT]


@pytest.mark.parametrize("text", ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0", "abc.def.ghi", "eyJhbGciOiJIUzI1NiJ9"])
def test_jwt_rejects_incomplete_tokens(text: str) -> None:
    assert kept("credentials_secrets.jwt", text) == []


def test_bearer_token_value_only() -> None:
    assert kept("credentials_secrets.bearer_token", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345") == ["abcdefghijklmnopqrstuvwxyz012345"]
    assert kept("credentials_secrets.bearer_token", "Bearer token") == []
    assert kept("credentials_secrets.bearer_token", "Bearer YOUR_TOKEN") == []


# ---------------------------------------------------------------- mã số thuế (G04) và số điện thoại (D06)

def test_tax_id_labeled_g04() -> None:
    assert kept("national_id.tax_id_labeled", "Mã số thuế: 0312345678") == ["0312345678"]
    assert kept("national_id.tax_id_labeled", "MST 0312345678-001") == ["0312345678-001"]
    assert kept("national_id.tax_id_labeled", "Tax ID: 0101234567") == ["0101234567"]
    assert kept("national_id.tax_id_labeled", "Số điện thoại: 0312345678") == []
    assert kept("national_id.tax_id_labeled", "Mã số thuế: 031234567") == []


def test_g04_is_no_longer_reported_as_mobile_but_a_real_phone_still_is() -> None:
    assert kept("phone_number.mobile_vn", "Mã số thuế: 0312345678") == []
    assert kept("phone_number.mobile_vn", "MST: 0312345678") == []
    assert kept("phone_number.mobile_vn", "Số điện thoại: 0312345678") == ["0312345678"]


@pytest.mark.parametrize("label", ["Mã vận đơn: ", "MÃ VẬN ĐƠN: ", "Tracking: ", "Mã đơn hàng: ", "Số hóa đơn: ", "Mã giao dịch: "])
def test_d06_shipping_code_is_not_a_phone(label: str) -> None:
    assert kept("phone_number.mobile_vn", f"{label}0912345678") == []


@pytest.mark.parametrize("label", ["Hotline: ", "Liên hệ ", "Điện thoại: ", "SĐT: "])
def test_real_phone_after_phone_label_is_kept(label: str) -> None:
    assert kept("phone_number.mobile_vn", f"{label}0912345678") == ["0912345678"]


def test_label_far_from_the_value_does_not_drop_it() -> None:
    assert kept("phone_number.mobile_vn", "Mã vận đơn đã gửi cho khách, vui lòng gọi 0912345678") == ["0912345678"]


def test_landline_context_validator() -> None:
    assert kept("phone_number.landline_vn", "Mã vận đơn: 02838123456") == []
    assert kept("phone_number.landline_vn", "Văn phòng: 02838123456") == ["02838123456"]


def test_context_validator_only_applies_to_the_same_line() -> None:
    assert kept("phone_number.mobile_vn", "Mã vận đơn:\n0912345678") == ["0912345678"]


# ---------------------------------------------------------------- phiên bản và IP (D08)

def test_d08_version_number_is_not_an_ip() -> None:
    assert kept("ip_address.ipv4", "Phiên bản phần mềm 2.10.4.1") == []
    assert kept("ip_address.ipv4", "Version 2.10.4.1") == []
    assert kept("ip_address.ipv4", "firmware: 1.2.3.4") == []


def test_real_ip_is_kept() -> None:
    assert kept("ip_address.ipv4", "Máy chủ: 10.0.0.5") == ["10.0.0.5"]
    assert kept("ip_address.ipv4", "Phiên bản mới nhất đã cài trên máy chủ nội bộ có địa chỉ 10.0.0.5") == ["10.0.0.5"]


def test_netmask_is_still_dropped() -> None:
    assert kept("ip_address.ipv4", "mask 255.255.255.0") == []


def test_known_tradeoff_ip_right_after_version_label_is_dropped() -> None:
    assert kept("ip_address.ipv4", "version 10.0.0.5") == []


# ---------------------------------------------------------------- tài khoản ngân hàng (G03) và thẻ

def test_bank_account_labeled_g03() -> None:
    assert kept("personal_information.bank_account_labeled", "Số tài khoản: 0123456789012 - Ngân hàng ABC") == ["0123456789012"]
    assert kept("personal_information.bank_account_labeled", "STK 0123456789") == ["0123456789"]
    assert kept("personal_information.bank_account_labeled", "Account number: 12345678901") == ["12345678901"]
    assert kept("personal_information.bank_account_labeled", "Số tài khoản: 1234567") == []
    assert kept("personal_information.bank_account_labeled", "Tài khoản: 0123456789012") == []


CARD = "4111 1111 1111 1111"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"Số thẻ: {CARD}", [CARD]),
        (f"Credit card {CARD}", [CARD]),
        (f"VISA 4111111111111111", ["4111111111111111"]),
        (f"Thẻ tín dụng: {CARD} hết hạn 12/30", [CARD]),
        (f"Mã: {CARD}", []),  # Luhn đúng nhưng không có từ khóa về thẻ
        (f"Số thẻ: 4111 1111 1111 1112", []),  # có từ khóa nhưng Luhn sai
        ("Số thẻ: 411111111111", []),  # 12 chữ số
    ],
)
def test_payment_card_needs_luhn_and_keyword(text: str, expected: list[str]) -> None:
    assert kept("personal_information.payment_card_number", text) == expected


# ---------------------------------------------------------------- hiệu năng và registry

@pytest.mark.parametrize(
    "rule_id",
    [
        "credentials_secrets.vi_password_labeled",
        "credentials_secrets.jwt",
        "credentials_secrets.bearer_token",
        "national_id.tax_id_labeled",
        "personal_information.bank_account_labeled",
        "personal_information.payment_card_number",
    ],
)
def test_new_rules_are_fast_on_adversarial_text(rule_id: str) -> None:
    texts = [
        "mật khẩu" + " " * 100_000,
        "mật khẩu (" * 20_000,
        "Bearer " + "a" * 100_000,
        "MST " + "1" * 100_000,
        "4 " * 100_000,
        "4-" * 100_000,
        "eyJ" + "a" * 50_000 + "." + "eyJ" * 30_000,
        "số tài khoản " * 10_000,
        "STK" + " " * 100_000,
    ]
    for text in texts:
        start = time.perf_counter()
        kept(rule_id, text)
        assert time.perf_counter() - start < 2.0


def test_all_rule_validators_are_known_to_the_default_registry() -> None:
    registry = default_registry()
    for path in RULES_DIR.glob("*.json"):
        for rule in json.loads(path.read_text(encoding="utf-8"))["rules"]:
            for ref in rule["validators"]:
                assert registry.get(ref["name"]) is not None, (rule["rule_id"], ref["name"])


def test_new_rules_are_sensitive_and_enabled() -> None:
    for rule_id in (
        "credentials_secrets.vi_password_labeled", "credentials_secrets.jwt", "credentials_secrets.bearer_token",
        "national_id.tax_id_labeled", "personal_information.bank_account_labeled", "personal_information.payment_card_number",
    ):
        rule = load_rule(rule_id)
        assert rule.enabled is True and rule.evidence.sensitive_value is True and rule.origin == "common"
