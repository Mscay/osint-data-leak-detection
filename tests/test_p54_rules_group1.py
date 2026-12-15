"""P54 (nhóm 1): nhãn tiếng Việt, tên biến viết tắt, khóa mới, đường dẫn quản trị, mồi nhử, %2f."""

from __future__ import annotations

import pytest

from osint.detection.builtin_validators import not_documentation_ip, not_filler_token
from tests.test_p21d_rules_v2 import kept, load_rule

GENERIC = "credentials_secrets.generic_assignment"
VI_PASS = "credentials_secrets.vi_password_labeled"
LABELED = "personal_information.labeled_field"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("pass=Abc12345!", ["Abc12345!"]),
        ("DB_PASS = 'Xk29fj3Lq'", ["Xk29fj3Lq"]),
        ('SECRET_KEY = "k9f3Zq81xPw"', ["k9f3Zq81xPw"]),
        ('{"secret_key": "abcdef123456"}', ["abcdef123456"]),
        ('"password": "Adm1nBackup#2024"', ["Adm1nBackup#2024"]),
        ("client_secret: s3cr3tValue99", ["s3cr3tValue99"]),
    ],
)
def test_generic_assignment_new_names(text: str, expected: list[str]) -> None:
    assert kept(GENERIC, text) == expected


def test_generic_assignment_keeps_placeholders_out() -> None:
    assert kept(GENERIC, "pass=******** ", "DB_PASS=${DB_PASS}") == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Mật khẩu quản trị hệ thống: Qt@2024xyz", ["Qt@2024xyz"]),
        ("Mật khẩu wifi: Cong12345", ["Cong12345"]),
        ("Mật khẩu email = Mail#9988aa", ["Mail#9988aa"]),
        ("Mật khẩu: Basic12345", ["Basic12345"]),
    ],
)
def test_vi_password_with_qualifier(text: str, expected: list[str]) -> None:
    assert kept(VI_PASS, text) == expected


def test_vi_password_qualifier_is_limited_to_four_words() -> None:
    assert kept(VI_PASS, "Mật khẩu của hệ thống quản lý nội bộ cơ quan: Abcdef123") == []


def test_labeled_field_with_qualifier() -> None:
    assert kept(LABELED, "Họ tên người nộp: Nguyễn Văn An") == ["Nguyễn Văn An"]
    assert kept(LABELED, "Họ và tên: Lê Thị B") == ["Lê Thị B"]


@pytest.mark.parametrize(
    ("rule", "text", "count"),
    [
        ("credentials_secrets.google_api_key", "key=AIzaSyA-1234567890abcdefghijklmnopqrstu", 1),
        ("credentials_secrets.google_api_key", "AIzaSyC-" + "a" * 31, 0),
        ("credentials_secrets.slack_token", "xoxb-1234567890-0987654321-abcdefGHIJKL", 1),
        ("credentials_secrets.slack_token", "xoxb-" + "0" * 20, 0),
        ("credentials_secrets.stripe_live_key", "sk_live_4eC39HqLyjWDarjtT1zdp7dc", 1),
        ("credentials_secrets.stripe_live_key", "sk_live_" + "x" * 24, 0),
        ("credentials_secrets.github_token", "ghp_" + "x" * 36, 0),
        ("credentials_secrets.github_token", "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5", 1),
        ("national_id.passport_labeled", "Hộ chiếu số: B1234567", 1),
        ("national_id.passport_labeled", "Hộ chiếu: b1234567", 0),
    ],
)
def test_new_secret_and_passport_rules(rule: str, text: str, count: int) -> None:
    assert len(kept(rule, text)) == count


@pytest.mark.parametrize(
    ("path", "expect"),
    [
        ("/tc13/admin/dashboard.html", True),
        ("/tc13/phpmyadmin/", True),
        ("/admin/", True),
        ("/Admin/SSORoute.aspx", False),
        ("/admin/login.aspx", False),
        ("/quan-tri/dang-nhap", False),
        ("/administrators-list", False),
        ("/a/b/c/d/admin/", False),
    ],
)
def test_admin_route_any_depth_without_login_pages(path: str, expect: bool) -> None:
    import re

    pattern = re.compile(load_rule("internal_path.url_admin_debug_route").matcher.value, re.IGNORECASE)
    assert bool(pattern.search(path)) is expect


def test_documentation_ip_and_filler_validators() -> None:
    assert not_documentation_ip("192.0.2.15", {}) is False
    assert not_documentation_ip("198.51.100.7", {}) is False
    assert not_documentation_ip("203.0.113.9", {}) is False
    assert not_documentation_ip("10.82.14.99", {}) is True
    assert not_filler_token("ghp_" + "x" * 36, {}) is False
    assert not_filler_token("xoxb-" + "0" * 20, {}) is False
    assert not_filler_token("sk_live_4eC39HqLyjWDarjtT1zdp7dc", {}) is True


def test_ipv4_documentation_range_is_dropped_but_internal_is_kept() -> None:
    assert kept("ip_address.ipv4", "server 192.0.2.15 và 10.82.14.99") == ["10.82.14.99"]


@pytest.mark.parametrize("label", ["Số biên nhận", "Mã hồ sơ", "Mã tra cứu", "Receipt no"])
def test_receipt_numbers_are_not_phone_numbers(label: str) -> None:
    assert kept("phone_number.mobile_vn", f"{label}: 0912345678") == []
    assert kept("phone_number.mobile_vn", "Liên hệ: 0912345678") == ["0912345678"]


def test_domain_after_percent_encoded_slash() -> None:
    text = "https%3a%2f%2ftinha.gov.vn%2fdang-nhap"
    assert kept("domain_subdomain.fqdn_vn_public_sector", text) == ["tinha.gov.vn"]
    assert kept("domain_subdomain.fqdn_vn_public_sector", "Trang tinha.gov.vn chính thức") == ["tinha.gov.vn"]
