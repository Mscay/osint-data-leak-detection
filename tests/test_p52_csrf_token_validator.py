"""P52 (v4): mã chống giả mạo yêu cầu (CSRF) của Liferay không phải credential; khóa thật gần đó vẫn được báo."""

from __future__ import annotations

from tests.test_p21d_rules_v2 import kept, load_rule

RULE = "credentials_secrets.generic_assignment"


def test_liferay_auth_token_is_not_reported() -> None:
    assert kept(RULE, "var Liferay = {}; Liferay.authToken = 'Qk3xZ9aB'; Liferay.currentURL = '\\x2f';") == []


def test_liferay_auth_token_double_quotes_and_no_spaces() -> None:
    assert kept(RULE, 'Liferay.authToken="Qk3xZ9aB";') == []


def test_real_secret_after_csrf_word_is_kept() -> None:
    assert kept(RULE, "csrf ready; api_key: Abc12345XYZ") == ["Abc12345XYZ"]
    assert kept(RULE, "csrf; password: Adm1nBackup#2024") == ["Adm1nBackup#2024"]


def test_real_secret_after_liferay_label_elsewhere_is_kept() -> None:
    assert kept(RULE, "Liferay.authToken = 'Qk3xZ9aB'; password: Adm1nBackup#2024") == ["Adm1nBackup#2024"]


def test_ordinary_auth_token_assignment_is_still_reported() -> None:
    assert kept(RULE, "auth_token = 'FKAPI_9f8e7d6c5b4a3921e0d1'") == ["FKAPI_9f8e7d6c5b4a3921e0d1"]
    assert kept(RULE, "api_key: Abc12345XYZ") == ["Abc12345XYZ"]


def test_rule_version_bumped_and_validators_known() -> None:
    rule = load_rule(RULE)
    assert rule.rule_version == 5
    assert [v.name for v in rule.validators] == ["not_placeholder_value", "not_near_keywords"]
