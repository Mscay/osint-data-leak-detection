"""P21 – kiểm thử bộ Common Rule đợt 1 và 2 (17 Category).

Chỉ dùng dữ liệu trong repo; không mạng, không ghi file.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import unicodedata
from pathlib import Path
from typing import Any

import pytest

from osint.detection.rule_models import RuleSet

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules" / "common"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "rules"

P1_CATEGORIES = [
    "email_address",
    "phone_number",
    "national_id",
    "ip_address",
    "personal_information",
    "credentials_secrets",
    "configuration_file",
    "backup_file",
    "database_dump",
    "log_file",
    "git_metadata",
    "private_key_file",
]
P2_CATEGORIES = [
    "domain_subdomain",
    "internal_path",
    "hostname",
    "network_infrastructure",
    "archive_file",
]

ALL_CATEGORIES = P1_CATEGORIES + P2_CATEGORIES

EXPECTED_RULE_COUNT = 47
TIME_LIMIT_SECONDS = 2.0

SENSITIVE_CATEGORIES = {"credentials_secrets", "national_id"}
SENSITIVE_EXTRA_RULES = {
    "personal_information.labeled_field",
    "network_infrastructure.device_config_line",
    "personal_information.bank_account_labeled",
    "personal_information.payment_card_number",
}
DISABLED_RULES = {"national_id.cccd_unlabeled"}
EXPECTED_RULE_VERSIONS = {
    "personal_information.document_author_metadata": 3,
    "personal_information.labeled_field": 3,
    "credentials_secrets.generic_assignment": 5,
    "credentials_secrets.vi_password_labeled": 2,
    "credentials_secrets.github_token": 2,
    "internal_path.url_admin_debug_route": 2,
    "domain_subdomain.fqdn_vn_public_sector": 2,
    "domain_subdomain.service_labeled_subdomain": 2,
    "credentials_secrets.aws_access_key_id": 2,
    "email_address.address_standard": 2,
    "phone_number.mobile_vn": 4,
    "phone_number.landline_vn": 4,
    "ip_address.ipv4": 4,
    "private_key_file.known_key_name": 2,
}
PHONE_CONTEXT_VALIDATOR = {
    "name": "not_near_keywords",
    "params": {"keywords": ["vận đơn", "mã đơn", "tracking", "mã số thuế", "mst", "tax id", "tax code", "số hóa đơn", "mã giao dịch", "order id", "invoice no", "biên nhận", "số biên nhận", "mã biên nhận", "mã hồ sơ", "số hồ sơ", "mã tra cứu", "mã số biên nhận", "receipt no", "receipt number"], "side": "before", "distance": 12},
}
FILLER_VALIDATOR = {"name": "not_filler_token", "params": {}}
# Rule v2 (P21d) và v3 (P21e): validator dựng sẵn (osint.detection.builtin_validators); Rule khác không khai báo validator.
EXPECTED_VALIDATORS = {
    "credentials_secrets.generic_assignment": [
        {"name": "not_placeholder_value", "params": {}},
        {"name": "not_near_keywords", "params": {"keywords": ["liferay.authtoken"], "side": "before", "distance": 8}},
    ],
    "credentials_secrets.aws_access_key_id": [{"name": "not_documented_example", "params": {"suffixes": ["EXAMPLE"]}}],
    "email_address.address_standard": [{"name": "not_reserved_email_domain", "params": {}}],
    "ip_address.ipv4": [
        {"name": "not_netmask", "params": {}},
        {"name": "not_near_keywords", "params": {"keywords": ["phiên bản", "version", "firmware"], "side": "before", "distance": 12}},
        {"name": "not_documentation_ip", "params": {}},
    ],
    "credentials_secrets.vi_password_labeled": [{"name": "not_placeholder_value", "params": {}}],
    "credentials_secrets.github_token": [FILLER_VALIDATOR],
    "credentials_secrets.google_api_key": [FILLER_VALIDATOR],
    "credentials_secrets.slack_token": [FILLER_VALIDATOR],
    "credentials_secrets.stripe_live_key": [FILLER_VALIDATOR],
    "credentials_secrets.bearer_token": [{"name": "not_placeholder_value", "params": {}}],
    "phone_number.mobile_vn": [PHONE_CONTEXT_VALIDATOR],
    "phone_number.landline_vn": [PHONE_CONTEXT_VALIDATOR],
    "personal_information.payment_card_number": [
        {"name": "luhn_valid", "params": {}},
        {"name": "near_keywords", "params": {"keywords": ["số thẻ", "thẻ tín dụng", "thẻ ghi nợ", "thẻ ngân hàng", "thẻ atm", "thẻ visa", "card number", "card no", "credit card", "debit card", "visa", "mastercard", "master card", "cc number"], "side": "before", "distance": 20}},
    ],
    "personal_information.document_author_metadata": [{"name": "not_software_name", "params": {}}],
}

FIXTURE_SHA256 = {
    "archive_file": "e48e7c0d225365491645270ef700317f145094c6ee5e26ce6a5aabfdec19b821",
    "backup_file": "319e7b0bcc9d90b108daa430b930c4ba16fe2ae90f28f48a7ce82ed1c591a33c",
    "configuration_file": "b320582dcb4b68e0e1b42429ddfd0e5c4da732a4c7aeedb82c4257e625c5af14",
    "credentials_secrets": "5d5d34849de1880c066a8937217c8e0005065ea5712796855d1e0e4ab3677435",
    "database_dump": "4a0de1923135c770d3eb584f62ef0bee6bb0079e6f2325bc16a71341352261b0",
    "domain_subdomain": "8e7b2ab1314d07493707ec23c6bd11568d693915bae2d0628d63686d519dad98",
    "email_address": "6ac55cc6cbd0ad1db5bf3200960cd358cd9d2b10230d474abe80a7bcf85a0a8d",
    "git_metadata": "d79615a88dbe8d495e3fd94309d17977e419ea130daa57d9733ad8d632b1ac81",
    "hostname": "8327f5c6df71ac8055fdfdcd6efbe7faa4f44cbea075fced1f2a5e5fc20b7a83",
    "internal_path": "9f26b20ec8f3b1a9568556cef301360dc267373d17446cd631644f8d98ea5831",
    "ip_address": "e0d6aa5106937a2ad482c6515c6e60b4c102e3d348d81d941e217cf3b1a63d4c",
    "log_file": "d429029d3bbf77d84c2adc2b6a24169553c0ee388ae1b646813b0b6396bbc0f2",
    "national_id": "3e942dc4d301a7b6978584a618147f1efa305ae8d5ba31e4f4ed8d6d9ab316b5",
    "network_infrastructure": "731ae35ec904b1f7fa76ceab93cd8e85b32b6c410a31c2a9ceedf18d19d2ff9c",
    "personal_information": "a6a1ce98f6ae48587a024cc389c1dcaec3b78ad62056cc3a7d7db6dfb8f75c4a",
    "phone_number": "745f3c6de490062fb70fbd62698756df29ca2ddf18fb607c8e5fe44779422a76",
    "private_key_file": "8178fe7313b69e34874a3ae9c49698253530b5846f8a75d684989e02f2fe5681",
}

N = 100_000
ADVERSARIAL = {
    "digits": "1" * N,
    "dots_digits": "1." * (N // 2),
    "alnum_at": "a" * N + "@",
    "hyphen_dom": "a@" + "a-" * (N // 2),
    "dot_dom": "a@" + "a." * (N // 2),
    "at_repeat": "a@" * (N // 2),
    "spaces": " " * N,
    "label_spaces": "mật khẩu" + " " * N,
    "pw_long": "password=" + "x" * N,
    "pw_repeat": "password=" * (N // 9),
    "colon_hex": "1:" * (N // 2),
    "hex_groups": "ffff:" * (N // 5),
    "plus_scheme": "a" + "+" * (N // 2) + "://",
    "scheme_repeat": "a://b:" * (N // 6),
    "begin_pem": "-----BEGIN " + "A" * N,
    "ho_ten": "Họ và tên" + " " * N + ":",
    "ho_ten_rep": "họ tên " * (N // 7),
    "phone_sep": "0 9 " * (N // 3),
    "phone_paren": "(0" * (N // 2),
    "zeros": "0" * N,
    "plus84": "+84" * (N // 3),
    "cccd_label": "CCCD " + "x" * N,
    "cccd_rep": "CCCD1 " * (N // 6),
    "slash": "/" * N,
    "dotgit": "/.git" * (N // 5),
    "tilde": "~" * N,
    "bak_rep": ".bak" * (N // 4),
    "log_rep": ".log.1" * (N // 6),
    "id_": "id_rsa" * (N // 6),
    "dots_name": "." * N,
    "env": ".env" * (N // 4),
}


ADVERSARIAL_BATCH2 = {
    "alnum": "a" * N,
    "alnum_dot": "a." * (N // 2),
    "hyphen_dot": "a-" * (N // 2),
    "label_dots": "ab.cd" * (N // 5),
    "gov_repeat": "a.gov.vn" * (N // 8),
    "gov_nodot": "a" * N + ".gov.vn",
    "gov_hyphen": "a-" * (N // 2) + ".gov.vn",
    "dev_repeat": "dev." * (N // 4),
    "dev_long": "dev." + "a." * (N // 2),
    "dev_hyphen": "dev." + "a-" * (N // 2),
    "drive_repeat": "C:\\" * (N // 3),
    "drive_long": "C:\\" + "a" * N,
    "drive_segments": "C:\\" + "a\\" * (N // 2),
    "drive_spaces": "C:\\" + "a " * (N // 2),
    "unc_repeat": "\\\\" * (N // 2),
    "unc_long": "\\\\" + "a" * N,
    "unc_segments": "\\\\s\\" + "a\\" * (N // 2),
    "unc_dots": "\\\\" + "a." * (N // 2),
    "slash_home": "/home/" * (N // 6),
    "home_segments": "/home/" + "a/" * (N // 2),
    "etc_long": "/etc/" + "a" * N,
    "var_www": "/var/www/" * (N // 9),
    "admin_repeat": "/admin" * (N // 6),
    "segments": "/a" * (N // 2),
    "dev_segments": "/dev" * (N // 4),
    "dev_slash": "dev/" * (N // 4),
    "local_repeat": ".local" * (N // 6),
    "local_labels": "a." * (N // 2) + "local",
    "local_hyphen": "a-" * (N // 2) + ".local",
    "hostname_spaces": "hostname" + " " * N,
    "hostname_repeat": "hostname: " * (N // 10),
    "hostname_value": "hostname:" + "a" * N,
    "computer_name": "computer name" * (N // 13),
    "ip_dots": "1.1.1." * (N // 6),
    "ip_repeat": "1.1.1.1" * (N // 7),
    "ip_slash": "1.1.1.1/" * (N // 8),
    "ip_colon": "1.1.1.1:" * (N // 8),
    "ip_port_digits": "1.1.1.1:" + "9" * N,
    "gateway_repeat": "gateway:" * (N // 8),
    "gateway_spaces": "gateway" + " " * N,
    "dns_repeat": "dns " * (N // 4),
    "interface_repeat": "interface " * (N // 10),
    "interface_spaces": "\n" + " " * N + "interface",
    "ip_route_repeat": "ip route " * (N // 9),
    "acl_repeat": "access-list 1 " * (N // 14),
    "snmp_long": "snmp-server community " + "a" * N,
    "newlines": "\n" * N,
    "interface_lines": "interface GigabitEthernet\n" * (N // 26),
    "zip_repeat": ".zip" * (N // 4),
    "zip_long": "a" * N + ".zip",
    "www_dots": "www" + "." * N,
    "www_separators": "www" + "-a" * (N // 2) + ".zip",
    "www_labels": "www" + ".a" * (N // 2),
    "src_repeat": "src.a" * (N // 5),
}
ADVERSARIAL.update(ADVERSARIAL_BATCH2)


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _raw_rule_sets() -> dict[str, dict[str, Any]]:
    return {path.stem: _load_json(path) for path in sorted(RULES_DIR.glob("*.json"))}


def _raw_rules() -> list[dict[str, Any]]:
    return [rule for data in _raw_rule_sets().values() for rule in data["rules"]]


def _raw_fixtures() -> dict[str, dict[str, Any]]:
    return {path.stem: _load_json(path) for path in sorted(FIXTURES_DIR.glob("*.json"))}


RAW_RULES = _raw_rules()
RULES_BY_ID = {rule["rule_id"]: rule for rule in RAW_RULES}
RULE_IDS = [rule["rule_id"] for rule in RAW_RULES]
FIXTURES = _raw_fixtures()


def _compile(rule: dict[str, Any]) -> re.Pattern[str]:
    flags = 0 if rule["matcher"]["case_sensitive"] else re.IGNORECASE
    return re.compile(rule["matcher"]["value"], flags)


def _sample_params(kind: str) -> list[Any]:
    params = []
    for rule_id in RULE_IDS:
        samples = FIXTURES.get(rule_id.split(".", 1)[0], {}).get(rule_id, {}).get(kind, [])
        for index, sample in enumerate(samples):
            params.append(pytest.param(rule_id, sample, id=f"{rule_id}#{index}"))
    return params


def test_t01_rules_dir_has_exactly_all_category_files() -> None:
    names = sorted(path.name for path in RULES_DIR.iterdir())
    assert names == sorted(f"{category}.json" for category in ALL_CATEGORIES)


@pytest.mark.parametrize("category_id", ALL_CATEGORIES)
def test_t02_rule_set_loads_with_p20(category_id: str) -> None:
    data = _load_json(RULES_DIR / f"{category_id}.json")
    rule_set = RuleSet.from_dict(data)
    assert len(rule_set.rules) == len(data["rules"])


@pytest.mark.parametrize("category_id", ALL_CATEGORIES)
def test_t03_rule_set_id_and_category_match_file(category_id: str) -> None:
    data = _load_json(RULES_DIR / f"{category_id}.json")
    assert data["rule_set_id"] == f"common_{category_id}"
    assert all(rule["category_id"] == category_id for rule in data["rules"])


def test_t04_rule_ids_unique_and_counted() -> None:
    assert len(RULE_IDS) == len(set(RULE_IDS))
    assert len(RULE_IDS) == EXPECTED_RULE_COUNT


@pytest.mark.parametrize("category_id", ALL_CATEGORIES)
def test_t04_category_has_at_least_one_rule(category_id: str) -> None:
    assert len(_raw_rule_sets()[category_id]["rules"]) >= 1


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_t05_common_rule_invariants(rule_id: str) -> None:
    rule = RULES_BY_ID[rule_id]
    assert rule["origin"] == "common"
    assert rule["applicability"]["targets"] == []
    assert rule["validators"] == EXPECTED_VALIDATORS.get(rule_id, [])
    assert rule["rule_version"] == EXPECTED_RULE_VERSIONS.get(rule_id, 1)
    assert rule["false_positive_notes"]
    assert rule["matcher"]["type"] == "regex"


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_t06_sensitive_value_flag(rule_id: str) -> None:
    rule = RULES_BY_ID[rule_id]
    expected = rule["category_id"] in SENSITIVE_CATEGORIES or rule_id in SENSITIVE_EXTRA_RULES
    assert rule["evidence"]["sensitive_value"] is expected


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_t07_enabled_flag(rule_id: str) -> None:
    assert RULES_BY_ID[rule_id]["enabled"] is (rule_id not in DISABLED_RULES)


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_t08_rule_category_is_known(rule_id: str) -> None:
    assert RULES_BY_ID[rule_id]["category_id"] in ALL_CATEGORIES


@pytest.mark.parametrize("category_id", ALL_CATEGORIES)
def test_t09_fixture_keys_match_rule_ids(category_id: str) -> None:
    rule_ids = {rule["rule_id"] for rule in _raw_rule_sets()[category_id]["rules"]}
    assert set(FIXTURES[category_id]) == rule_ids


def test_t09_no_extra_fixture_files() -> None:
    assert sorted(FIXTURES) == sorted(ALL_CATEGORIES)


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_t09_fixture_has_min_three_samples(rule_id: str) -> None:
    entry = FIXTURES[rule_id.split(".", 1)[0]][rule_id]
    assert len(entry["should_match"]) >= 3
    assert len(entry["should_not_match"]) >= 3


@pytest.mark.parametrize(("rule_id", "sample"), _sample_params("should_match"))
def test_t10_should_match(rule_id: str, sample: str) -> None:
    assert _compile(RULES_BY_ID[rule_id]).search(sample) is not None


@pytest.mark.parametrize(("rule_id", "sample"), _sample_params("should_not_match"))
def test_t10_should_not_match(rule_id: str, sample: str) -> None:
    assert _compile(RULES_BY_ID[rule_id]).search(sample) is None


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_t11_adversarial_inputs_are_fast(rule_id: str) -> None:
    pattern = _compile(RULES_BY_ID[rule_id])
    for name, text in ADVERSARIAL.items():
        start = time.perf_counter()
        pattern.search(text)
        elapsed = time.perf_counter() - start
        assert elapsed < TIME_LIMIT_SECONDS, f"{rule_id} took {elapsed:.2f}s on {name!r}"


def test_t12_email_regression() -> None:
    pattern = _compile(RULES_BY_ID["email_address.address_standard"])
    for text in ("1." * 50000, "a@" + "a-" * 50000):
        start = time.perf_counter()
        pattern.search(text)
        assert time.perf_counter() - start < TIME_LIMIT_SECONDS
    assert pattern.search("user@example.com") is not None


def test_t13_vietnamese_labeled_field_nfc() -> None:
    text = unicodedata.normalize("NFC", "Họ và tên: Nguyễn Văn A")
    assert _compile(RULES_BY_ID["personal_information.labeled_field"]).search(text)


def test_t13_vietnamese_cccd_label_nfc() -> None:
    text = unicodedata.normalize("NFC", "Số định danh cá nhân: 001099000001")
    assert _compile(RULES_BY_ID["national_id.cccd_cmnd_labeled"]).search(text)


@pytest.mark.parametrize("category_id", ALL_CATEGORIES)
def test_t14_fixture_checksum(category_id: str) -> None:
    content = (FIXTURES_DIR / f"{category_id}.json").read_bytes().replace(b"\r\n", b"\n")
    actual = hashlib.sha256(content).hexdigest()
    assert actual == FIXTURE_SHA256[category_id], (
        f"Fixture {category_id}.json đã thay đổi. Mọi thay đổi fixture phải được review "
        "để bảo đảm không dùng dữ liệu thật, rồi mới cập nhật hằng số FIXTURE_SHA256."
    )


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_t15_no_severity_key(rule_id: str) -> None:
    assert '"severity"' not in json.dumps(RULES_BY_ID[rule_id])


# --- Đợt 2 -----------------------------------------------------------------

FILESYSTEM_RULES = [
    "internal_path.fs_windows_drive",
    "internal_path.fs_windows_unc",
    "internal_path.fs_unix_system_dirs",
]
URL_PATH_RULES = [
    "internal_path.url_admin_debug_route",
    "internal_path.url_internal_env_segment",
]


@pytest.mark.parametrize("rule_id", FILESYSTEM_RULES)
def test_t16_filesystem_path_rule_scope(rule_id: str) -> None:
    rule = RULES_BY_ID[rule_id]
    assert rule["evidence_type"] == "filesystem_path"
    assert {item["target"] for item in rule["scope"]} == {"content"}
    assert all(item["component"] is None for item in rule["scope"])


@pytest.mark.parametrize("rule_id", URL_PATH_RULES)
def test_t16_url_path_rule_scope(rule_id: str) -> None:
    rule = RULES_BY_ID[rule_id]
    assert rule["evidence_type"] == "url_path"
    assert {item["target"] for item in rule["scope"]} == {"source_url", "final_url"}
    assert all(item["component"] == "path" for item in rule["scope"])


def test_t16_evidence_type_only_for_internal_path() -> None:
    for rule in RAW_RULES:
        assert (rule["evidence_type"] is not None) == (rule["category_id"] == "internal_path")


def test_t17_filesystem_and_url_path_samples_do_not_cross_match() -> None:
    for fs_id in FILESYSTEM_RULES:
        for url_id in URL_PATH_RULES:
            fs_pattern = _compile(RULES_BY_ID[fs_id])
            url_pattern = _compile(RULES_BY_ID[url_id])
            for sample in FIXTURES["internal_path"][fs_id]["should_match"]:
                assert url_pattern.search(sample) is None
            for sample in FIXTURES["internal_path"][url_id]["should_match"]:
                assert fs_pattern.search(sample) is None


def test_t18_domain_and_hostname_rules_do_not_overlap_on_fixtures() -> None:
    hostname_id = "hostname.internal_suffix_fqdn"
    domain_ids = ["domain_subdomain.fqdn_vn_public_sector"]
    for domain_id in domain_ids:
        domain_pattern = _compile(RULES_BY_ID[domain_id])
        for sample in FIXTURES["hostname"][hostname_id]["should_match"]:
            assert domain_pattern.search(sample) is None
        hostname_pattern = _compile(RULES_BY_ID[hostname_id])
        for sample in FIXTURES["domain_subdomain"][domain_id]["should_match"]:
            assert hostname_pattern.search(sample) is None


@pytest.mark.parametrize(
    "rule_id",
    [
        "domain_subdomain.fqdn_vn_public_sector",
        "domain_subdomain.service_labeled_subdomain",
        "network_infrastructure.cidr_subnet",
        "network_infrastructure.labeled_network_setting",
        "network_infrastructure.ip_port_endpoint",
        "network_infrastructure.device_config_line",
        "hostname.internal_suffix_fqdn",
        "hostname.labeled_hostname",
    ],
)
def test_t19_no_url_scope_for_content_only_rules_except_declared(rule_id: str) -> None:
    targets = {item["target"] for item in RULES_BY_ID[rule_id]["scope"]}
    if rule_id == "hostname.internal_suffix_fqdn":
        assert targets == {"content", "source_url", "final_url"}
    else:
        assert targets == {"content"}


@pytest.mark.parametrize("rule_id", ["archive_file.suffix", "archive_file.site_content_name"])
def test_t20_archive_rules_use_basename_and_local_name(rule_id: str) -> None:
    scope = RULES_BY_ID[rule_id]["scope"]
    assert {item["target"] for item in scope} == {"source_url", "final_url", "local_file_name"}
    assert all(
        item["component"] == "basename" for item in scope if item["target"] != "local_file_name"
    )
