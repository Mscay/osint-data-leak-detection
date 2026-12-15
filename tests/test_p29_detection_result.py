"""P29 – kiểm thử Detection Result."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any

import pytest

from osint.detection.detection_input import (
    COVERAGE_COMPLETE,
    COVERAGE_NOT_SCANNED,
    COVERAGE_PARTIAL,
    DetectionInput,
    DetectionUnit,
)
from osint.detection.detection_result import (
    ELLIPSIS,
    POSITION_BASIS,
    SCHEMA_VERSION,
    STATUS_ERROR,
    STATUS_INCOMPLETE,
    STATUS_MATCHED,
    STATUS_NOT_MATCHED,
    STATUS_SKIPPED,
    DetectionEvidence,
    DetectionResult,
    EvidencePolicy,
    ScanInfo,
    build_detection_results,
    build_error_result,
    mask_value,
    redact_url,
)
from osint.detection.regex_matching import STATUS_COMPLETE, MatchLimits, RawMatch, match_plan
from osint.detection.rule_models import DetectionRule
from osint.detection.rule_evaluator import ScanItem, plan_scan
from osint.detection.validators import ValidatedMatch, ValidationResult, ValidatorRegistry, validate_results

RESOURCE_ID = "123e4567-e89b-42d3-a456-426614174000"
CONTENT_HASH = "a" * 64
NOW = datetime(2026, 11, 15, 4, 0, 0, tzinfo=timezone.utc)
CONTENT_SCOPE = [{"target": "content", "unit_kinds": ["text"], "data_fields": [], "component": None}]
PATH_SCOPE = [{"target": "source_url", "component": "path"}]


def make_rule(
    rule_id: str,
    value: str = r"\d+",
    *,
    sensitive: bool = False,
    scope: list[dict[str, Any]] | None = None,
    version: int = 1,
    file_types: list[str] | None = None,
    validators: list[dict[str, Any]] | None = None,
) -> DetectionRule:
    return DetectionRule.from_dict(
        {
            "schema_version": "1.0",
            "rule_id": rule_id,
            "rule_version": version,
            "name": "Rule thử",
            "description": "Rule dùng cho kiểm thử P29.",
            "category_id": rule_id.split(".")[0],
            "evidence_type": None,
            "origin": "common",
            "scope": scope or CONTENT_SCOPE,
            "matcher": {"type": "regex", "value": value, "case_sensitive": True},
            "validators": validators or [],
            "applicability": {"targets": [], "file_types": file_types or []},
            "evidence": {"sensitive_value": sensitive},
            "confidence_hint": "low",
            "false_positive_notes": ["Chỉ dùng trong kiểm thử."],
            "enabled": True,
            "status": "active",
            "metadata": {},
        }
    )


def make_input(
    text: str = "",
    *,
    coverage: str = COVERAGE_COMPLETE,
    reasons: tuple[str, ...] = (),
    source_url: str | None = "https://example.test/a.pdf",
    final_url: str | None = None,
    content_hash: str | None = CONTENT_HASH,
    texts: list[str] | None = None,
    file_type: str | None = "pdf",
) -> DetectionInput:
    values = texts if texts is not None else [text]
    units = tuple(
        DetectionUnit(index=i, kind="text", text=t, data=None, locator=None, source_document_id=None)
        for i, t in enumerate(values)
    )
    return DetectionInput(
        resource_id=RESOURCE_ID,
        source_url=source_url,
        final_url=final_url if final_url is not None else source_url,
        base_url=source_url,
        local_file_name="a.pdf",
        file_type=file_type,
        mime_type="application/pdf",
        content_hash=content_hash,
        coverage=coverage,
        reasons=reasons,
        units=units,
        metadata=MappingProxyType({"http": MappingProxyType({}), "document": MappingProxyType({}), "normalized": MappingProxyType({})}),
    )


def counter_ids() -> Any:
    state = {"n": 0}

    def make() -> str:
        state["n"] += 1
        return f"id-{state['n']}"

    return make


def run(
    rules: list[DetectionRule],
    di: DetectionInput,
    *,
    limits: MatchLimits | None = None,
    policy: EvidencePolicy | None = None,
    content_ids: dict[int, str] | None = None,
) -> tuple[DetectionResult, ...]:
    plan = plan_scan(di, rules)
    validation = validate_results(match_plan(plan, rules, limits or MatchLimits()), rules, ValidatorRegistry())
    kwargs: dict[str, Any] = {"clock": lambda: NOW, "id_factory": counter_ids(), "content_ids": content_ids}
    if policy is not None:
        kwargs["policy"] = policy
    return build_detection_results(di, plan, validation, rules, **kwargs)


def one(rules: list[DetectionRule], di: DetectionInput, **kwargs: Any) -> DetectionResult:
    results = run(rules, di, **kwargs)
    assert len(results) == 1
    return results[0]


# ------------------------------------------------------------------ mask_value


@pytest.mark.parametrize(
    ("value", "credential", "expected"),
    [
        ("np.test@gmail.com", False, "np*****@gmail.com"),
        ("a@gmail.com", False, "*@gmail.com"),
        ("ab@gmail.com", False, "a*@gmail.com"),
        ("AKIAIOSFODNN7EXAMPLE", True, "AKIA***************E"),
        ("matkhau1", False, "m******1"),
        ("matkhau1", True, "ma******"),
        ("abc123", False, "a*****"),
        ("pw", False, "p*"),
        ("x", False, "*"),
        ("079123456789", False, "07*********9"),
        ("a" * 100, False, "aaa" + "*" * 94 + "aaa"),
    ],
)
def test_mask_value_table(value: str, credential: bool, expected: str) -> None:
    assert mask_value(value, credential=credential) == expected


def test_mask_value_preserves_length_and_never_returns_original() -> None:
    for n in range(1, 60):
        for credential in (False, True):
            value = "".join(chr(97 + (i % 26)) for i in range(n))
            masked = mask_value(value, credential=credential)
            assert len(masked) == n
            assert masked != value


def test_mask_value_reveals_at_most_policy_limit() -> None:
    value = "x" * 500
    masked = mask_value(value)
    assert masked.count("x") == 6
    assert masked.count("*") == 494


def test_mask_value_credential_head_is_capped() -> None:
    masked = mask_value("ghp_abcdefghijklmnopqrstuvwxyz0123456789", credential=True)
    assert masked.startswith("ghp_")
    assert masked[4:-1] == "*" * (len(masked) - 5)


def test_mask_value_empty_and_type() -> None:
    assert mask_value("") == ""
    with pytest.raises(TypeError):
        mask_value(None)  # type: ignore[arg-type]


def test_mask_value_custom_policy() -> None:
    policy = EvidencePolicy(reveal_ratio=0.5, max_revealed=2)
    assert mask_value("abcdefghij", policy=policy) == "a********j"


def test_mask_value_non_email_with_at_sign_uses_generic_rule() -> None:
    assert mask_value("user@host") == "u*******t"


def test_policy_validation() -> None:
    invalid: list[dict[str, Any]] = [
        {"max_value_chars": 0},
        {"max_value_chars": 1001},
        {"max_value_chars": True},
        {"context_chars": -1},
        {"context_chars": 201},
        {"reveal_ratio": 0},
        {"reveal_ratio": 0.6},
        {"reveal_ratio": True},
        {"max_revealed": 0},
        {"credential_head_max": 0},
    ]
    for kwargs in invalid:
        with pytest.raises(ValueError):
            EvidencePolicy(**kwargs)
    with pytest.raises(TypeError):
        EvidencePolicy(masked_categories={"a"})  # type: ignore[arg-type]


# ------------------------------------------------------------------ redact_url


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://user:pw@example.org/a/b", "https://***@example.org/a/b"),
        ("https://example.org/a?token=abc&x=1", "https://example.org/a?token=***&x=1"),
        ("https://example.org/a?abc123", "https://example.org/a?abc123"),
        ("https://example.org/a?a=1&&b=2", "https://example.org/a?a=1&&b=2"),
        ("https://example.org/News/Detail?NewsId=123&idFile=45", "https://example.org/News/Detail?NewsId=123&idFile=45"),
        ("https://example.org/a?api_key=Z&Password=Q&sessionid=S&key=K", "https://example.org/a?api_key=***&Password=***&sessionid=***&key=***"),
        ("https://example.org/a?keyword=an&sort=1", "https://example.org/a?keyword=an&sort=1"),
        ("https://example.org/a#secret", "https://example.org/a"),
        ("https://example.org:8443/a", "https://example.org:8443/a"),
        ("https://u@[2001:db8::1]:80/x", "https://***@[2001:db8::1]:80/x"),
        ("https://example.org", "https://example.org"),
        ("/relative/path?k=v", "/relative/path?k=v"),
        ("https://a@b@example.org/", "https://***@example.org/"),
    ],
)
def test_redact_url(url: str, expected: str) -> None:
    assert redact_url(url) == expected


def test_redact_url_edge_cases() -> None:
    assert redact_url(None) is None
    assert redact_url("http://[::1") == "[unparseable_url]"
    with pytest.raises(TypeError):
        redact_url(5)  # type: ignore[arg-type]


def test_redact_url_hides_secret_values() -> None:
    redacted = redact_url("https://admin:S3cr3t@example.org/p?api_key=ZZZ999#frag") or ""
    for secret in ("admin", "S3cr3t", "ZZZ999", "frag"):
        assert secret not in redacted


# ------------------------------------------------------------------ trạng thái


def test_matched_has_evidence_and_scan() -> None:
    result = one([make_rule("phone_number.mobile")], make_input("gọi 0912345678 ngay"))
    assert result.status == STATUS_MATCHED
    assert len(result.evidence) == 1
    ev = result.evidence[0]
    assert (ev.start, ev.end) == (4, 14)
    assert ev.position_basis == POSITION_BASIS
    assert result.scan is not None and result.scan.exhaustive


def test_not_matched_only_when_scan_complete() -> None:
    result = one([make_rule("ip_address.v4")], make_input("không có gì"))
    assert result.status == STATUS_NOT_MATCHED
    assert result.evidence == ()


def test_incomplete_when_scan_truncated_or_budget() -> None:
    di = make_input(texts=["abc"] * 3)
    ticks = iter(range(0, 1000, 100))
    plan = plan_scan(di, [make_rule("ip_address.v4", r"zzz")])
    rules = [make_rule("ip_address.v4", r"zzz")]
    raw = match_plan(plan, rules, MatchLimits(time_budget_seconds=1.0), clock=lambda: float(next(ticks)))
    validation = validate_results(raw, rules, ValidatorRegistry())
    result = build_detection_results(di, plan, validation, rules, clock=lambda: NOW)[0]
    assert result.status == STATUS_INCOMPLETE
    assert result.scan is not None and result.scan.status == "time_budget"


@pytest.mark.parametrize("coverage", [COVERAGE_PARTIAL, COVERAGE_NOT_SCANNED])
def test_content_rule_incomplete_when_coverage_not_complete(coverage: str) -> None:
    di = make_input("không có gì", coverage=coverage, reasons=("processing:partial",))
    result = one([make_rule("ip_address.v4")], di)
    assert result.status == STATUS_INCOMPLETE
    assert result.scan is not None
    assert result.scan.coverage == coverage and result.scan.coverage_reasons == ("processing:partial",)
    assert result.scan.coverage_applies is True


def test_url_only_rule_not_matched_even_when_content_not_scanned() -> None:
    di = make_input("", coverage=COVERAGE_NOT_SCANNED, source_url="https://example.test/ok.html")
    result = one([make_rule("backup_file.suffix", r"\.bak$", scope=PATH_SCOPE)], di)
    assert result.status == STATUS_NOT_MATCHED
    assert result.scan is not None and result.scan.coverage_applies is False


def test_matched_with_partial_coverage_stays_matched() -> None:
    di = make_input("0912345678", coverage=COVERAGE_PARTIAL, reasons=("x",))
    result = one([make_rule("phone_number.mobile")], di)
    assert result.status == STATUS_MATCHED
    assert result.scan is not None and not result.scan.exhaustive


def test_matched_when_scan_truncated() -> None:
    di = make_input("1 2 3 4 5 6")
    result = one([make_rule("ip_address.v4")], di, limits=MatchLimits(max_matches_per_item=2))
    assert result.status == STATUS_MATCHED
    assert len(result.evidence) == 2
    assert result.scan is not None and result.scan.status == "truncated"


def test_skipped_results_follow_applicable_ones() -> None:
    rules = [make_rule("ip_address.v4"), make_rule("email_address.x", file_types=["docx"])]
    results = run(rules, make_input("1"))
    assert [r.status for r in results] == [STATUS_MATCHED, STATUS_SKIPPED]
    skipped = results[1]
    assert skipped.skip_reason == "file_type_mismatch"
    assert skipped.scan is None and skipped.evidence == ()
    assert skipped.rule.rule_id == "email_address.x"


def test_rule_without_evidence_for_validator_rejected_is_not_matched() -> None:
    di = make_input("12345")
    rule = make_rule("ip_address.v4", validators=[{"name": "always_no", "params": {}}])
    registry = ValidatorRegistry()
    registry.register("always_no", lambda _value, _params: False)
    plan = plan_scan(di, [rule])
    validation = validate_results(match_plan(plan, [rule]), [rule], registry)
    result = build_detection_results(di, plan, validation, [rule], clock=lambda: NOW)[0]
    assert result.status == STATUS_NOT_MATCHED
    assert result.scan is not None and result.scan.rejected_count == 1
    assert dict(result.scan.rejected_by) == {"always_no": 1}


def test_unknown_validator_keeps_match_as_unvalidated() -> None:
    di = make_input("12345")
    rule = make_rule("ip_address.v4", validators=[{"name": "ghost", "params": {}}])
    plan = plan_scan(di, [rule])
    validation = validate_results(match_plan(plan, [rule]), [rule], ValidatorRegistry())
    result = build_detection_results(di, plan, validation, [rule], clock=lambda: NOW)[0]
    assert result.status == STATUS_MATCHED
    assert result.evidence[0].validation == "unvalidated"
    assert result.evidence[0].validation_reasons == ("validator_unknown:ghost",)
    assert result.scan is not None and result.scan.validators_complete is False


def test_error_result() -> None:
    di = make_input("x")
    result = build_error_result(make_rule("ip_address.v4"), di, "rule_crashed", clock=lambda: NOW, id_factory=lambda: "e1")
    assert result.status == STATUS_ERROR and result.error_code == "rule_crashed"
    assert result.scan is None and result.evidence == () and result.skip_reason is None


def test_error_result_rejects_long_or_odd_code() -> None:
    di = make_input("x")
    for code in ("", "Has Space", "x" * 65, "Traceback: boom"):
        with pytest.raises(ValueError):
            build_error_result(make_rule("ip_address.v4"), di, code)


def test_result_order_is_deterministic() -> None:
    rules = [make_rule("ip_address.b"), make_rule("ip_address.a")]
    first = run(rules, make_input("1"))
    second = run(rules, make_input("1"))
    assert [r.rule.rule_id for r in first] == [r.rule.rule_id for r in second] == ["ip_address.b", "ip_address.a"]


# ------------------------------------------------------------------ che giá trị và ngữ cảnh


def test_credentials_are_masked_and_never_stored() -> None:
    secret = "AKIAIOSFODNN7EXAMPLE"
    rule = make_rule("credentials_secrets.aws", r"AKIA[0-9A-Z]{16}", sensitive=True)
    result = one([rule], make_input(f"key={secret} end"))
    ev = result.evidence[0]
    assert ev.value_masked and ev.value_display == "AKIA***************E"
    assert ev.value_length == 20
    blob = json.dumps(result.to_dict(), ensure_ascii=False) + repr(result)
    assert secret not in blob
    assert secret[4:-1] not in blob


def test_only_credentials_category_is_masked_whatever_the_flag() -> None:
    # P41: chỉ nhóm khoá/mật khẩu/token bị che; cờ sensitive_value của Rule khác không còn gây che.
    mail = one([make_rule("email_address.std", r"[\w.]+@[\w.]+", sensitive=True)], make_input("mail np.test@gmail.com nhé")).evidence[0]
    assert not mail.value_masked and mail.value_display == "np.test@gmail.com"
    key = one([make_rule("credentials_secrets.k", r"[\w]{12}", sensitive=False)], make_input("pw abcdefgh1234")).evidence[0]
    assert key.value_masked and key.value_display != "abcdefgh1234"


def test_non_sensitive_category_is_stored_in_full() -> None:
    result = one([make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+")], make_input("máy 10.20.30.40 chạy"))
    ev = result.evidence[0]
    assert not ev.value_masked and ev.value_display == "10.20.30.40"


def test_policy_can_change_masked_categories() -> None:
    policy = EvidencePolicy(masked_categories=frozenset({"ip_address"}))
    result = one([make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+")], make_input("máy 10.20.30.40"), policy=policy)
    assert result.evidence[0].value_masked


def test_long_non_sensitive_value_is_truncated() -> None:
    result = one([make_rule("hostname.x", r"a+")], make_input("a" * 500))
    ev = result.evidence[0]
    assert ev.value_truncated and ev.value_display == "a" * 200 + ELLIPSIS
    assert ev.value_length == 500


def test_long_masked_value_is_truncated_after_masking() -> None:
    result = one([make_rule("personal_information.x", r"a+")], make_input("a" * 500))
    ev = result.evidence[0]
    assert ev.value_truncated and ev.value_display.endswith(ELLIPSIS)
    assert len(ev.value_display) == 201


def test_context_is_stored_around_match() -> None:
    text = "x" * 60 + "10.0.0.1" + "y" * 60
    result = one([make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+")], make_input(text))
    ev = result.evidence[0]
    assert ev.context_before == "x" * 40 and ev.context_after == "y" * 40


def test_context_is_shorter_at_item_edges_and_respects_policy() -> None:
    result = one([make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+")], make_input("ab 1.2.3.4 cd"), policy=EvidencePolicy(context_chars=1))
    ev = result.evidence[0]
    assert (ev.context_before, ev.context_after) == (" ", " ")
    zero = one([make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+")], make_input("ab 1.2.3.4 cd"), policy=EvidencePolicy(context_chars=0))
    assert (zero.evidence[0].context_before, zero.evidence[0].context_after) == ("", "")


def test_context_collapses_whitespace() -> None:
    result = one([make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+")], make_input("a\n\n  b 1.2.3.4 c\td"))
    assert result.evidence[0].context_before == "a b "
    assert result.evidence[0].context_after == " c d"


def test_neighbouring_sensitive_match_is_masked_in_context() -> None:
    rules = [
        make_rule("ip_address.v4", r"\d+\.\d+\.\d+\.\d+"),
        make_rule("credentials_secrets.id", r"\b\d{12}\b", sensitive=True),
    ]
    text = "id 079123456789 host 10.0.0.1"
    results = run(rules, make_input(text))
    ip = results[0].evidence[0]
    assert "079123456789" not in ip.context_before
    assert ip.context_before == "id " + mask_value("079123456789", credential=True) + " host "
    assert not ip.value_masked


def test_neighbouring_credential_masked_in_context_of_other_rule_but_email_is_not() -> None:
    rules = [
        make_rule("hostname.x", r"server\d"),
        make_rule("credentials_secrets.k", r"[\w.]+@[\w.]+\.\w+"),
    ]
    results = run(rules, make_input("server1 admin.boss@corp.vn"))
    assert results[0].evidence[0].context_after == " " + mask_value("admin.boss@corp.vn", credential=True)
    plain = run([make_rule("hostname.x", r"server\d"), make_rule("email_address.std", r"[\w.]+@[\w.]+\.\w+")], make_input("server1 admin.boss@corp.vn"))
    assert plain[0].evidence[0].context_after == " admin.boss@corp.vn"  # P41: email hiện nguyên văn


def test_masked_neighbour_cut_by_window_edge_is_not_exposed() -> None:
    secret = "S" * 30
    rules = [make_rule("hostname.x", r"host"), make_rule("credentials_secrets.k", r"S{30}", sensitive=True)]
    results = run(rules, make_input("host" + secret), policy=EvidencePolicy(context_chars=10))
    after = results[0].evidence[0].context_after
    assert after == "SSSS" + "*" * 6  # chỉ 10 ký tự đầu của vùng đã che
    assert secret[:10] not in after


def test_non_sensitive_primary_overlapping_sensitive_match_becomes_masked() -> None:
    rules = [
        make_rule("hostname.x", r"[a-z]+"),
        make_rule("credentials_secrets.k", r"pass[a-z]+", sensitive=True),
    ]
    results = run(rules, make_input("see passwordabc ok"))
    host = [e for e in results[0].evidence if e.start == 4][0]
    assert host.value_masked
    assert "passwordabc" not in host.value_display


def test_overlapping_sensitive_spans_are_fully_masked() -> None:
    rules = [
        make_rule("hostname.x", r"host"),
        make_rule("credentials_secrets.k", r"abcdefgh", sensitive=True),
        make_rule("credentials_secrets.m", r"efghijkl", sensitive=True),
    ]
    results = run(rules, make_input("host abcdefghijkl"))
    assert results[0].evidence[0].context_after == " " + "*" * 12


def test_other_item_sensitive_values_are_not_mixed() -> None:
    rules = [make_rule("hostname.x", r"host"), make_rule("credentials_secrets.k", r"secret\d", sensitive=True)]
    results = run(rules, make_input(texts=["host", "secret1"]))
    assert results[0].evidence[0].context_after == ""


def forged(rule: DetectionRule, di: DetectionInput, item: ScanItem, start: int, end: int) -> tuple[DetectionResult, ...]:
    """Dựng kết quả từ một lần khớp tự tạo (để thử thành phần URL mà Rule thật của danh mục không cho phép)."""
    plan = plan_scan(di, [rule])
    raw = RawMatch(rule.rule_id, item, start, end, item.text[start:end])
    validation = ValidationResult(rule.rule_id, STATUS_COMPLETE, (), (ValidatedMatch(raw, "not_required", ()),), 0, {}, True)
    return build_detection_results(di, plan, [validation], [rule], clock=lambda: NOW, id_factory=counter_ids())


def url_item(component: str, text: str) -> ScanItem:
    return ScanItem("url", "source_url", component, MappingProxyType({}), text)


def test_url_query_match_is_shown_unless_credentials_rule() -> None:
    di = make_input("", source_url="https://example.test/p?token=abc123xyz&a=1")
    plain = forged(make_rule("hostname.x", r"zzz"), di, url_item("query", "token=abc123xyz&a=1"), 6, 15)[0].evidence[0]
    assert not plain.value_masked and plain.value_display == "abc123xyz"  # P41: query không còn bị che hết
    secret = forged(make_rule("credentials_secrets.k", r"zzz"), di, url_item("query", "token=abc123xyz&a=1"), 6, 15)[0]
    assert secret.evidence[0].value_masked and "abc123xyz" not in secret.evidence[0].value_display
    assert "abc123xyz" not in json.dumps(secret.to_dict())


def test_url_userinfo_password_match_masked() -> None:
    di = make_input("", source_url="https://admin:Sup3rSecret@example.test/")
    rule = make_rule(
        "credentials_secrets.userinfo",
        r"[^:]+:.+",
        sensitive=True,
        scope=[{"target": "source_url", "component": "userinfo"}],
    )
    result = one([rule], di)
    assert result.evidence[0].value_masked
    blob = json.dumps(result.to_dict())
    assert "Sup3rSecret" not in blob and "admin:" not in blob
    assert result.resource.source_url == "https://***@example.test/"


def test_resource_urls_are_redacted() -> None:
    di = make_input("1", source_url="https://u:p@example.test/a?k=v&api_key=zz#f", final_url="https://example.test/b?t=9")
    result = one([make_rule("ip_address.v4")], di)
    assert result.resource.source_url == "https://***@example.test/a?k=v&api_key=***"
    assert result.resource.final_url == "https://example.test/b?t=9"


def test_rule_ref_carries_hints() -> None:
    result = one([make_rule("credentials_secrets.k", r"\d+", sensitive=True, version=3)], make_input("1"))
    assert result.rule.rule_version == 3 and result.rule.sensitive_value is True
    assert result.rule.confidence_hint == "low" and result.rule.category_id == "credentials_secrets"


# ------------------------------------------------------------------ định danh


def test_fingerprint_excludes_value_and_is_stable() -> None:
    rule = make_rule("ip_address.v4", r"\d")
    a = one([rule], make_input("a1b")).evidence[0].fingerprint
    b = one([rule], make_input("a2b")).evidence[0].fingerprint
    again = one([rule], make_input("a1b")).evidence[0].fingerprint
    assert a == b == again and a is not None and len(a) == 64


@pytest.mark.parametrize("change", ["position", "rule_version", "rule_id", "content_hash", "unit"])
def test_fingerprint_changes_with_each_component(change: str) -> None:
    base_rule = make_rule("ip_address.v4", r"\d")
    base = one([base_rule], make_input("a1b")).evidence[0].fingerprint
    if change == "position":
        other = one([base_rule], make_input("aa1b")).evidence[0].fingerprint
    elif change == "rule_version":
        other = one([make_rule("ip_address.v4", r"\d", version=2)], make_input("a1b")).evidence[0].fingerprint
    elif change == "rule_id":
        other = one([make_rule("ip_address.v6", r"\d")], make_input("a1b")).evidence[0].fingerprint
    elif change == "content_hash":
        other = one([base_rule], make_input("a1b", content_hash="b" * 64)).evidence[0].fingerprint
    else:
        other = one([base_rule], make_input(texts=["", "a1b"])).evidence[0].fingerprint
    assert other != base


def test_fingerprint_changes_with_end() -> None:
    a = one([make_rule("ip_address.v4", r"\d+")], make_input("a12b")).evidence[0].fingerprint
    b = one([make_rule("ip_address.v4", r"\d")], make_input("a12b")).evidence[0].fingerprint
    assert a != b


def test_fingerprint_none_without_content_hash() -> None:
    result = one([make_rule("ip_address.v4")], make_input("1", content_hash=None))
    assert result.evidence[0].fingerprint is None
    assert result.resource.content_hash is None


def test_result_ids_are_unique_uuid_by_default() -> None:
    plan_rules = [make_rule("ip_address.a"), make_rule("ip_address.b")]
    di = make_input("1")
    plan = plan_scan(di, plan_rules)
    validation = validate_results(match_plan(plan, plan_rules), plan_rules, ValidatorRegistry())
    results = build_detection_results(di, plan, validation, plan_rules)
    ids = [r.result_id for r in results]
    assert len(set(ids)) == 2 and all(len(i) == 36 for i in ids)
    assert all(r.evaluated_at.endswith("+00:00") for r in results)


def test_content_ids_by_unit_index() -> None:
    di = make_input(texts=["1", "2"])
    result = one([make_rule("ip_address.v4")], di, content_ids={1: "c-1"})
    by_unit = {e.location["unit_index"]: e.content_id for e in result.evidence}
    assert by_unit == {0: None, 1: "c-1"}


def test_content_ids_ignored_for_non_content_origin() -> None:
    di = make_input("", source_url="https://example.test/a.bak")
    rule = make_rule("backup_file.suffix", r"\.bak$", scope=PATH_SCOPE)
    result = one([rule], di, content_ids={0: "c-0"})
    assert result.evidence[0].origin == "url" and result.evidence[0].content_id is None


def test_clock_is_converted_to_utc_and_must_be_aware() -> None:
    di = make_input("1")
    rules = [make_rule("ip_address.v4")]
    plan = plan_scan(di, rules)
    validation = validate_results(match_plan(plan, rules), rules, ValidatorRegistry())
    local = datetime(2026, 11, 15, 11, 0, 0, tzinfo=timezone(timedelta(hours=7)))
    result = build_detection_results(di, plan, validation, rules, clock=lambda: local)[0]
    assert result.evaluated_at == "2026-11-15T04:00:00+00:00"
    with pytest.raises(ValueError):
        build_detection_results(di, plan, validation, rules, clock=lambda: datetime(2026, 1, 1))


# ------------------------------------------------------------------ kiểm tra đầu vào của builder


def test_builder_input_validation() -> None:
    di = make_input("1")
    rules = [make_rule("ip_address.v4")]
    plan = plan_scan(di, rules)
    validation = validate_results(match_plan(plan, rules), rules, ValidatorRegistry())
    with pytest.raises(TypeError):
        build_detection_results("x", plan, validation, rules)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_detection_results(di, "x", validation, rules)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_detection_results(di, plan, validation, rules, policy="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_detection_results(di, plan, "x", rules)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_detection_results(di, plan, validation, "x")
    with pytest.raises(ValueError, match="rule not provided"):
        build_detection_results(di, plan, validation, [])
    with pytest.raises(ValueError, match="missing validation"):
        build_detection_results(di, plan, [], rules)
    with pytest.raises(ValueError, match="duplicate validation"):
        build_detection_results(di, plan, list(validation) * 2, rules)
    other = [make_rule("ip_address.other")]
    stray = validate_results(match_plan(plan_scan(di, other), other), other, ValidatorRegistry())
    with pytest.raises(ValueError, match="not applicable"):
        build_detection_results(di, plan, list(validation) + list(stray), rules)


def test_skipped_rule_must_be_provided() -> None:
    di = make_input("1")
    rules = [make_rule("ip_address.v4", file_types=["docx"])]
    plan = plan_scan(di, rules)
    with pytest.raises(ValueError, match="rule not provided"):
        build_detection_results(di, plan, [], [])


def test_error_builder_requires_detection_input() -> None:
    with pytest.raises(TypeError):
        build_error_result(make_rule("ip_address.v4"), "x", "boom")  # type: ignore[arg-type]


# ------------------------------------------------------------------ to_dict / from_dict


def full_result() -> DetectionResult:
    rules = [make_rule("credentials_secrets.k", r"\d+", sensitive=True), make_rule("ip_address.v4", r"zzz")]
    return run(rules, make_input("pw 12345678 xx"))[0]


def test_roundtrip_all_statuses() -> None:
    di = make_input("pw 12345678", coverage=COVERAGE_PARTIAL, reasons=("r",))
    rules = [
        make_rule("credentials_secrets.k", r"\d+", sensitive=True),
        make_rule("ip_address.v4", r"zzz"),
        make_rule("email_address.x", r"\d", file_types=["docx"]),
    ]
    results = list(run(rules, di)) + [build_error_result(rules[0], di, "boom", clock=lambda: NOW)]
    assert {r.status for r in results} == {STATUS_MATCHED, STATUS_INCOMPLETE, STATUS_SKIPPED, STATUS_ERROR}
    for result in results:
        data = json.loads(json.dumps(result.to_dict()))
        assert DetectionResult.from_dict(data) == result
        assert DetectionResult.from_dict(result.to_dict()).to_dict() == result.to_dict()


def test_to_dict_is_plain_json_and_does_not_alias() -> None:
    result = full_result()
    data = result.to_dict()
    data["evidence"][0]["location"]["unit_index"] = 99
    data["scan"]["reasons"].append("x")
    assert result.evidence[0].location["unit_index"] == 0
    assert result.scan is not None and result.scan.reasons == ()
    assert result.to_dict()["schema_version"] == SCHEMA_VERSION


def test_results_are_frozen_and_location_is_read_only() -> None:
    result = full_result()
    with pytest.raises(Exception):
        result.status = "x"  # type: ignore[misc]
    with pytest.raises(TypeError):
        result.evidence[0].location["unit_index"] = 5  # type: ignore[index]


def test_from_dict_rejects_unknown_and_missing_keys_at_every_level() -> None:
    data = full_result().to_dict()
    for path in ([], ["rule"], ["resource"], ["scan"], ["evidence", 0]):
        bad = copy.deepcopy(data)
        node: Any = bad
        for step in path:
            node = node[step]
        node["extra"] = 1
        with pytest.raises(ValueError, match="unknown keys"):
            DetectionResult.from_dict(bad)
        bad = copy.deepcopy(data)
        node = bad
        for step in path:
            node = node[step]
        node.pop(next(iter(node)))
        with pytest.raises(ValueError, match="missing keys"):
            DetectionResult.from_dict(bad)


def mutate(path: list[Any], value: Any) -> dict[str, Any]:
    data = copy.deepcopy(full_result().to_dict())
    node: Any = data
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value
    return data


@pytest.mark.parametrize(
    ("path", "value", "error"),
    [
        (["schema_version"], "2.0", ValueError),
        (["result_id"], "", ValueError),
        (["result_id"], 5, TypeError),
        (["status"], "clean", ValueError),
        (["status"], "not_matched", ValueError),
        (["evaluated_at"], "yesterday", ValueError),
        (["evaluated_at"], "2026-11-15T04:00:00+07:00", ValueError),
        (["evaluated_at"], "2026-11-15T04:00:00", ValueError),
        (["evidence"], [], ValueError),
        (["evidence"], "x", TypeError),
        (["skip_reason"], "x", ValueError),
        (["error_code"], "boom", ValueError),
        (["scan"], None, ValueError),
        (["rule", "rule_version"], True, TypeError),
        (["rule", "rule_version"], 0, ValueError),
        (["rule", "sensitive_value"], "yes", TypeError),
        (["rule", "evidence_type"], 5, TypeError),
        (["resource", "content_hash"], 5, TypeError),
        (["resource", "resource_id"], "", ValueError),
        (["scan", "status"], "weird", ValueError),
        (["scan", "coverage"], "weird", ValueError),
        (["scan", "reasons"], "abc", TypeError),
        (["scan", "reasons"], [1], TypeError),
        (["scan", "coverage_applies"], 1, TypeError),
        (["scan", "rejected_count"], -1, ValueError),
        (["scan", "rejected_by"], {"a": 0}, ValueError),
        (["scan", "rejected_by"], [], TypeError),
        (["scan", "validators_complete"], None, TypeError),
        (["evidence", 0, "origin"], "disk", ValueError),
        (["evidence", 0, "start"], True, TypeError),
        (["evidence", 0, "start"], -1, ValueError),
        (["evidence", 0, "end"], 0, ValueError),
        (["evidence", 0, "position_basis"], "bytes", ValueError),
        (["evidence", 0, "value_display"], "", ValueError),
        (["evidence", 0, "value_display"], "short", ValueError),
        (["evidence", 0, "value_length"], 3, ValueError),
        (["evidence", 0, "value_truncated"], True, ValueError),
        (["evidence", 0, "value_masked"], "no", TypeError),
        (["evidence", 0, "context_before"], "x" * 201, ValueError),
        (["evidence", 0, "context_after"], 5, TypeError),
        (["evidence", 0, "validation"], "maybe", ValueError),
        (["evidence", 0, "fingerprint"], "abc", ValueError),
        (["evidence", 0, "fingerprint"], "A" * 64, ValueError),
        (["evidence", 0, "location"], [], TypeError),
        (["evidence", 0, "location"], {"a": object()}, TypeError),
        (["evidence", 0, "validation_reasons"], "x", TypeError),
    ],
)
def test_from_dict_rejects_invalid_values(path: list[Any], value: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        DetectionResult.from_dict(mutate(path, value))


def test_from_dict_requires_mapping() -> None:
    bad: Any
    for bad in (None, [], "x"):
        with pytest.raises(TypeError):
            DetectionResult.from_dict(bad)


def test_status_invariants_on_construction() -> None:
    base = run([make_rule("ip_address.v4", r"zzz")], make_input("abc"))[0]
    data = base.to_dict()
    assert DetectionResult.from_dict(data).status == STATUS_NOT_MATCHED
    for field, value in (("scan", None), ("skip_reason", "file_type_mismatch"), ("error_code", "boom")):
        bad = copy.deepcopy(data)
        bad[field] = value
        with pytest.raises(ValueError):
            DetectionResult.from_dict(bad)
    incomplete = copy.deepcopy(data)
    incomplete["status"] = "incomplete"
    with pytest.raises(ValueError):
        DetectionResult.from_dict(incomplete)
    skipped = copy.deepcopy(data)
    skipped.update(status="skipped", skip_reason="file_type_mismatch")
    with pytest.raises(ValueError):
        DetectionResult.from_dict(skipped)
    skipped["scan"] = None
    assert DetectionResult.from_dict(skipped).status == STATUS_SKIPPED
    skipped["skip_reason"] = None
    with pytest.raises(ValueError):
        DetectionResult.from_dict(skipped)
    errored = copy.deepcopy(data)
    errored.update(status="error", scan=None)
    with pytest.raises(ValueError):
        DetectionResult.from_dict(errored)


def test_not_matched_requires_exhaustive_scan_but_url_only_rule_may_ignore_coverage() -> None:
    data = run([make_rule("ip_address.v4", r"zzz")], make_input("abc"))[0].to_dict()
    data["scan"]["coverage"] = "partial"
    with pytest.raises(ValueError):
        DetectionResult.from_dict(data)
    data["scan"]["coverage_applies"] = False
    assert DetectionResult.from_dict(data).status == STATUS_NOT_MATCHED
    data["scan"]["status"] = "truncated"
    with pytest.raises(ValueError):
        DetectionResult.from_dict(data)


def test_scan_info_exhaustive_property() -> None:
    def info(status: str, coverage: str, applies: bool) -> ScanInfo:
        return ScanInfo(status, (), coverage, (), applies, 0, {}, True)

    assert info("complete", "complete", True).exhaustive
    assert info("complete", "partial", False).exhaustive
    assert not info("complete", "partial", True).exhaustive
    assert not info("truncated", "complete", False).exhaustive


def test_evidence_start_end_value_length_consistency() -> None:
    data = full_result().to_dict()["evidence"][0]
    data["end"] = data["end"] + 1
    with pytest.raises(ValueError):
        DetectionEvidence.from_dict(data)


def test_no_value_leak_in_any_representation() -> None:
    secret = "Sup3rS3cretPassw0rd"
    rule = make_rule("credentials_secrets.k", r"Sup3r\w+", sensitive=True)
    result = one([rule], make_input(f"password: {secret} (not shared)"))
    for blob in (repr(result), str(result.to_dict()), json.dumps(result.to_dict()), repr(result.evidence[0])):
        assert secret not in blob
        assert "S3cretPassw0r" not in blob


# ------------------------------------------------------------------ bổ sung sau kiểm tra đột biến


def test_masked_neighbour_before_window_is_masked_from_its_start() -> None:
    rules = [make_rule("hostname.x", r"host"), make_rule("credentials_secrets.k", r"S{30}", sensitive=True)]
    results = run(rules, make_input("S" * 30 + "host"), policy=EvidencePolicy(context_chars=10))
    assert results[0].evidence[0].context_before == "*" * 9 + "S"


def test_adjacent_sensitive_spans_are_masked_separately() -> None:
    rules = [
        make_rule("hostname.x", r"host"),
        make_rule("credentials_secrets.a", r"abcdefgh"),
        make_rule("credentials_secrets.b", r"ijklmnop"),
    ]
    results = run(rules, make_input("host abcdefghijklmnop"))
    assert results[0].evidence[0].context_after == " " + mask_value("abcdefgh", credential=True) + mask_value("ijklmnop", credential=True)


def test_sensitive_values_of_other_units_do_not_leak_into_context() -> None:
    rules = [make_rule("hostname.x", r"host"), make_rule("credentials_secrets.k", r"ABCDEFGH", sensitive=True)]
    results = run(rules, make_input(texts=["host abcdefgh", "host ABCDEFGH"]))
    first = [e for e in results[0].evidence if e.location["unit_index"] == 0][0]
    assert first.context_after == " abcdefgh"


def test_fingerprint_changes_with_component() -> None:
    di = make_input("", source_url="https://e.test/a?a")
    rule = make_rule("hostname.x", r"zzz")
    first = forged(rule, di, url_item("basename", "a"), 0, 1)[0].evidence[0]
    second = forged(rule, di, url_item("path", "a"), 0, 1)[0].evidence[0]
    assert (first.start, first.end, first.target) == (second.start, second.end, second.target)
    assert first.component != second.component and first.fingerprint != second.fingerprint


def test_metadata_rule_depends_on_content_coverage() -> None:
    scope = [{"target": "metadata", "fields": ["document.author"]}]
    di = make_input("", coverage=COVERAGE_PARTIAL, reasons=("x",))
    di = DetectionInput(**{**di.__dict__, "metadata": MappingProxyType({"http": MappingProxyType({}), "document": MappingProxyType({"author": "Nguyen"}), "normalized": MappingProxyType({})})})
    result = one([make_rule("personal_information.author", r"zzz", scope=scope)], di)
    assert result.scan is not None and result.scan.coverage_applies is True
    assert result.status == STATUS_INCOMPLETE


def test_value_of_exactly_limit_is_not_truncated() -> None:
    exact = one([make_rule("hostname.x", r"a+")], make_input("a" * 200)).evidence[0]
    assert not exact.value_truncated and exact.value_display == "a" * 200
    over = one([make_rule("hostname.x", r"a+")], make_input("a" * 201)).evidence[0]
    assert over.value_truncated and len(over.value_display) == 201


def test_truncated_value_must_be_shorter_than_value_length() -> None:
    data = full_result().to_dict()["evidence"][0]
    data.update(start=0, end=3, value_length=3, value_display="abc" + ELLIPSIS, value_truncated=True)
    with pytest.raises(ValueError):
        DetectionEvidence.from_dict(data)
    data.update(value_display="ab" + ELLIPSIS)
    assert DetectionEvidence.from_dict(data).value_truncated


def test_evidence_end_must_follow_start() -> None:
    data = full_result().to_dict()["evidence"][0]
    data.update(start=3, end=3, value_length=0)
    with pytest.raises(ValueError):
        DetectionEvidence.from_dict(data)


# ------------------------------------------------------------------ P37: hiện nguyên văn thông tin công khai trên trang HTML


def html_input(text: str, *, file_type: str | None = "html", mime: str = "text/html") -> DetectionInput:
    base = make_input(text, file_type=file_type)
    return DetectionInput(**{**base.__dict__, "mime_type": mime, "source_url": "https://example.test/lien-he"})


def test_p37_email_on_html_page_is_shown_in_full() -> None:
    rule = make_rule("email_address.std", r"[\w.]+@[\w.]+\.\w+", sensitive=False)
    ev = one([rule], html_input("Liên hệ van.an@example.test để biết thêm")).evidence[0]
    assert ev.value_display == "van.an@example.test" and ev.value_masked is False
    assert "van.an@example.test" in ev.context_before + ev.value_display


def test_p41_email_is_shown_in_documents_and_non_html_too() -> None:
    rule = make_rule("email_address.std", r"[\w.]+@[\w.]+\.\w+", sensitive=False)
    for di in (
        make_input("Liên hệ van.an@example.test"),
        html_input("van.an@example.test", file_type="xlsx"),
        html_input("van.an@example.test", file_type=None, mime="application/pdf"),
    ):
        ev = one([rule], di).evidence[0]
        assert ev.value_masked is False and ev.value_display == "van.an@example.test"


def test_p37_html_mime_fallback_and_policy_switch() -> None:
    # Nhánh hiện thông tin công khai trên trang HTML vẫn còn cho chính sách tuỳ chỉnh che email/điện thoại.
    rule = make_rule("phone_number.vn", r"\d{10}", sensitive=False)
    on = EvidencePolicy(masked_categories=frozenset({"phone_number"}))
    assert one([rule], html_input("gọi 0912345678", file_type=None), policy=on).evidence[0].value_display == "0912345678"
    off = EvidencePolicy(masked_categories=frozenset({"phone_number"}), reveal_public_page_values=False)
    assert one([rule], html_input("gọi 0912345678"), policy=off).evidence[0].value_masked is True
    with pytest.raises(TypeError):
        EvidencePolicy(reveal_public_page_values="yes")  # type: ignore[arg-type]


def test_p37_tax_id_rule_shown_even_though_sensitive_flagged() -> None:
    rule = make_rule("national_id.tax_id_labeled", r"\d{10}", sensitive=True)
    assert one([rule], html_input("Mã số thuế: 2800123456")).evidence[0].value_display == "2800123456"


def test_p41_only_credentials_stay_masked_on_html() -> None:
    cccd = make_rule("national_id.cccd", r"\d{12}", sensitive=True)
    secret = make_rule("credentials_secrets.tok", r"tok_\w+", sensitive=True)
    di = html_input("cccd 012345678901 và tok_abcdef123456")
    ev = one([cccd], di).evidence[0]
    assert ev.value_masked is False and ev.value_display == "012345678901"
    ev = one([secret], di).evidence[0]
    assert ev.value_masked is True and ev.value_display != "tok_abcdef123456"


def test_p37_overlapping_secret_still_masks_public_email() -> None:
    email = make_rule("email_address.std", r"[\w.:]+@[\w.]+\.\w+", sensitive=False)
    secret = make_rule("credentials_secrets.pw", r"an:pw", sensitive=True)
    results = run([email, secret], html_input("ssh an:pw@host.test"))
    email_ev = next(r for r in results if r.rule.rule_id == "email_address.std").evidence[0]
    assert "pw" not in email_ev.value_display or email_ev.value_masked is True


def test_p41_email_in_metadata_is_shown() -> None:
    rule = make_rule(
        "email_address.std", r"[\w.]+@[\w.]+\.\w+", sensitive=False,
        scope=[{"target": "metadata", "fields": ["document.author"]}],
    )
    di = html_input("x")
    meta = MappingProxyType(
        {"http": MappingProxyType({}), "document": MappingProxyType({"author": "van.an@example.test"}), "normalized": MappingProxyType({})}
    )
    di = DetectionInput(**{**di.__dict__, "metadata": meta})
    evidence = [ev for r in run([rule], di) for ev in r.evidence]
    assert evidence and all(not ev.value_masked and ev.value_display == "van.an@example.test" for ev in evidence)