"""P22 – Sinh Target Rule từ domain hoặc URL do người dùng nhập.

Hàm thuần túy: không đọc file, không ghi file, không dùng mạng. Chuỗi nhập là dữ
liệu không tin cậy; mọi kết quả đều đi qua ``RuleSet.from_dict`` của P20.
"""

from __future__ import annotations

import hashlib
import ipaddress
import unicodedata
from typing import Any
from urllib.parse import urlsplit

from .rule_models import RuleSet, RuleTarget

MAX_INPUT_LENGTH = 2048
MAX_TARGET_SLUG_LENGTH = 48
ALLOWED_SCHEMES = ("http", "https")

_LABEL = r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?"
_END = r"(?![a-z0-9\-]|\.[a-z0-9])"
_ALL_UNIT_KINDS = ["text", "table", "structured_data"]
_AUTHOR_FIELDS = [
    "document.pdf.author",
    "document.pdf.creator",
    "document.docx.core_properties.author",
    "document.docx.core_properties.last_modified_by",
    "document.xlsx.creator",
    "document.xlsx.last_modified_by",
]


def normalize_target_host(user_input: str) -> str:
    """Trả về host chuẩn hóa (chữ thường, punycode) từ domain hoặc URL.

    Ném ``TypeError`` nếu không phải chuỗi, ``ValueError`` nếu đầu vào không hợp lệ.
    """
    if not isinstance(user_input, str):
        raise TypeError("target input must be a string")
    text = user_input.strip()
    if not text:
        raise ValueError("target input is empty")
    if len(text) > MAX_INPUT_LENGTH:
        raise ValueError("target input is too long")
    for character in text:
        if character.isspace() or unicodedata.category(character).startswith("C"):
            raise ValueError("target input contains whitespace or control characters")
    if "*" in text:
        raise ValueError("target input must not contain wildcard characters")

    if "://" in text:
        scheme = text.split("://", 1)[0].lower()
        if scheme not in ALLOWED_SCHEMES:
            raise ValueError("target URL scheme must be http or https")
        candidate = text
    else:
        candidate = "//" + text
    try:
        parts = urlsplit(candidate)
        host = parts.hostname
        _ = parts.port  # kiểm tra cổng hợp lệ
    except ValueError as exc:
        raise ValueError("target input is not a valid URL or domain") from exc
    if not host:
        raise ValueError("target input has no host")

    host = host.rstrip(".").lower()
    if not host:
        raise ValueError("target input has no host")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("target host is not a valid internationalized domain name") from exc
    host = host.lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("target must be a domain name, not an IP address")
    RuleTarget(host=host)  # cú pháp host theo P20 (ValueError nếu sai)
    if "." not in host:
        raise ValueError("target host must have at least two labels")
    return host


def _target_slug(host: str) -> str:
    """Chuyển host thành chuỗi ``[a-z0-9_]`` không đụng độ giữa hai host khác nhau.

    Dấu chấm thành ``_`` và dấu gạch ngang thành ``__`` (nhãn không bắt đầu hoặc kết
    thúc bằng gạch ngang, nên ánh xạ này một-một). Host dài được cắt kèm băm.
    """
    slug = host.replace("-", "__").replace(".", "_")
    if len(slug) > MAX_TARGET_SLUG_LENGTH:
        digest = hashlib.sha256(host.encode("ascii")).hexdigest()[:8]
        slug = f"{slug[: MAX_TARGET_SLUG_LENGTH - 9]}_{digest}"
    return slug


def _display(domain: str) -> str:
    """Rút gọn tên miền dài khi đưa vào tên và mô tả Rule (giới hạn độ dài của P20)."""
    return domain if len(domain) <= 60 else domain[:57] + "..."


def _escape_domain(domain: str) -> str:
    return domain.replace(".", r"\.")


def build_target_rule_set(user_input: str, org_domain: str | None = None) -> RuleSet:
    """Sinh bộ Target Rule (họ T1 tên miền con, họ T2 email) từ domain hoặc URL nhập.

    ``org_domain`` (tùy chọn) mở rộng phạm vi lên tên miền cha của host; mặc định là chính host.
    """
    host = normalize_target_host(user_input)
    org = normalize_target_host(org_domain) if org_domain is not None else host
    if not (host == org or host.endswith("." + org)):
        raise ValueError("org_domain must be the target host or one of its parent domains")

    slug = _target_slug(host)
    escaped_host = _escape_domain(host)
    escaped_org = _escape_domain(org)
    exclude_host = "" if host == org else f"(?!{escaped_host}{_END})"

    subdomain_pattern = (
        rf"(?<![a-z0-9.\-]){exclude_host}(?:{_LABEL}\.){{1,5}}{escaped_org}{_END}"
    )
    email_pattern = (
        rf"(?<![a-z0-9._%+\-])[a-z0-9._%+\-]{{1,64}}@(?:{_LABEL}\.){{0,5}}{escaped_org}{_END}"
    )
    provenance: dict[str, Any] = {"generated_by": "build_target_rule_set", "org_domain": org}

    shown_host = _display(host)
    shown_org = _display(org)
    subdomain_note = (
        f"Rule chỉ cho biết tên miền thuộc {shown_org}; không biết máy chủ nội bộ hay công khai."
    )
    rules: list[dict[str, Any]] = [
        {
            "schema_version": "1.0",
            "rule_id": f"domain_subdomain.{slug}_subdomain",
            "rule_version": 1,
            "name": f"Tên miền con của {shown_org}"
            + (f" (trừ {shown_host})" if host != org else ""),
            "description": f"Tên miền con của {shown_org} xuất hiện trong nội dung.",
            "category_id": "domain_subdomain",
            "evidence_type": None,
            "origin": "target_specific",
            "scope": [
                {
                    "target": "content",
                    "unit_kinds": list(_ALL_UNIT_KINDS),
                    "data_fields": [],
                    "component": None,
                }
            ],
            "matcher": {"type": "regex", "value": subdomain_pattern, "case_sensitive": False},
            "validators": [],
            "applicability": {"targets": [{"host": host}], "file_types": []},
            "evidence": {"sensitive_value": False},
            "confidence_hint": "medium",
            "false_positive_notes": [
                subdomain_note,
                "Tên miền con công khai có chủ đích như www là bình thường.",
            ],
            "enabled": True,
            "status": "active",
            "metadata": dict(provenance),
        },
        {
            "schema_version": "1.0",
            "rule_id": f"email_address.{slug}_email",
            "rule_version": 1,
            "name": f"Email thuộc tên miền {shown_org}",
            "description": f"Địa chỉ email có tên miền {shown_org} hoặc tên miền con của nó.",
            "category_id": "email_address",
            "evidence_type": None,
            "origin": "target_specific",
            "scope": [
                {
                    "target": "content",
                    "unit_kinds": list(_ALL_UNIT_KINDS),
                    "data_fields": [],
                    "component": None,
                },
                {"target": "metadata", "fields": list(_AUTHOR_FIELDS)},
            ],
            "matcher": {"type": "regex", "value": email_pattern, "case_sensitive": False},
            "validators": [],
            "applicability": {"targets": [{"host": host}], "file_types": []},
            "evidence": {"sensitive_value": False},
            "confidence_hint": "medium",
            "false_positive_notes": [
                "Email liên hệ công khai của tổ chức là bình thường.",
                "Rule này bổ sung nhãn thuộc tổ chức; Rule email dùng chung vẫn khớp cùng chuỗi.",
            ],
            "enabled": True,
            "status": "active",
            "metadata": dict(provenance),
        },
    ]
    return RuleSet.from_dict(
        {
            "schema_version": "1.0",
            "rule_set_id": f"target_{slug}",
            "name": f"Target rules: {shown_host}",
            "description": f"Bộ Target Rule sinh tự động từ đầu vào của người dùng cho {shown_host}.",
            "rules": rules,
        }
    )
