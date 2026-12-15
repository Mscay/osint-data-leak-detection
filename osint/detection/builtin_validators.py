"""Validator dựng sẵn cho Rule chung (dùng với P28).

Mỗi validator là hàm thuần ``fn(value, params) -> bool``: ``True`` = giữ lần khớp, ``False`` = loại.
Chúng chỉ loại các giá trị *chắc chắn* là mẫu/ví dụ/giá trị kỹ thuật (placeholder, khóa ví dụ trong tài liệu
AWS, email miền dành riêng, mặt nạ mạng, tên phần mềm tạo tệp). Giá trị không xác định được thì giữ lại.
Tham số sai kiểu làm validator ném ``ValueError``; P28 xử lý như lỗi validator (giữ khớp, gắn ``unvalidated``).

Validator thường KHÔNG nhìn ngữ cảnh quanh giá trị. Validator ngữ cảnh (``not_near_keywords``, ``near_keywords``) nhận thêm
``MatchContext`` (chữ cùng dòng ngay trước/sau giá trị) và so từ khóa không phân biệt hoa/thường và dấu tiếng Việt.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Mapping

from .validators import MatchContext, ValidatorRegistry

_MASK_CHARS = frozenset("*xX#._-•●·")
_PLACEHOLDER_PREFIX = re.compile(
    r"^(?:(?:your|my)[_\- ]|(?:changeme|change_me|change-me|placeholder|replace_?me|insert_?here|redacted|dummy|sample|example)(?:$|[_\-\s]))",
    re.IGNORECASE,
)
_PLACEHOLDER_SUFFIX = re.compile(r"[_\-]here$", re.IGNORECASE)
_VARIABLE_REFERENCE = re.compile(r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%\(?[A-Za-z_][A-Za-z0-9_]*\)?[sd]?|\{\{.*\}\})$")

DEFAULT_EXAMPLE_SUFFIXES = ("EXAMPLE",)
DEFAULT_RESERVED_DOMAINS = ("example.com", "example.org", "example.net")
DEFAULT_RESERVED_TLDS = ("test", "example", "invalid", "localhost")
DEFAULT_SOFTWARE_NAMES = (
    "python-docx", "openpyxl", "reportlab", "libreoffice", "microsoft word", "microsoft excel",
    "microsoft office", "wps office", "fpdf", "pdflib",
)


MAX_KEYWORDS = 50
MAX_KEYWORD_CHARS = 60
SIDES = ("before", "after", "both")


def _strings(params: Mapping[str, Any], key: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = params.get(key, default)
    if isinstance(raw, (str, bytes)) or not isinstance(raw, (list, tuple)):
        raise ValueError(f"params.{key} must be a list of strings")
    if any(not isinstance(item, str) or not item for item in raw):
        raise ValueError(f"params.{key} must contain non-empty strings")
    return tuple(raw)


def not_placeholder_value(value: str, params: Mapping[str, Any]) -> bool:
    """Loại giá trị là mặt nạ (``********``), mẫu (``YOUR_API_KEY_HERE``) hoặc tham chiếu biến (``${DB_PASS}``)."""
    text = value.strip().strip("\"'").strip()
    if not text:
        return False
    if all(char in _MASK_CHARS for char in text):
        return False
    if _PLACEHOLDER_PREFIX.search(text) or _PLACEHOLDER_SUFFIX.search(text):
        return False
    return not _VARIABLE_REFERENCE.fullmatch(text)


def not_documented_example(value: str, params: Mapping[str, Any]) -> bool:
    """Loại khóa kết thúc bằng hậu tố ví dụ của tài liệu nhà cung cấp (mặc định ``EXAMPLE``)."""
    suffixes = _strings(params, "suffixes", DEFAULT_EXAMPLE_SUFFIXES)
    upper = value.upper()
    return not any(upper.endswith(suffix.upper()) for suffix in suffixes)


def not_reserved_email_domain(value: str, params: Mapping[str, Any]) -> bool:
    """Loại email thuộc miền dành riêng cho ví dụ/thử (RFC 2606/6761): example.com/.org/.net, .test, .invalid..."""
    domains = tuple(item.lower() for item in _strings(params, "domains", DEFAULT_RESERVED_DOMAINS))
    tlds = tuple(item.lower() for item in _strings(params, "tlds", DEFAULT_RESERVED_TLDS))
    if "@" not in value:
        return True
    domain = value.rsplit("@", 1)[1].lower().rstrip(".")
    if any(domain == item or domain.endswith("." + item) for item in domains):
        return False
    return domain.rsplit(".", 1)[-1] not in tlds


def not_netmask(value: str, params: Mapping[str, Any]) -> bool:
    """Loại giá trị IPv4 là mặt nạ mạng (255.x liền khối bit 1) hoặc wildcard mask (0.x liền khối bit 1)."""
    parts = value.split(".")
    if len(parts) != 4 or not all(part.isdigit() and part.isascii() and len(part) <= 3 for part in parts):
        return True
    octets = [int(part) for part in parts]
    if any(octet > 255 for octet in octets):
        return True
    number = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
    if octets[0] == 255:
        inverted = ~number & 0xFFFFFFFF
        return (inverted & (inverted + 1)) != 0
    if octets[0] == 0 and number != 0:
        return (number & (number + 1)) != 0
    return True


def not_software_name(value: str, params: Mapping[str, Any]) -> bool:
    """Loại giá trị metadata là tên phần mềm tạo tệp (``python-docx``, ``ReportLab PDF Library``...)."""
    names = tuple(item.casefold() for item in _strings(params, "names", DEFAULT_SOFTWARE_NAMES))
    lowered = value.casefold()
    return not any(name in lowered for name in names)


def luhn_valid(value: str, params: Mapping[str, Any]) -> bool:
    """Giữ chuỗi 13-19 chữ số (cho phép dấu cách/gạch ngang) có tổng kiểm Luhn đúng (số thẻ thanh toán)."""
    digits = re.sub(r"[ \-]", "", value)
    if not (digits.isascii() and digits.isdigit() and 13 <= len(digits) <= 19):
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        number = int(char)
        if index % 2 == 1:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


_DOCUMENTATION_NETWORKS = ("192.0.2.", "198.51.100.", "203.0.113.")
_TOKEN_PREFIX = re.compile(r"^[A-Za-z]{2,10}[_\-]")


def not_documentation_ip(value: str, params: Mapping[str, Any]) -> bool:
    """Loại địa chỉ IPv4 thuộc dải dành cho tài liệu (RFC 5737): 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24."""
    text = value.strip()
    return not text.startswith(_DOCUMENTATION_NETWORKS)


def not_filler_token(value: str, params: Mapping[str, Any]) -> bool:
    """Loại token mà phần thân (sau tiền tố như ``ghp_``) gần như chỉ lặp một ký tự (``ghp_xxxxxxxx...``)."""
    text = value.strip()
    body = _TOKEN_PREFIX.sub("", text, count=1)
    if len(body) < 8:
        return True
    top = max(body.count(char) for char in set(body))
    return top / len(body) < 0.8


def _fold(text: str) -> str:
    """Chữ thường, bỏ dấu tiếng Việt (đ -> d), gộp khoảng trắng; dùng để so từ khóa."""
    lowered = unicodedata.normalize("NFD", text.casefold())
    stripped = "".join(char for char in lowered if not unicodedata.combining(char)).replace("\u0111", "d")
    return re.sub(r"\s+", " ", stripped).strip()


def _check_context_params(params: Mapping[str, Any]) -> tuple[tuple[str, ...], str, int | None]:
    keywords = params.get("keywords")
    if isinstance(keywords, (str, bytes)) or not isinstance(keywords, (list, tuple)) or not keywords:
        raise ValueError("params.keywords must be a non-empty list of strings")
    if len(keywords) > MAX_KEYWORDS or any(
        not isinstance(item, str) or not _fold(item) or len(item) > MAX_KEYWORD_CHARS for item in keywords
    ):
        raise ValueError("params.keywords must contain up to 50 non-empty strings")
    side = params.get("side", "before")
    if side not in SIDES:
        raise ValueError("params.side must be one of before/after/both")
    gap = params.get("distance")
    if gap is not None and (isinstance(gap, bool) or not isinstance(gap, int) or not 0 <= gap <= 100):
        raise ValueError("params.distance must be an integer in 0..100")
    return tuple(keywords), side, gap


def _has_keyword(params: Mapping[str, Any], context: MatchContext) -> bool:
    """Có từ khóa nào xuất hiện (nguyên từ) trong ngữ cảnh? ``distance`` = số ký tự tối đa giữa từ khóa và giá trị."""
    keywords, side, gap = _check_context_params(params)
    for keyword in keywords:
        pattern = re.compile(r"(?<![a-z0-9])" + re.escape(_fold(keyword)) + r"(?![a-z0-9])")
        if side in ("before", "both"):
            before = _fold(context.before)
            for found in pattern.finditer(before):
                if gap is None or len(before) - found.end() <= gap:
                    return True
        if side in ("after", "both"):
            after = _fold(context.after)
            for found in pattern.finditer(after):
                if gap is None or found.start() <= gap:
                    return True
    return False


def not_near_keywords(value: str, params: Mapping[str, Any], context: MatchContext) -> bool:
    """Loại lần khớp nếu có từ khóa nhãn (``params.keywords``) cùng dòng, bên ``params.side`` (mặc định trước), cách giá trị tối đa ``params.distance`` ký tự (mặc định không giới hạn trong ngữ cảnh)."""
    return not _has_keyword(params, context)


def near_keywords(value: str, params: Mapping[str, Any], context: MatchContext) -> bool:
    """Chỉ giữ lần khớp khi có từ khóa nhãn ở gần (cùng cách tìm với ``not_near_keywords``)."""
    return _has_keyword(params, context)


BUILTIN_VALIDATORS = {
    "not_placeholder_value": not_placeholder_value,
    "not_documented_example": not_documented_example,
    "not_reserved_email_domain": not_reserved_email_domain,
    "not_netmask": not_netmask,
    "not_documentation_ip": not_documentation_ip,
    "not_filler_token": not_filler_token,
    "not_software_name": not_software_name,
    "luhn_valid": luhn_valid,
}
# Validator nhận thêm MatchContext (đăng ký với context=True).
BUILTIN_CONTEXT_VALIDATORS = {
    "not_near_keywords": not_near_keywords,
    "near_keywords": near_keywords,
}


def default_registry() -> ValidatorRegistry:
    """Registry mới chứa mọi validator dựng sẵn (mỗi lần gọi trả về một đối tượng riêng)."""
    registry = ValidatorRegistry()
    for name, function in BUILTIN_VALIDATORS.items():
        registry.register(name, function)
    for name, function in BUILTIN_CONTEXT_VALIDATORS.items():
        registry.register(name, function, context=True)
    return registry


__all__ = [
    "BUILTIN_CONTEXT_VALIDATORS",
    "BUILTIN_VALIDATORS",
    "default_registry",
    "luhn_valid",
    "near_keywords",
    "not_documented_example",
    "not_documentation_ip",
    "not_filler_token",
    "not_near_keywords",
    "not_netmask",
    "not_placeholder_value",
    "not_reserved_email_domain",
    "not_software_name",
]
