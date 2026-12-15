"""P29 – Detection Result: cấu trúc kết quả phát hiện và hàm dựng từ đầu ra của P25–P28.

Một ``DetectionResult`` là kết quả của **một Rule trên một tài nguyên** (thiết kế P29 D1). Module này
không ghi file, không tạo Finding, không gán severity/confidence cuối cùng.

Quy ước (thiết kế P29 đã duyệt):
- Trạng thái ``not_matched`` (sạch) chỉ khi quét đầy đủ; chưa đầy đủ thì ``incomplete`` (D2).
- Giá trị nhạy cảm được **che một phần** (``mask_value``), không bao giờ lưu nguyên văn; có lưu
  ngữ cảnh quanh chỗ khớp, trong đó mọi giá trị nhạy cảm đã biết cũng được che (D4, D6).
- URL trong kết quả được che userinfo và giá trị query (``redact_url``) (D5).
- ``fingerprint`` không chứa giá trị khớp (D7); ``content_id`` do người gọi cấp (D8).
- ``to_dict``/``from_dict`` chặt chẽ, từ chối khóa lạ và sai kiểu (D9).
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from .detection_input import DetectionInput
from .regex_matching import STATUS_COMPLETE, STATUS_TIME_BUDGET, STATUS_TRUNCATED
from .rule_evaluator import ORIGIN_CONTENT, ORIGIN_FILE_NAME, ORIGIN_METADATA, ORIGIN_URL, ScanPlan
from .validators import (
    VALIDATION_NOT_REQUIRED,
    VALIDATION_PASSED,
    VALIDATION_UNVALIDATED,
    ValidatedMatch,
    ValidationResult,
)

SCHEMA_VERSION = "1.0"
POSITION_BASIS = "nfc_item_text_code_points"

STATUS_MATCHED = "matched"
STATUS_NOT_MATCHED = "not_matched"
STATUS_INCOMPLETE = "incomplete"
STATUS_SKIPPED = "skipped"
STATUS_ERROR = "error"
RESULT_STATUSES = (STATUS_MATCHED, STATUS_NOT_MATCHED, STATUS_INCOMPLETE, STATUS_SKIPPED, STATUS_ERROR)

COVERAGE_VALUES = ("complete", "partial", "not_scanned")
SCAN_STATUSES = (STATUS_COMPLETE, STATUS_TRUNCATED, STATUS_TIME_BUDGET)
ORIGINS = (ORIGIN_CONTENT, ORIGIN_METADATA, ORIGIN_URL, ORIGIN_FILE_NAME)
VALIDATION_VALUES = (VALIDATION_NOT_REQUIRED, VALIDATION_PASSED, VALIDATION_UNVALIDATED)

ELLIPSIS = "…"
MASK_CHAR = "*"
MAX_VALUE_DISPLAY = 1000
MAX_CONTEXT_CHARS = 200
CREDENTIALS_CATEGORY = "credentials_secrets"
# P41: chỉ che khoá/mật khẩu/token (thông tin kỹ thuật). Họ tên, địa chỉ, email, điện thoại, số giấy tờ... hiện nguyên văn.
DEFAULT_MASKED_CATEGORIES = frozenset({"credentials_secrets"})
_URL_SENSITIVE_COMPONENTS = ("userinfo",)  # P41: query không còn bị che hết; chỉ che khi khớp Rule nhóm khoá/mật khẩu
# P41: chỉ che giá trị query khi tên tham số trông như khoá/mật khẩu/token (NewsId, idFile... được giữ nguyên).
_SECRET_QUERY_NAME_RE = re.compile(
    r"token|secret|passw|pwd|api[-_]?key|access[-_]?key|private[-_]?key|auth|signature|session|credential|bearer|jwt"
    r"|^(key|sig|sid|pass|pw|apikey)$",
    re.IGNORECASE,
)
_PUBLIC_REVEAL_CATEGORIES = frozenset({"email_address", "phone_number"})
_PUBLIC_REVEAL_RULES = frozenset({"national_id.tax_id_labeled"})
_HTML_FILE_TYPES = frozenset({"html", "htm", "xhtml"})
_CONTENT_SCOPE_TARGETS = ("content", "metadata")
_EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
_ERROR_CODE_RE = re.compile(r"[a-z][a-z0-9_:]{0,63}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_WHITESPACE_RE = re.compile(r"\s+")

Clock = Callable[[], datetime]
IdFactory = Callable[[], str]


def _default_clock() -> datetime:
    return datetime.now(timezone.utc)


def _default_id() -> str:
    return str(uuid.uuid4())


# --------------------------------------------------------------------------- chính sách


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class EvidencePolicy:
    """Chính sách lưu giá trị và ngữ cảnh của evidence."""

    max_value_chars: int = 200
    context_chars: int = 40
    reveal_ratio: float = 0.3
    max_revealed: int = 6
    credential_head_max: int = 4
    masked_categories: frozenset[str] = DEFAULT_MASKED_CATEGORIES
    # P37: email/điện thoại/mã số thuế nằm trong nội dung một trang HTML được hiển thị nguyên văn
    # (thông tin công khai của trang). Cùng loại thông tin trong tệp tài liệu, URL hay metadata vẫn bị che.
    reveal_public_page_values: bool = True

    def __post_init__(self) -> None:
        if not _is_int(self.max_value_chars) or not 1 <= self.max_value_chars <= MAX_VALUE_DISPLAY:
            raise ValueError(f"max_value_chars must be an integer in 1..{MAX_VALUE_DISPLAY}")
        if not _is_int(self.context_chars) or not 0 <= self.context_chars <= MAX_CONTEXT_CHARS:
            raise ValueError(f"context_chars must be an integer in 0..{MAX_CONTEXT_CHARS}")
        ratio = self.reveal_ratio
        if isinstance(ratio, bool) or not isinstance(ratio, (int, float)) or not 0 < ratio <= 0.5:
            raise ValueError("reveal_ratio must be a number in (0, 0.5]")
        if not _is_int(self.max_revealed) or self.max_revealed < 1:
            raise ValueError("max_revealed must be a positive integer")
        if not _is_int(self.credential_head_max) or self.credential_head_max < 1:
            raise ValueError("credential_head_max must be a positive integer")
        if not isinstance(self.reveal_public_page_values, bool):
            raise TypeError("reveal_public_page_values must be a bool")
        categories = self.masked_categories
        if not isinstance(categories, frozenset) or not all(isinstance(c, str) for c in categories):
            raise TypeError("masked_categories must be a frozenset of str")


DEFAULT_POLICY = EvidencePolicy()


# --------------------------------------------------------------------------- che giá trị


def mask_value(value: str, *, credential: bool = False, policy: EvidencePolicy = DEFAULT_POLICY) -> str:
    """Che một phần giá trị, giữ nguyên độ dài; không bao giờ trả lại nguyên văn giá trị khác rỗng."""
    if not isinstance(value, str):
        raise TypeError("value must be a str")
    n = len(value)
    if n == 0:
        return ""
    if not credential and _EMAIL_RE.fullmatch(value):
        local, domain = value.rsplit("@", 1)
        keep = min(2, len(local) - 1)
        return local[:keep] + MASK_CHAR * (len(local) - keep) + "@" + domain
    revealed = min(policy.max_revealed, max(1, int(n * policy.reveal_ratio + 1e-9)))
    revealed = min(revealed, n - 1)
    if credential:
        head = min(policy.credential_head_max, revealed)
        tail = 1 if (n > 12 and revealed > head) else 0
    else:
        head = (revealed + 1) // 2
        tail = revealed // 2
    middle = MASK_CHAR * (n - head - tail)
    return value[:head] + middle + (value[n - tail :] if tail else "")


def _limit(text: str, max_chars: int) -> tuple[str, bool]:
    if len(text) <= max_chars:
        return text, False
    return text[:max_chars] + ELLIPSIS, True


def redact_url(url: str | None) -> str | None:
    """Che userinfo và giá trị query có tên giống khoá/mật khẩu/token, bỏ fragment; path và tham số thường giữ nguyên."""
    if url is None:
        return None
    if not isinstance(url, str):
        raise TypeError("url must be a str or None")
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[unparseable_url]"
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "***@" + netloc.rsplit("@", 1)[1]
    query = ""
    if parts.query:
        pieces = []
        for piece in parts.query.split("&"):
            name, sep, _value = piece.partition("=")
            if sep and _SECRET_QUERY_NAME_RE.search(name):
                pieces.append(name + "=***")
            else:
                pieces.append(piece)
        query = "&".join(pieces)
    out = ""
    if parts.scheme:
        out += parts.scheme + ":"
    if parts.netloc or parts.scheme in ("http", "https", "ftp"):
        out += "//" + netloc
    out += parts.path
    if parts.query:
        out += "?" + query
    return out


# --------------------------------------------------------------------------- kiểm tra kiểu


def _require_keys(data: Any, name: str, required: Sequence[str]) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise TypeError(f"{name} must be a mapping")
    unknown = set(data) - set(required)
    if unknown:
        raise ValueError(f"{name}: unknown keys {sorted(map(str, unknown))}")
    missing = [key for key in required if key not in data]
    if missing:
        raise ValueError(f"{name}: missing keys {missing}")
    return data


def _str(value: Any, name: str, *, nullable: bool = False, non_empty: bool = False) -> None:
    if value is None and nullable:
        return
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str" + (" or None" if nullable else ""))
    if non_empty and not value:
        raise ValueError(f"{name} must not be empty")


def _bool(value: Any, name: str) -> None:
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be a bool")


def _int(value: Any, name: str, *, minimum: int = 0) -> None:
    if not _is_int(value):
        raise TypeError(f"{name} must be an int")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")


def _str_tuple(value: Any, name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise TypeError(f"{name} must be a list of str")
    for item in value:
        if not isinstance(item, str):
            raise TypeError(f"{name} must be a list of str")
    return tuple(value)


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(v) for v in value]
    return value


def _check_json_value(value: Any, name: str) -> None:
    if value is None or isinstance(value, (str, bool, int, float)):
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{name} keys must be str")
            _check_json_value(item, name)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_json_value(item, name)
        return
    raise TypeError(f"{name} must contain only JSON values")


# --------------------------------------------------------------------------- mô hình


@dataclass(frozen=True)
class RuleRef:
    """Tham chiếu tới Rule đã tạo kết quả. ``confidence_hint`` chỉ là gợi ý của Rule."""

    rule_id: str
    rule_version: int
    category_id: str
    evidence_type: str | None
    confidence_hint: str
    sensitive_value: bool

    def __post_init__(self) -> None:
        _str(self.rule_id, "rule.rule_id", non_empty=True)
        _int(self.rule_version, "rule.rule_version", minimum=1)
        _str(self.category_id, "rule.category_id", non_empty=True)
        _str(self.evidence_type, "rule.evidence_type", nullable=True)
        _str(self.confidence_hint, "rule.confidence_hint", non_empty=True)
        _bool(self.sensitive_value, "rule.sensitive_value")

    _KEYS = ("rule_id", "rule_version", "category_id", "evidence_type", "confidence_hint", "sensitive_value")

    def to_dict(self) -> dict[str, Any]:
        return {key: getattr(self, key) for key in self._KEYS}

    @classmethod
    def from_dict(cls, data: Any) -> "RuleRef":
        _require_keys(data, "rule", cls._KEYS)
        return cls(**{key: data[key] for key in cls._KEYS})


@dataclass(frozen=True)
class ResourceRef:
    """Tham chiếu tới tài nguyên; URL đã được che (``redact_url``); không có đường dẫn file."""

    resource_id: str
    source_url: str | None
    final_url: str | None
    file_name: str | None
    file_type: str | None
    mime_type: str | None
    content_hash: str | None

    def __post_init__(self) -> None:
        _str(self.resource_id, "resource.resource_id", non_empty=True)
        for name in ("source_url", "final_url", "file_name", "file_type", "mime_type", "content_hash"):
            _str(getattr(self, name), f"resource.{name}", nullable=True)

    _KEYS = ("resource_id", "source_url", "final_url", "file_name", "file_type", "mime_type", "content_hash")

    def to_dict(self) -> dict[str, Any]:
        return {key: getattr(self, key) for key in self._KEYS}

    @classmethod
    def from_dict(cls, data: Any) -> "ResourceRef":
        _require_keys(data, "resource", cls._KEYS)
        return cls(**{key: data[key] for key in cls._KEYS})


@dataclass(frozen=True)
class ScanInfo:
    """Trạng thái quét của Rule và của nội dung; ``coverage_applies`` cho biết Rule có phụ thuộc nội dung."""

    status: str
    reasons: tuple[str, ...]
    coverage: str
    coverage_reasons: tuple[str, ...]
    coverage_applies: bool
    rejected_count: int
    rejected_by: Mapping[str, int]
    validators_complete: bool

    def __post_init__(self) -> None:
        if self.status not in SCAN_STATUSES:
            raise ValueError(f"scan.status must be one of {SCAN_STATUSES}")
        if self.coverage not in COVERAGE_VALUES:
            raise ValueError(f"scan.coverage must be one of {COVERAGE_VALUES}")
        object.__setattr__(self, "reasons", _str_tuple(self.reasons, "scan.reasons"))
        object.__setattr__(self, "coverage_reasons", _str_tuple(self.coverage_reasons, "scan.coverage_reasons"))
        _bool(self.coverage_applies, "scan.coverage_applies")
        _int(self.rejected_count, "scan.rejected_count")
        _bool(self.validators_complete, "scan.validators_complete")
        if not isinstance(self.rejected_by, Mapping):
            raise TypeError("scan.rejected_by must be a mapping")
        for key, count in self.rejected_by.items():
            _str(key, "scan.rejected_by key", non_empty=True)
            _int(count, "scan.rejected_by value", minimum=1)
        object.__setattr__(self, "rejected_by", MappingProxyType(dict(self.rejected_by)))

    @property
    def exhaustive(self) -> bool:
        """Quét đầy đủ: Rule quét hết và (nếu Rule phụ thuộc nội dung) nội dung được quét đầy đủ."""
        if self.status != STATUS_COMPLETE:
            return False
        return self.coverage == "complete" or not self.coverage_applies

    _KEYS = (
        "status",
        "reasons",
        "coverage",
        "coverage_reasons",
        "coverage_applies",
        "rejected_count",
        "rejected_by",
        "validators_complete",
    )

    def to_dict(self) -> dict[str, Any]:
        out = {key: getattr(self, key) for key in self._KEYS}
        out["reasons"] = list(self.reasons)
        out["coverage_reasons"] = list(self.coverage_reasons)
        out["rejected_by"] = dict(self.rejected_by)
        return out

    @classmethod
    def from_dict(cls, data: Any) -> "ScanInfo":
        _require_keys(data, "scan", cls._KEYS)
        return cls(**{key: data[key] for key in cls._KEYS})


@dataclass(frozen=True)
class DetectionEvidence:
    """Một lần khớp. Giá trị đã che/cắt; vị trí tính trên chuỗi mục đã NFC (``position_basis``)."""

    origin: str
    target: str
    component: str | None
    location: Mapping[str, Any]
    start: int
    end: int
    position_basis: str
    value_display: str
    value_length: int
    value_masked: bool
    value_truncated: bool
    context_before: str
    context_after: str
    validation: str
    validation_reasons: tuple[str, ...]
    content_id: str | None
    fingerprint: str | None

    def __post_init__(self) -> None:
        if self.origin not in ORIGINS:
            raise ValueError(f"evidence.origin must be one of {ORIGINS}")
        _str(self.target, "evidence.target", non_empty=True)
        _str(self.component, "evidence.component", nullable=True)
        if not isinstance(self.location, Mapping):
            raise TypeError("evidence.location must be a mapping")
        _check_json_value(self.location, "evidence.location")
        object.__setattr__(self, "location", _freeze(self.location))
        _int(self.start, "evidence.start")
        _int(self.end, "evidence.end")
        if self.position_basis != POSITION_BASIS:
            raise ValueError(f"evidence.position_basis must be {POSITION_BASIS!r}")
        _str(self.value_display, "evidence.value_display", non_empty=True)
        _int(self.value_length, "evidence.value_length", minimum=1)
        _bool(self.value_masked, "evidence.value_masked")
        _bool(self.value_truncated, "evidence.value_truncated")
        if self.value_length != self.end - self.start:
            raise ValueError("evidence.value_length must equal end - start")
        if self.value_truncated:
            if not self.value_display.endswith(ELLIPSIS) or len(self.value_display) > MAX_VALUE_DISPLAY + 1:
                raise ValueError("a truncated value_display must end with an ellipsis and fit the limit")
            if len(self.value_display) - 1 >= self.value_length:
                raise ValueError("value_truncated is inconsistent with value_length")
        elif len(self.value_display) != self.value_length:
            raise ValueError("value_display length must equal value_length unless truncated")
        for name in ("context_before", "context_after"):
            _str(getattr(self, name), f"evidence.{name}")
            if len(getattr(self, name)) > MAX_CONTEXT_CHARS:
                raise ValueError(f"evidence.{name} exceeds {MAX_CONTEXT_CHARS} characters")
        if self.validation not in VALIDATION_VALUES:
            raise ValueError(f"evidence.validation must be one of {VALIDATION_VALUES}")
        object.__setattr__(self, "validation_reasons", _str_tuple(self.validation_reasons, "evidence.validation_reasons"))
        _str(self.content_id, "evidence.content_id", nullable=True)
        _str(self.fingerprint, "evidence.fingerprint", nullable=True)
        if self.fingerprint is not None and not _HEX64_RE.fullmatch(self.fingerprint):
            raise ValueError("evidence.fingerprint must be 64 lowercase hex characters")

    _KEYS = (
        "origin",
        "target",
        "component",
        "location",
        "start",
        "end",
        "position_basis",
        "value_display",
        "value_length",
        "value_masked",
        "value_truncated",
        "context_before",
        "context_after",
        "validation",
        "validation_reasons",
        "content_id",
        "fingerprint",
    )

    def to_dict(self) -> dict[str, Any]:
        out = {key: getattr(self, key) for key in self._KEYS}
        out["location"] = _thaw(self.location)
        out["validation_reasons"] = list(self.validation_reasons)
        return out

    @classmethod
    def from_dict(cls, data: Any) -> "DetectionEvidence":
        _require_keys(data, "evidence", cls._KEYS)
        return cls(**{key: data[key] for key in cls._KEYS})


@dataclass(frozen=True)
class DetectionResult:
    """Kết quả của một Rule trên một tài nguyên."""

    schema_version: str
    result_id: str
    rule: RuleRef
    resource: ResourceRef
    status: str
    scan: ScanInfo | None
    skip_reason: str | None
    error_code: str | None
    evidence: tuple[DetectionEvidence, ...]
    evaluated_at: str

    def __post_init__(self) -> None:
        if self.schema_version != SCHEMA_VERSION:
            raise ValueError(f"schema_version must be {SCHEMA_VERSION!r}")
        _str(self.result_id, "result_id", non_empty=True)
        if not isinstance(self.rule, RuleRef):
            raise TypeError("rule must be a RuleRef")
        if not isinstance(self.resource, ResourceRef):
            raise TypeError("resource must be a ResourceRef")
        if self.status not in RESULT_STATUSES:
            raise ValueError(f"status must be one of {RESULT_STATUSES}")
        if self.scan is not None and not isinstance(self.scan, ScanInfo):
            raise TypeError("scan must be a ScanInfo or None")
        _str(self.skip_reason, "skip_reason", nullable=True)
        _str(self.error_code, "error_code", nullable=True)
        if isinstance(self.evidence, (str, bytes)) or not isinstance(self.evidence, (list, tuple)):
            raise TypeError("evidence must be a sequence of DetectionEvidence")
        for item in self.evidence:
            if not isinstance(item, DetectionEvidence):
                raise TypeError("evidence must be a sequence of DetectionEvidence")
        object.__setattr__(self, "evidence", tuple(self.evidence))
        self._check_evaluated_at()
        self._check_status_invariants()

    def _check_evaluated_at(self) -> None:
        _str(self.evaluated_at, "evaluated_at", non_empty=True)
        try:
            moment = datetime.fromisoformat(self.evaluated_at)
        except ValueError as exc:
            raise ValueError("evaluated_at must be an ISO 8601 timestamp") from exc
        offset = moment.utcoffset()
        if offset is None or offset.total_seconds() != 0:
            raise ValueError("evaluated_at must be in UTC (+00:00)")

    def _check_status_invariants(self) -> None:
        status = self.status
        if (status == STATUS_MATCHED) != bool(self.evidence):
            raise ValueError("evidence must be non-empty if and only if status is 'matched'")
        if status == STATUS_SKIPPED:
            if not self.skip_reason:
                raise ValueError("a skipped result requires skip_reason")
        elif self.skip_reason is not None:
            raise ValueError("skip_reason is only allowed when status is 'skipped'")
        if status == STATUS_ERROR:
            if self.error_code is None or not _ERROR_CODE_RE.fullmatch(self.error_code):
                raise ValueError("an error result requires a short error_code")
        elif self.error_code is not None:
            raise ValueError("error_code is only allowed when status is 'error'")
        if status in (STATUS_SKIPPED, STATUS_ERROR):
            if self.scan is not None:
                raise ValueError("scan must be None for skipped and error results")
            return
        if self.scan is None:
            raise ValueError("scan is required for matched, not_matched and incomplete results")
        if status == STATUS_NOT_MATCHED and not self.scan.exhaustive:
            raise ValueError("not_matched requires an exhaustive scan")
        if status == STATUS_INCOMPLETE and self.scan.exhaustive:
            raise ValueError("incomplete requires a non-exhaustive scan")

    _KEYS = (
        "schema_version",
        "result_id",
        "rule",
        "resource",
        "status",
        "scan",
        "skip_reason",
        "error_code",
        "evidence",
        "evaluated_at",
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "result_id": self.result_id,
            "rule": self.rule.to_dict(),
            "resource": self.resource.to_dict(),
            "status": self.status,
            "scan": None if self.scan is None else self.scan.to_dict(),
            "skip_reason": self.skip_reason,
            "error_code": self.error_code,
            "evidence": [item.to_dict() for item in self.evidence],
            "evaluated_at": self.evaluated_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "DetectionResult":
        _require_keys(data, "detection_result", cls._KEYS)
        scan = data["scan"]
        evidence = data["evidence"]
        if isinstance(evidence, (str, bytes)) or not isinstance(evidence, (list, tuple)):
            raise TypeError("evidence must be a list")
        return cls(
            schema_version=data["schema_version"],
            result_id=data["result_id"],
            rule=RuleRef.from_dict(data["rule"]),
            resource=ResourceRef.from_dict(data["resource"]),
            status=data["status"],
            scan=None if scan is None else ScanInfo.from_dict(scan),
            skip_reason=data["skip_reason"],
            error_code=data["error_code"],
            evidence=tuple(DetectionEvidence.from_dict(item) for item in evidence),
            evaluated_at=data["evaluated_at"],
        )


# --------------------------------------------------------------------------- dựng kết quả


def _rule_ref(rule: Any) -> RuleRef:
    return RuleRef(
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        category_id=rule.category_id,
        evidence_type=getattr(rule, "evidence_type", None),
        confidence_hint=rule.confidence_hint,
        sensitive_value=rule.evidence.sensitive_value,
    )


def _resource_ref(detection_input: DetectionInput) -> ResourceRef:
    return ResourceRef(
        resource_id=detection_input.resource_id,
        source_url=redact_url(detection_input.source_url),
        final_url=redact_url(detection_input.final_url),
        file_name=detection_input.local_file_name,
        file_type=detection_input.file_type,
        mime_type=detection_input.mime_type,
        content_hash=detection_input.content_hash,
    )


def _evaluated_at(clock: Clock) -> str:
    moment = clock()
    if not isinstance(moment, datetime) or moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("clock must return a timezone-aware datetime")
    return moment.astimezone(timezone.utc).isoformat()


def _item_key(item: Any) -> tuple[Any, ...]:
    return (item.origin, item.target, item.component, json.dumps(_thaw(item.location), sort_keys=True, default=str))


def _is_html_page(detection_input: DetectionInput) -> bool:
    file_type = (detection_input.file_type or "").lower()
    if file_type:
        return file_type in _HTML_FILE_TYPES
    return (detection_input.mime_type or "").lower().startswith("text/html")


def _is_masked_rule(rule: Any, policy: EvidencePolicy, detection_input: DetectionInput | None = None, item: Any = None) -> bool:
    if (
        policy.reveal_public_page_values
        and detection_input is not None
        and item is not None
        and item.origin == ORIGIN_CONTENT
        and (rule.category_id in _PUBLIC_REVEAL_CATEGORIES or rule.rule_id in _PUBLIC_REVEAL_RULES)
        and _is_html_page(detection_input)
    ):
        return False
    return rule.category_id in policy.masked_categories


def _is_url_sensitive(item: Any) -> bool:
    return item.origin == ORIGIN_URL and item.component in _URL_SENSITIVE_COMPONENTS


@dataclass(frozen=True)
class _Span:
    start: int
    end: int
    credential: bool


def _collect_spans(
    validation_results: Sequence[ValidationResult],
    rules: Mapping[str, Any],
    policy: EvidencePolicy,
    detection_input: DetectionInput | None = None,
) -> dict[tuple[Any, ...], list[_Span]]:
    spans: dict[tuple[Any, ...], list[_Span]] = {}
    for result in validation_results:
        rule = rules[result.rule_id]
        credential = rule.category_id == CREDENTIALS_CATEGORY
        for validated in result.matches:
            raw = validated.match
            if not _is_masked_rule(rule, policy, detection_input, raw.item):
                continue
            spans.setdefault(_item_key(raw.item), []).append(_Span(raw.start, raw.end, credential))
    return spans


def _merge(spans: Sequence[_Span]) -> list[tuple[int, int, bool, bool]]:
    """Gộp các đoạn chồng nhau: (start, end, credential, là_một_đoạn_đơn); đoạn gộp bị che hết."""
    groups: list[list[Any]] = []
    for span in sorted(spans, key=lambda s: (s.start, s.end)):
        if groups and span.start < groups[-1][1]:
            groups[-1][1] = max(groups[-1][1], span.end)
            groups[-1][3] = False
        else:
            groups.append([span.start, span.end, span.credential, True])
    return [(g[0], g[1], g[2], g[3]) for g in groups]


def _masked_slice(text: str, lo: int, hi: int, spans: Sequence[_Span], policy: EvidencePolicy) -> str:
    """Cắt ``text[lo:hi]`` sau khi che mọi đoạn nhạy cảm (phép che giữ nguyên độ dài)."""
    relevant = [s for s in spans if s.start < hi and s.end > lo]
    if not relevant:
        return text[lo:hi]
    groups = _merge(relevant)
    left = min(lo, groups[0][0])
    right = max(hi, groups[-1][1])
    pieces: list[str] = []
    cursor = left
    for start, end, credential, single in groups:
        pieces.append(text[cursor:start])
        value = text[start:end]
        pieces.append(mask_value(value, credential=credential, policy=policy) if single else MASK_CHAR * len(value))
        cursor = end
    pieces.append(text[cursor:right])
    return "".join(pieces)[lo - left : hi - left]


def _tidy(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text)


def _fingerprint(rule: Any, detection_input: DetectionInput, match: Any) -> str | None:
    content_hash = detection_input.content_hash
    if content_hash is None:
        return None
    item = match.item
    material = "|".join(
        (
            rule.rule_id,
            str(rule.rule_version),
            content_hash,
            item.origin,
            item.target,
            item.component or "",
            json.dumps(_thaw(item.location), sort_keys=True, default=str),
            str(match.start),
            str(match.end),
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _build_evidence(
    validated: ValidatedMatch,
    rule: Any,
    detection_input: DetectionInput,
    spans: Mapping[tuple[Any, ...], list[_Span]],
    policy: EvidencePolicy,
    content_ids: Mapping[int, str] | None,
) -> DetectionEvidence:
    raw = validated.match
    item = raw.item
    text = item.text
    own = [s for s in spans.get(_item_key(item), []) if s.start < raw.end and s.end > raw.start]
    # ``own`` gồm cả lần khớp này nếu Rule thuộc nhóm nhạy cảm và mọi lần khớp nhạy cảm chồng lên
    # nó (tránh làm lộ giá trị đó qua một Rule không nhạy cảm); userinfo/query của URL luôn bị che.
    masked = _is_url_sensitive(item) or bool(own)
    credential = any(s.credential for s in own)
    value = text[raw.start : raw.end]
    shown = mask_value(value, credential=credential, policy=policy) if masked else value
    display, truncated = _limit(shown, policy.max_value_chars)
    if _is_url_sensitive(item):
        before = after = ""
    else:
        item_spans = spans.get(_item_key(item), [])
        window = policy.context_chars
        before = _tidy(_masked_slice(text, max(0, raw.start - window), raw.start, item_spans, policy))
        after = _tidy(_masked_slice(text, raw.end, min(len(text), raw.end + window), item_spans, policy))
    content_id = None
    unit_index = item.location.get("unit_index")
    if content_ids is not None and isinstance(unit_index, int):
        content_id = content_ids.get(unit_index)
    return DetectionEvidence(
        origin=item.origin,
        target=item.target,
        component=item.component,
        location=item.location,
        start=raw.start,
        end=raw.end,
        position_basis=POSITION_BASIS,
        value_display=display,
        value_length=len(value),
        value_masked=masked,
        value_truncated=truncated,
        context_before=before,
        context_after=after,
        validation=validated.validation,
        validation_reasons=validated.reasons,
        content_id=content_id,
        fingerprint=_fingerprint(rule, detection_input, raw),
    )


def _scan_info(validation: ValidationResult, plan: ScanPlan, rule: Any) -> ScanInfo:
    applies = any(scope.target in _CONTENT_SCOPE_TARGETS for scope in rule.scope)
    return ScanInfo(
        status=validation.status,
        reasons=validation.scan_reasons,
        coverage=plan.coverage,
        coverage_reasons=plan.reasons,
        coverage_applies=applies,
        rejected_count=validation.rejected_count,
        rejected_by=dict(validation.rejected_by),
        validators_complete=validation.validators_complete,
    )


def build_detection_results(
    detection_input: DetectionInput,
    plan: ScanPlan,
    validation_results: Sequence[ValidationResult],
    rules: Sequence[Any],
    *,
    policy: EvidencePolicy = DEFAULT_POLICY,
    content_ids: Mapping[int, str] | None = None,
    clock: Clock = _default_clock,
    id_factory: IdFactory = _default_id,
) -> tuple[DetectionResult, ...]:
    """Dựng một ``DetectionResult`` cho mỗi Rule áp dụng được rồi một cho mỗi Rule bị bỏ qua.

    ``ValueError`` nếu thiếu Rule, thiếu/trùng/thừa kết quả validator; ``TypeError`` nếu sai kiểu.
    """
    if not isinstance(detection_input, DetectionInput):
        raise TypeError("detection_input must be a DetectionInput")
    if not isinstance(plan, ScanPlan):
        raise TypeError("plan must be a ScanPlan")
    if not isinstance(policy, EvidencePolicy):
        raise TypeError("policy must be an EvidencePolicy")
    if isinstance(rules, (str, bytes)) or isinstance(validation_results, (str, bytes)):
        raise TypeError("rules and validation_results must be sequences")
    rule_map = {rule.rule_id: rule for rule in rules}
    needed = list(plan.applicable_rule_ids) + [skip.rule_id for skip in plan.skipped]
    for rule_id in needed:
        if rule_id not in rule_map:
            raise ValueError(f"rule not provided: {rule_id}")
    by_rule: dict[str, ValidationResult] = {}
    for result in validation_results:
        if result.rule_id in by_rule:
            raise ValueError(f"duplicate validation result: {result.rule_id}")
        if result.rule_id not in plan.applicable_rule_ids:
            raise ValueError(f"validation result for a rule that is not applicable: {result.rule_id}")
        by_rule[result.rule_id] = result
    for rule_id in plan.applicable_rule_ids:
        if rule_id not in by_rule:
            raise ValueError(f"missing validation result: {rule_id}")

    resource = _resource_ref(detection_input)
    evaluated_at = _evaluated_at(clock)
    spans = _collect_spans(validation_results, rule_map, policy, detection_input)
    out: list[DetectionResult] = []
    for rule_id in plan.applicable_rule_ids:
        rule = rule_map[rule_id]
        validation = by_rule[rule_id]
        scan = _scan_info(validation, plan, rule)
        evidence = tuple(
            _build_evidence(validated, rule, detection_input, spans, policy, content_ids)
            for validated in validation.matches
        )
        if evidence:
            status = STATUS_MATCHED
        elif scan.exhaustive:
            status = STATUS_NOT_MATCHED
        else:
            status = STATUS_INCOMPLETE
        out.append(
            DetectionResult(
                schema_version=SCHEMA_VERSION,
                result_id=id_factory(),
                rule=_rule_ref(rule),
                resource=resource,
                status=status,
                scan=scan,
                skip_reason=None,
                error_code=None,
                evidence=evidence,
                evaluated_at=evaluated_at,
            )
        )
    for skip in plan.skipped:
        out.append(
            DetectionResult(
                schema_version=SCHEMA_VERSION,
                result_id=id_factory(),
                rule=_rule_ref(rule_map[skip.rule_id]),
                resource=resource,
                status=STATUS_SKIPPED,
                scan=None,
                skip_reason=skip.reason,
                error_code=None,
                evidence=(),
                evaluated_at=evaluated_at,
            )
        )
    return tuple(out)


def build_error_result(
    rule: Any,
    detection_input: DetectionInput,
    error_code: str,
    *,
    clock: Clock = _default_clock,
    id_factory: IdFactory = _default_id,
) -> DetectionResult:
    """Kết quả ``error`` cho một Rule; chỉ mang mã lỗi ngắn, không mang nội dung ngoại lệ."""
    if not isinstance(detection_input, DetectionInput):
        raise TypeError("detection_input must be a DetectionInput")
    return DetectionResult(
        schema_version=SCHEMA_VERSION,
        result_id=id_factory(),
        rule=_rule_ref(rule),
        resource=_resource_ref(detection_input),
        status=STATUS_ERROR,
        scan=None,
        skip_reason=None,
        error_code=error_code,
        evidence=(),
        evaluated_at=_evaluated_at(clock),
    )
