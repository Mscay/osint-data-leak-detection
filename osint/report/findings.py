"""P31 – Analyzer lite + Finding: gộp kết quả P29 thành danh sách phát hiện (ứng viên).

Đầu vào là thư mục run của Detection (``run.json``, ``summary.json``, ``outcomes/*.json``). Module này
không đọc văn bản gốc, không dùng mạng, không ghi file (ghi file là việc của ``report_runner``).

Ba quy tắc gộp (thiết kế P31):

1. Chồng lấn: trong cùng một mục văn bản của một tài nguyên, các bằng chứng (của bất kỳ Rule nào) có vùng
   ``[start, end)`` chồng nhau thành một lần xuất hiện. Rule chính = vùng khớp dài hơn (cụ thể hơn), rồi độ
   tin cậy cao hơn, rồi ưu tiên khai báo trong ``RULE_PREFERENCE``, rồi ``rule_id``; các Rule còn lại vào
   ``also_matched``. Độ tin cậy của Finding vẫn là mức cao nhất trong các Rule đã gộp.
2. Trùng bản chiếu: cùng tài nguyên, cùng Rule chính, cùng giá trị (đã che) thành một Finding nhiều vị trí
   (ví dụ bản text và bản table của cùng một giá trị).
3. Trùng nội dung: các tài nguyên có cùng ``content_hash`` và cùng Rule chính, cùng giá trị thành một
   Finding nhiều tài nguyên.

Ngoài ba quy tắc: bằng chứng IP nằm ở thành phần host của chính URL của tài nguyên (địa chỉ máy chủ đang được
quét) không phải là phát hiện về dữ liệu, bị bỏ và được đếm trong ``dropped_own_host_ip``.

Giới hạn đã biết: giá trị trong dữ liệu đã bị che nên việc so giá trị dựa trên chuỗi đã che; hai giá trị
khác nhau nhưng che giống nhau có thể bị gộp. Độ chắc chắn lấy từ ``confidence_hint`` của Rule; mức nghiêm trọng (P42) theo loại dữ liệu
(``SEVERITY_BY_CATEGORY``/``SEVERITY_BY_RULE``); không có bước xác nhận đúng sai.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from ..detection.categories import CATEGORY_IDS, get_category, is_valid_category_id
from ..detection.detection_result import (
    STATUS_MATCHED,
    redact_url,
    DetectionEvidence,
    DetectionResult,
    ResourceRef,
    RuleRef,
)

SCHEMA_VERSION = "1.3"
MAX_RESOURCE_ISSUES = 300
MAX_OCCURRENCES_STORED = 50
UNVALIDATED = "unvalidated"

CONFIDENCE_RANK: Mapping[str, int] = {"high": 3, "medium": 2, "low": 1}
_RANK_LABEL = {3: "high", 2: "medium", 1: "low"}
# P42 – mức nghiêm trọng (tách khỏi độ chắc chắn). Độ chắc chắn = mẫu Rule khớp đáng tin đến đâu; mức nghiêm trọng =
# nếu đúng thì loại dữ liệu này nguy hiểm đến đâu. Mức theo danh mục, Rule có thể ghi đè.
SEVERITY_RANK: Mapping[str, int] = {"high": 3, "medium": 2, "low": 1}
SEVERITY_BY_CATEGORY: Mapping[str, str] = {
    "credentials_secrets": "high", "private_key_file": "high", "national_id": "high",
    "network_infrastructure": "medium", "hostname": "medium", "internal_path": "medium", "ip_address": "medium",
    "configuration_file": "medium", "backup_file": "medium", "archive_file": "medium", "database_dump": "medium",
    "log_file": "medium", "git_metadata": "medium",
    "personal_information": "low", "email_address": "low", "phone_number": "low", "domain_subdomain": "low",
}
SEVERITY_BY_RULE: Mapping[str, str] = {
    "personal_information.bank_account_labeled": "high",
    "personal_information.payment_card_number": "high",
    "national_id.tax_id_labeled": "low",
    "domain_subdomain.service_labeled_subdomain": "medium",
}
_PRIORITY_RANK = {"P1": 1, "P2": 2, "P3": 3}
# Chỉ dùng khi hai Rule khớp cùng vùng và cùng độ tin cậy: số lớn hơn được chọn làm Rule chính.
# jwt là dạng đã kiểm cấu trúc của token mang (bearer_token) nên cụ thể hơn.
RULE_PREFERENCE: Mapping[str, int] = {"credentials_secrets.jwt": 1}

# P36 – phân loại ý định công khai. Email, điện thoại, tên miền và mã số thuế nằm trong nội dung nhìn thấy của một
# trang web thường là thông tin công khai có chủ đích (liên hệ, liên kết...): xếp vào "public_info" (tham khảo).
# Mọi thứ khác, hoặc cùng loại nhưng ở vị trí bất thường, xếp vào "exposure" (nghi lộ lọt, xem trước).
TIER_EXPOSURE = "exposure"
TIER_PUBLIC = "public_info"
PUBLIC_INFO_CATEGORIES = frozenset({"email_address", "phone_number", "domain_subdomain"})
# P51: họ tên/ngày sinh/quê quán kèm nhãn trong nội dung một trang web thường là danh sách công khai có chủ đích
# (đại biểu, lãnh đạo, cán bộ). Trong tệp tài liệu, URL hay metadata vẫn là nghi lộ lọt.
PUBLIC_INFO_RULES = frozenset({"national_id.tax_id_labeled", "personal_information.labeled_field"})
# Rule thuộc nhóm "công khai" theo danh mục nhưng bản chất là tín hiệu lộ lọt (nhãn staging/dev/admin/vpn/git...).
EXPOSURE_RULES = frozenset({"domain_subdomain.service_labeled_subdomain"})
_PAGE_FILE_TYPES = frozenset({"html", "htm", "xhtml"})
_NON_PAGE_SUFFIXES = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv", ".json", ".xml", ".txt", ".log", ".sql",
    ".bak", ".old", ".zip", ".rar", ".7z", ".tar", ".gz", ".env", ".ini", ".cfg", ".conf", ".yml", ".yaml",
)

Clock = Callable[[], datetime]


class ReportInputError(ValueError):
    """Thư mục run không đọc được hoặc có cấu trúc sai."""


def default_clock() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- đọc run


@dataclass(frozen=True)
class LoadedRun:
    """Nội dung đã đọc của một thư mục run."""

    run_dir: Path
    run_info: Mapping[str, Any]
    summary: Mapping[str, Any]
    results: tuple[DetectionResult, ...]
    outcome_files: int


def _read_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ReportInputError(f"missing file: {label}") from exc
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ReportInputError(f"cannot read {label}: {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise ReportInputError(f"{label} must be a JSON object")
    return data


def load_run(run_dir: Path) -> LoadedRun:
    """Đọc ``run.json``, ``summary.json`` và mọi ``outcomes/*.json`` (theo thứ tự tên file)."""
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        raise ReportInputError("run_dir is not a directory")
    run_info = _read_json_object(run_dir / "run.json", "run.json")
    summary = _read_json_object(run_dir / "summary.json", "summary.json")
    outcomes_dir = run_dir / "outcomes"
    if not outcomes_dir.is_dir():
        raise ReportInputError("missing directory: outcomes")
    results: list[DetectionResult] = []
    files = sorted(path for path in outcomes_dir.glob("*.json") if path.is_file())
    for path in files:
        data = _read_json_object(path, f"outcomes/{path.name}")
        raw_results = data.get("results")
        if not isinstance(raw_results, list):
            raise ReportInputError(f"outcomes/{path.name}: 'results' must be a list")
        for position, raw in enumerate(raw_results):
            try:
                results.append(DetectionResult.from_dict(raw))
            except (TypeError, ValueError) as exc:
                raise ReportInputError(f"outcomes/{path.name}: results[{position}] invalid: {exc}") from exc
    return LoadedRun(run_dir, run_info, summary, tuple(results), len(files))


# --------------------------------------------------------------------------- gộp


@dataclass(frozen=True)
class _Atom:
    rule: RuleRef
    resource: ResourceRef
    evidence: DetectionEvidence
    location: Mapping[str, Any]


@dataclass(frozen=True)
class _Occurrence:
    primary: _Atom
    atoms: tuple[_Atom, ...]


def _is_public_rule(rule: RuleRef) -> bool:
    if rule.rule_id in EXPOSURE_RULES:
        return False
    if rule.rule_id in PUBLIC_INFO_RULES:  # mã số thuế: rule đánh dấu nhạy cảm nhưng thường là thông tin công khai của tổ chức
        return True
    return not rule.sensitive_value and rule.category_id in PUBLIC_INFO_CATEGORIES


def _is_page_like(resource: ResourceRef) -> bool:
    """Trang web (HTML) thay vì tệp tài liệu/dữ liệu. Không rõ loại thì xét kiểu MIME rồi đuôi đường dẫn."""
    file_type = (resource.file_type or "").lower()
    if file_type:
        return file_type in _PAGE_FILE_TYPES
    if (resource.mime_type or "").lower().startswith("text/html"):
        return True
    url = resource.final_url or resource.source_url or ""
    try:
        path = urlsplit(url).path.lower()
    except ValueError:
        return True
    return not path.endswith(_NON_PAGE_SUFFIXES)


def classify_tier(occurrences: Sequence[_Occurrence]) -> tuple[str, str]:
    """(tier, lý do) của một Finding gồm các lần xuất hiện đã gộp."""
    primary = occurrences[0].primary
    if not _is_public_rule(primary.rule):
        return TIER_EXPOSURE, "category_exposure"
    for occ in occurrences:
        for atom in occ.atoms:
            if not _is_public_rule(atom.rule):
                return TIER_EXPOSURE, "also_matched_exposure"
    for occ in occurrences:
        if not _is_page_like(occ.primary.resource):
            return TIER_EXPOSURE, "non_page_resource"
        if occ.primary.evidence.origin != "content" and primary.rule.category_id != "domain_subdomain":
            return TIER_EXPOSURE, "non_content_origin"
    return TIER_PUBLIC, "visible_page_text"


def severity_of(category_id: str, rule_id: str) -> str:
    """Mức nghiêm trọng của một Rule: ghi đè theo Rule, nếu không thì theo danh mục, mặc định thấp."""
    return SEVERITY_BY_RULE.get(rule_id) or SEVERITY_BY_CATEGORY.get(category_id, "low")


def _rank(hint: str) -> int:
    return CONFIDENCE_RANK.get(hint, 1)


def _primary_key(atom: _Atom) -> tuple[int, int, int, str]:
    span = atom.evidence.end - atom.evidence.start
    return (-span, -_rank(atom.rule.confidence_hint), -RULE_PREFERENCE.get(atom.rule.rule_id, 0), atom.rule.rule_id)


def _item_key(atom: _Atom) -> tuple[Any, ...]:
    ev = atom.evidence
    return (
        atom.resource.resource_id,
        ev.origin,
        ev.target,
        ev.component,
        json.dumps(atom.location, sort_keys=True, default=str),
    )


def _is_own_host_ip(atom: _Atom) -> bool:
    """IP trùng với host của chính URL tài nguyên (địa chỉ máy chủ đang quét), không phải dữ liệu lộ ra."""
    ev = atom.evidence
    if atom.rule.category_id != "ip_address" or ev.origin != "url" or ev.component != "host":
        return False
    value = ev.value_display.strip("[]").lower()
    for url in (atom.resource.source_url, atom.resource.final_url):
        if not url:
            continue
        try:
            host = urlsplit(url).hostname
        except ValueError:
            continue
        if host is not None and host.lower() == value:
            return True
    return False


def _collect_atoms(results: Sequence[DetectionResult]) -> tuple[list[_Atom], int]:
    """Gom bằng chứng của các kết quả ``matched``; trả về (bằng chứng giữ lại, số IP host bị bỏ)."""
    atoms: list[_Atom] = []
    dropped = 0
    for result in results:
        if result.status != STATUS_MATCHED:
            continue
        for evidence in result.evidence:
            atom = _Atom(result.rule, result.resource, evidence, evidence.to_dict()["location"])
            if _is_own_host_ip(atom):
                dropped += 1
            else:
                atoms.append(atom)
    return atoms, dropped


def _clusters(atoms: Sequence[_Atom]) -> list[list[_Atom]]:
    ordered = sorted(atoms, key=lambda a: (a.evidence.start, -a.evidence.end, a.rule.rule_id))
    out: list[list[_Atom]] = []
    current: list[_Atom] = []
    current_end = -1
    for atom in ordered:
        if current and atom.evidence.start < current_end:
            current.append(atom)
            current_end = max(current_end, atom.evidence.end)
        else:
            if current:
                out.append(current)
            current = [atom]
            current_end = atom.evidence.end
    if current:
        out.append(current)
    return out


def _occurrences(atoms: Sequence[_Atom]) -> list[_Occurrence]:
    by_item: dict[tuple[Any, ...], list[_Atom]] = {}
    for atom in atoms:
        by_item.setdefault(_item_key(atom), []).append(atom)
    occurrences: list[_Occurrence] = []
    for group in by_item.values():
        for cluster in _clusters(group):
            primary = min(cluster, key=_primary_key)
            occurrences.append(_Occurrence(primary, tuple(cluster)))
    return occurrences


def _group_key(occ: _Occurrence) -> tuple[Any, ...]:
    primary = occ.primary
    if not primary.rule.sensitive_value:
        # Giá trị không nhạy cảm (email, điện thoại, tên miền...): cùng Rule + cùng giá trị -> một Finding cho mọi tài nguyên.
        scope: tuple[Any, ...] = ("any",)
    elif primary.resource.content_hash:
        scope = ("hash", primary.resource.content_hash)
    else:
        # Giá trị nhạy cảm đã che có thể trùng chuỗi dù khác giá trị thật: chỉ gộp khi cùng nội dung tệp.
        scope = ("resource", primary.resource.resource_id)
    return (scope, primary.rule.rule_id, primary.evidence.value_display)


def resource_label(resource: Mapping[str, Any]) -> str:
    """Nhãn đọc được của tài nguyên (URL đã che, hoặc tên tệp, hoặc mã)."""
    for key in ("final_url", "source_url", "file_name", "resource_id"):
        value = resource.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _category_info(category_id: str) -> tuple[str, str, int, int]:
    """(tên, nhóm, thứ hạng ưu tiên, thứ tự danh mục)."""
    if not is_valid_category_id(category_id):
        return category_id, "", 9, len(CATEGORY_IDS)
    category = get_category(category_id)
    return category.name, category.group, _PRIORITY_RANK.get(category.priority, 9), CATEGORY_IDS.index(category_id)


def _resource_dict(resource: ResourceRef) -> dict[str, Any]:
    return {
        "resource_id": resource.resource_id,
        "source_url": resource.source_url,
        "final_url": resource.final_url,
        "file_name": resource.file_name,
        "file_type": resource.file_type,
        "content_hash": resource.content_hash,
    }


def _occurrence_dict(occ: _Occurrence) -> dict[str, Any]:
    ev = occ.primary.evidence
    return {
        "resource_id": occ.primary.resource.resource_id,
        "origin": ev.origin,
        "target": ev.target,
        "component": ev.component,
        "location": dict(occ.primary.location),
        "start": ev.start,
        "end": ev.end,
    }


@dataclass(frozen=True)
class FindingSet:
    """Danh sách Finding (dạng dict, sẵn sàng ghi JSON) cùng số liệu gộp."""

    findings: tuple[dict[str, Any], ...]
    stats: Mapping[str, Any]


def build_findings(results: Sequence[DetectionResult]) -> FindingSet:
    """Gộp kết quả P29 theo ba quy tắc (P33: quy tắc 3 chỉ giữ phạm vi hash/tài nguyên cho Rule nhạy cảm); kết quả không ``matched`` bị bỏ qua (không phải phát hiện)."""
    atoms, dropped = _collect_atoms(results)
    occurrences = _occurrences(atoms)
    groups: dict[tuple[Any, ...], list[_Occurrence]] = {}
    for occ in occurrences:
        groups.setdefault(_group_key(occ), []).append(occ)

    drafts: list[dict[str, Any]] = []
    for occs in groups.values():
        first = occs[0]
        primary = first.primary
        all_atoms = [atom for occ in occs for atom in occ.atoms]
        rank = max(_rank(atom.rule.confidence_hint) for atom in all_atoms)
        resources: dict[str, dict[str, Any]] = {}
        for occ in occs:
            resources.setdefault(occ.primary.resource.resource_id, _resource_dict(occ.primary.resource))
        name, group = _category_info(primary.rule.category_id)[:2]
        tier, tier_reason = classify_tier(occs)
        severity = max(
            (severity_of(atom.rule.category_id, atom.rule.rule_id) for atom in all_atoms), key=SEVERITY_RANK.__getitem__
        )
        drafts.append(
            {
                "tier": tier,
                "tier_reason": tier_reason,
                "category_id": primary.rule.category_id,
                "category_name": name,
                "category_group": group,
                "rule_id": primary.rule.rule_id,
                "rule_version": primary.rule.rule_version,
                "evidence_type": primary.rule.evidence_type,
                "severity": severity,
                "confidence": _RANK_LABEL[rank],
                "sensitive_value": primary.rule.sensitive_value,
                "also_matched": sorted({atom.rule.rule_id for atom in all_atoms} - {primary.rule.rule_id}),
                "value_display": primary.evidence.value_display,
                "value_masked": primary.evidence.value_masked,
                "context_before": primary.evidence.context_before,
                "context_after": primary.evidence.context_after,
                "unvalidated": any(atom.evidence.validation == UNVALIDATED for atom in all_atoms),
                "resources": list(resources.values()),
                "occurrence_count": len(occs),
                "occurrences": [_occurrence_dict(occ) for occ in occs[:MAX_OCCURRENCES_STORED]],
                "occurrences_truncated": len(occs) > MAX_OCCURRENCES_STORED,
            }
        )

    def sort_key(item: Mapping[str, Any]) -> tuple[Any, ...]:
        prio, index = _category_info(item["category_id"])[2:]
        label = resource_label(item["resources"][0]) if item["resources"] else ""
        tier_rank = 0 if item["tier"] == TIER_EXPOSURE else 1
        return (
            tier_rank, -SEVERITY_RANK[item["severity"]], -CONFIDENCE_RANK[item["confidence"]], prio, index, label, item["rule_id"], item["value_display"]
        )

    drafts.sort(key=sort_key)
    width = max(3, len(str(len(drafts))))
    findings = tuple({"finding_id": f"F{number:0{width}d}", **draft} for number, draft in enumerate(drafts, start=1))
    stats = {
        "matched_results": sum(1 for result in results if result.status == STATUS_MATCHED),
        "evidence_total": len(atoms) + dropped,
        "evidence_kept": len(atoms),
        "dropped_own_host_ip": dropped,
        "occurrences": len(occurrences),
        "findings": len(findings),
        "merged_by_overlap": len(atoms) - len(occurrences),
        "merged_by_duplicate": len(occurrences) - len(findings),
        "by_confidence": {
            label: sum(1 for f in findings if f["confidence"] == label) for label in ("high", "medium", "low")
        },
        "by_severity": {
            label: sum(1 for f in findings if f["severity"] == label) for label in ("high", "medium", "low")
        },
        "exposure_by_severity": {
            label: sum(1 for f in findings if f["tier"] == TIER_EXPOSURE and f["severity"] == label)
            for label in ("high", "medium", "low")
        },
        "exposure_by_confidence": {
            label: sum(1 for f in findings if f["tier"] == TIER_EXPOSURE and f["confidence"] == label)
            for label in ("high", "medium", "low")
        },
        "by_category": dict(Counter(f["category_id"] for f in findings)),
        "by_tier": {tier: sum(1 for f in findings if f["tier"] == tier) for tier in (TIER_EXPOSURE, TIER_PUBLIC)},
        "resources_with_findings": len({r["resource_id"] for f in findings for r in f["resources"]}),
    }
    return FindingSet(findings, stats)


# --------------------------------------------------------------------------- tài liệu findings.json


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


# P48 – lý do tài nguyên chưa quét đầy đủ (chỉ mã cố định và loại nội dung đã làm sạch; không chép nguyên văn thông báo lỗi).
_CONTENT_TYPE_RE = re.compile(r"[A-Za-z0-9./+;=_ -]{1,80}")


def classify_collection_error(status: Any, error: Any) -> dict[str, Any] | None:
    """Thông báo lỗi của Collection -> ``{code, detail?}`` (mã cố định). Không có lỗi/trạng thái thành công -> None."""
    text = error if isinstance(error, str) else ""
    if not text and status in (None, "success"):
        return None
    out: dict[str, Any] = {"status": status if isinstance(status, str) else None}
    if text.startswith("unsupported content type:"):
        value = text.split(":", 1)[1].strip()
        out["code"] = "unsupported_content_type"
        out["detail"] = value if _CONTENT_TYPE_RE.fullmatch(value) else "unknown"
    elif text.startswith("URL is outside configured scope"):
        out["code"] = "out_of_scope"
    elif text.startswith("URL is blocked by robots.txt"):
        out["code"] = "robots_blocked"
    elif text.startswith("robots status is unknown"):
        out["code"] = "robots_unknown"
    elif text.startswith("Collection download limit reached"):
        out["code"] = "download_limit"
    elif text.startswith("Total download size limit reached"):
        out["code"] = "size_limit"
    elif text.startswith("Stopped by user"):
        out["code"] = "stopped_by_user"
    elif text.startswith("Not selected for download"):
        out["code"] = "not_selected"
    elif text.startswith("Download exceeded max_file_seconds"):
        out["code"] = "file_timeout"
    elif text.startswith("HTTP "):
        out["code"] = "http_error"
        digits = text[5:8]
        out["detail"] = digits if digits.isdigit() else None
    elif status == "too_large" or "max_file_size" in text or "max_total" in text:
        out["code"] = "too_large"
    elif text.startswith("request error"):
        out["code"] = "request_error"
    elif text.startswith("storage error"):
        out["code"] = "storage_error"
    else:
        out["code"] = "other"
    return out


def _collection_errors(info: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """URL (đã che) -> lý do không có nội dung, đọc từ ``collection_results.json`` đầu vào của lần chạy (nếu còn và khớp SHA-256)."""
    source = _mapping(info.get("input"))
    path, digest = source.get("path"), source.get("sha256")
    if not isinstance(path, str) or not path:
        return {}
    try:
        raw = Path(path).read_bytes()
        if isinstance(digest, str) and digest and hashlib.sha256(raw).hexdigest() != digest:
            return {}
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[str, dict[str, Any]] = {}
    records = data.get("resources") if isinstance(data, Mapping) else None
    for record in records if isinstance(records, list) else []:
        if not isinstance(record, Mapping):
            continue
        reason = classify_collection_error(record.get("collection_status"), record.get("error"))
        if reason is None:
            continue
        for key in ("source_url", "final_url"):
            url = record.get(key)
            if isinstance(url, str) and url:
                out.setdefault(redact_url(url) or url, reason)
    return out


def build_resource_issues(loaded: LoadedRun) -> dict[str, Any]:
    """Danh sách tài nguyên chưa quét đầy đủ kèm lý do (giới hạn ``MAX_RESOURCE_ISSUES``) và số kết quả Rule chưa đủ theo lý do."""
    errors = _collection_errors(loaded.run_info)
    issues: list[dict[str, Any]] = []
    seen: set[str] = set()
    url_by_id: dict[str, str] = {}
    incomplete: Counter[str] = Counter()
    for result in loaded.results:
        resource = result.resource
        rid = resource.resource_id
        url = resource.final_url or resource.source_url or resource.file_name or rid
        url_by_id.setdefault(rid, url)
        if result.status == "incomplete":
            reasons = result.scan.coverage_reasons or result.scan.reasons or ("unknown",)
            incomplete[reasons[0]] += 1
        if rid in seen or result.scan.coverage == "complete":
            continue
        seen.add(rid)
        issue: dict[str, Any] = {
            "kind": result.scan.coverage,
            "url": url,
            "reasons": list(result.scan.coverage_reasons),
        }
        why = errors.get(resource.source_url or "") or errors.get(resource.final_url or "")
        if why:
            issue["collection"] = why
        issues.append(issue)
    collection = _mapping(loaded.summary.get("collection"))
    for item in collection.get("not_attempted") or []:
        if not isinstance(item, Mapping):
            continue
        url = item.get("source_url") if isinstance(item.get("source_url"), str) else "(không rõ URL)"
        issue = {"kind": "not_attempted", "url": url, "reasons": [str(r) for r in item.get("reasons") or []]}
        why = errors.get(url)
        if why:
            issue["collection"] = why
        issues.append(issue)
    processing = _mapping(loaded.summary.get("processing"))
    for item in processing.get("non_success") or []:
        if not isinstance(item, Mapping):
            continue
        issues.append(
            {
                "kind": "processing",
                "url": url_by_id.get(str(item.get("resource_id")), "(không rõ URL)"),
                "reasons": [],
                "processing": item.get("processing"),
                "extraction": item.get("extraction"),
                "error_codes": [str(c) for c in item.get("error_codes") or []],
            }
        )
    return {
        "resource_issues": issues[:MAX_RESOURCE_ISSUES],
        "resource_issues_total": len(issues),
        "incomplete_by_reason": dict(incomplete),
    }


# P58: cờ trong ``scan.result`` làm lần quét KHÔNG đầy đủ (người dùng dừng, hết giờ, chạm trần). Thứ tự = thứ tự hiển thị.
SCAN_BLOCKER_FLAGS: tuple[tuple[str, str], ...] = (
    ("stopped_discovery", "scan:stopped_discovery"),
    ("discovery_time_limit_reached", "scan:discovery_time_limit"),
    ("stopped_preview", "scan:stopped_preview"),
    ("stopped_collection", "scan:stopped_collection"),
    ("size_limit_reached", "scan:size_limit"),
    ("request_budget_exhausted", "scan:request_budget"),
    ("url_budget_exhausted", "scan:url_budget"),
)


def scan_blockers(result: Mapping[str, Any] | None) -> list[str]:
    """Mã chặn do cách quét (không phải do engine), theo ``scan.result``; rỗng nếu quét không bị cắt giữa chừng."""
    data = result if isinstance(result, Mapping) else {}
    return [code for key, code in SCAN_BLOCKER_FLAGS if data.get(key) is True]


def build_document(
    loaded: LoadedRun,
    found: FindingSet,
    *,
    clock: Clock = default_clock,
    scan_info: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Dựng nội dung ``findings.json``. Không chứa giá trị nguyên văn (chỉ giá trị đã che từ P29).

    ``scan_info`` (tuỳ chọn, P40): cấu hình và kết quả quét (``config``, ``result``) do pipeline cung cấp; chỉ có số đếm và
    tham số, được ghi vào khoá ``scan`` (không có khoá này khi chạy báo cáo độc lập)."""
    moment = clock()
    if not isinstance(moment, datetime) or moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("clock must return a timezone-aware datetime")
    info, summary = loaded.run_info, loaded.summary
    engine = _mapping(summary.get("engine"))
    collection = _mapping(summary.get("collection"))
    processing = _mapping(summary.get("processing"))
    outcomes = _mapping(summary.get("outcomes"))
    rules = info.get("rules")
    notes: list[str] = []
    written = outcomes.get("written")
    if isinstance(written, int) and written != loaded.outcome_files:
        notes.append(f"outcomes_files_mismatch:{loaded.outcome_files}/{written}")
    blockers = summary.get("run_blockers")
    document: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": moment.astimezone(timezone.utc).isoformat(),
        "sensitive": True,
        "disclaimer": "candidates_not_verified",
        "run": {
            "run_id": info.get("run_id"),
            "mode": info.get("mode"),
            "target": info.get("target"),
            "started_at": info.get("started_at"),
            "finished_at": info.get("finished_at"),
            "input_sha256": _mapping(info.get("input")).get("sha256"),
            "rules_total": len(rules) if isinstance(rules, list) else None,
            "url_only": info.get("url_only"),
        },
        "coverage": {
            "run_fully_scanned": summary.get("run_fully_scanned"),
            "run_blockers": list(blockers) if isinstance(blockers, list) else [],
            "collection": dict(collection),
            "processing_non_success": len(processing.get("non_success") or []),
            "resources_scanned": engine.get("resources_scanned"),
            "results_total": engine.get("results_total"),
            "status_counts": dict(_mapping(engine.get("status_counts"))),
            "coverage_counts": dict(_mapping(engine.get("coverage_counts"))),
            **build_resource_issues(loaded),
            "rejected_matches": engine.get("rejected_matches"),
            "unvalidated_matches": engine.get("unvalidated_matches"),
        },
        "stats": dict(found.stats),
        "notes": notes,
        "findings": list(found.findings),
    }
    extra_blockers = scan_blockers(_mapping(scan_info.get("result"))) if scan_info is not None else []
    if extra_blockers:
        # P58: quét bị cắt giữa chừng (dừng, hết giờ, chạm trần) thì KHÔNG thể ghi "đã quét đầy đủ", dù engine đã quét hết dữ liệu có.
        coverage = document["coverage"]
        coverage["engine_fully_scanned"] = coverage["run_fully_scanned"]
        coverage["run_fully_scanned"] = False
        coverage["run_blockers"] = list(coverage["run_blockers"]) + [b for b in extra_blockers if b not in coverage["run_blockers"]]
    if scan_info is not None:
        document["scan"] = {
            "config": dict(_mapping(scan_info.get("config"))),
            "result": dict(_mapping(scan_info.get("result"))),
        }
        second = _mapping(scan_info.get("second_pass"))
        if second:
            document["scan"]["second_pass"] = {
                "focus_lines": [str(line) for line in second.get("focus_lines") or []],
                "source_job": str(second.get("source_job") or ""),
                "from_store": bool(second.get("from_store")),
            }
    return document
