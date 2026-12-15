# -*- coding: utf-8 -*-
"""Chấm TC14 từ kết quả đã có; không chạy quét.

Các mục cần đối chiếu thủ công được ghi trong score_detail.json. --review nhận
JSON với hai object: "items" ánh xạ mã mục tới true/false (đã báo hay chưa),
"evidence" ánh xạ mã bằng chứng tới "listed"/"outside". Không đưa dữ liệu
chưa kiểm chứng vào số chính thức.
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from osint.common_paths import STATIC_PATHS  # noqa: E402

ANSWER = Path(r"C:\tc14\bundle\answer_key\tc14_answer_key.csv")
RESOURCES = Path(r"C:\tc14\bundle\answer_key\tc14_resources.csv")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def nfc(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def url_path(url: str) -> str:
    return unquote(urlsplit(url).path) or "/"


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def categories(item: dict[str, str]) -> set[str]:
    group = item["nhom_du_lieu"].lower()
    if "đường dẫn nhạy cảm" in group:
        return {"configuration_file", "git_metadata", "backup_file", "database_dump", "internal_path"}
    if "địa chỉ nội bộ" in group:
        return {"ip_address", "network_infrastructure", "internal_path"}
    if "địa chỉ ip" in group:
        return {"ip_address"}
    if "tên máy" in group:
        return {"hostname", "domain_subdomain"}
    if "tên miền" in group:
        return {"domain_subdomain", "hostname"}
    if "điện thoại" in group:
        return {"phone_number"}
    if "email" in group and "mật khẩu" not in group:
        return {"email_address"}
    if "định danh" in group or "cccd" in group or "hộ chiếu" in group:
        return {"national_id"}
    if "họ tên" in group or "tác giả" in group or "địa chỉ cơ quan" in group or "ngân hàng" in group:
        return {"personal_information"}
    if "cấu hình thiết bị" in group:
        return {"network_infrastructure", "credentials_secrets"}
    if "xác thực" in group or "khóa" in group or "mật khẩu" in group:
        return {"credentials_secrets"}
    return set()


def load_findings(report_dir: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    document = read_json(report_dir / "findings.json")
    occurrences = []
    for finding in document["findings"]:
        refs = {r["resource_id"]: r for r in finding["resources"]}
        for index, occurrence in enumerate(finding["occurrences"]):
            ref = refs[occurrence["resource_id"]]
            occurrences.append({
                "id": f'{finding["finding_id"]}:{index}',
                "path": url_path(ref.get("final_url") or ref["source_url"]),
                "resource_id": occurrence["resource_id"],
                "finding": finding,
                "occurrence": occurrence,
            })
    return document, occurrences


def overlapping(text: str, value: str, start: Any, end: Any) -> bool:
    if not isinstance(start, int) or not isinstance(end, int):
        return False
    pattern = r"\s+".join(re.escape(part) for part in nfc(value).split())
    if not pattern:
        return False
    return any(start < match.end() and match.start() < end for match in re.finditer(pattern, nfc(text)))


def candidate(item: dict[str, str], entry: dict[str, Any], run_dir: Path) -> str:
    """Return hit, no, or review; do not infer a table row that was not recorded."""
    if entry["path"] != item["tai_nguyen"]:
        return "no"
    finding, occurrence = entry["finding"], entry["occurrence"]
    kind = item["loai"]
    if kind == "FOCUS":
        rules = [finding["rule_id"], *finding.get("also_matched", [])]
        expected = "focus_name_" if item["gia_tri"].lower() not in (".bak", ".tar") else "focus_ext_" + item["gia_tri"][1:]
        if not any(expected in rule for rule in rules):
            return "no"
    elif kind != "DECOY":
        allowed = categories(item)
        if not allowed:
            return "review"
        if finding["category_id"] not in allowed:
            if any(rule.split(".", 1)[0] in allowed for rule in finding.get("also_matched", [])):
                return "review"
            return "no"

    loc = occurrence.get("location") or {}
    origin = occurrence.get("origin")
    value = html.unescape(item["gia_tri"])
    if item["kieu_bo_cuc"] == "url":
        return "hit" if origin in ("url", "file_name") else "no"
    if origin == "metadata":
        field = str(loc.get("field", ""))
        if item["kieu_bo_cuc"] != "metadata":
            return "no"
        if "người sửa cuối" in item["vi_tri"] and not field.endswith("last_modified_by"):
            return "no"
        if "tác giả" in item["vi_tri"] and not field.endswith(("author", "creator")):
            return "no"
        processed_path = run_dir / "processing" / "resources" / f'{entry["resource_id"]}.json'
        if not processed_path.is_file():
            return "review"
        current: Any = read_json(processed_path)["metadata"]
        for part in field.split("."):
            if not isinstance(current, dict) or part not in current:
                return "review"
            current = current[part]
        if not isinstance(current, str):
            return "review"
        return "hit" if overlapping(current, value, occurrence.get("start"), occurrence.get("end")) else "no"
    if origin != "content":
        return "no"
    processed_path = run_dir / "processing" / "resources" / f'{entry["resource_id"]}.json'
    if not processed_path.is_file():
        return "review"
    units = read_json(processed_path)["content"]["units"]
    index = loc.get("unit_index")
    if not isinstance(index, int) or not 0 <= index < len(units):
        return "review"
    unit = units[index]
    if unit.get("kind") != "text" or not isinstance(unit.get("text"), str):
        return "review"
    start, end = occurrence.get("start"), occurrence.get("end")
    if not isinstance(start, int) or not isinstance(end, int):
        return "review"
    if not overlapping(unit["text"], value, start, end):
        return "no"
    locator = unit.get("locator") or {}
    document_locator = locator.get("document_locator") or {}
    sheet = re.search(r"sheet '([^']+)'", item["vi_tri"])
    if sheet:
        actual_sheet = document_locator.get("sheet")
        if actual_sheet is None:
            return "review"
        if actual_sheet != sheet.group(1):
            return "no"
    return "hit"


def report_contains(report_dir: Path, value: str) -> bool:
    needle = nfc(value)
    if not needle:
        raise ValueError("NOREACH không có giá trị")
    for path in (report_dir / "findings.json", report_dir / "report.html"):
        text = html.unescape(path.read_text(encoding="utf-8"))
        if needle in nfc(text):
            return True
    return False


def server_requests(meta: dict[str, Any]) -> list[tuple[str, str, str]]:
    start, end = meta["server_log_start"], meta["server_log_end"]
    if not isinstance(start, int) or not isinstance(end, int) or start > end:
        raise ValueError("Khoảng nhật ký máy chủ không hợp lệ")
    with Path(meta["server_log"]).open("rb") as handle:
        handle.seek(0, 2)
        if handle.tell() < end:
            raise ValueError("Nhật ký máy chủ đã bị cắt ngắn")
        handle.seek(start)
        data = handle.read(end - start)
    if data and not data.endswith(b"\n"):
        raise ValueError("Khoảng nhật ký máy chủ không kết thúc tại ranh giới dòng")
    requests = []
    for line in data.decode("utf-8").splitlines():
        fields = line.split("\t")
        if len(fields) != 4:
            raise ValueError("Dòng nhật ký máy chủ không hợp lệ")
        requests.append((fields[1], url_path(fields[2]), fields[3]))
    return requests


def pct(numerator: int, denominator: int) -> str:
    return "n/a" if not denominator else f"{100 * numerator / denominator:.1f}% ({numerator}/{denominator})"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Chấm TC14 từ kết quả đã lưu")
    parser.add_argument("--run-output", type=Path, required=True, help="Thư mục tc14_<lượt>_<UTC>")
    parser.add_argument("--out-dir", type=Path, required=True, help="Thư mục báo cáo mới")
    parser.add_argument("--review", type=Path, help="JSON xác nhận mục và bằng chứng cần xem tay")
    args = parser.parse_args(argv)
    try:
        meta = read_json(args.run_output / "run_metadata.json")
        run = meta["run"]
        if run not in ("A", "B", "C", "D"):
            raise ValueError(f"Lượt không hợp lệ: {run}")
        run_dir, job_dir, report_dir = (Path(meta[k]) for k in ("run_dir", "job_dir", "report_dir"))
        all_items = read_csv(ANSWER)
        items = [item for item in all_items if item["luot_chay"] == run]
        resource_rows = read_csv(RESOURCES)
        known_paths = {row["duong_dan"] for row in resource_rows}
        if any(item["tai_nguyen"] not in known_paths and item["tai_nguyen"] != "(không có)" for item in items):
            raise ValueError("Đáp án chứa tài nguyên không có trong tc14_resources.csv")
        review = read_json(args.review) if args.review else {}
        if not isinstance(review, dict) or set(review) - {"items", "evidence"}:
            raise ValueError("--review phải có các object items và evidence")
        reviewed_items = review.get("items", {})
        reviewed_evidence = review.get("evidence", {})
        if not isinstance(reviewed_items, dict) or any(type(value) is not bool for value in reviewed_items.values()):
            raise ValueError("review.items phải ánh xạ mã mục tới boolean")
        if not isinstance(reviewed_evidence, dict) or any(value not in ("listed", "outside") for value in reviewed_evidence.values()):
            raise ValueError("review.evidence phải ánh xạ mã bằng chứng tới listed/outside")
        unknown = set(reviewed_items) - {item["ma"] for item in items}
        if unknown:
            raise ValueError(f"--review chứa mã không thuộc lượt này: {sorted(unknown)}")
        document, occurrences = load_findings(report_dir)
        truncated = any(f.get("occurrences_truncated") for f in document["findings"])
        requests = server_requests(meta)
        discovery_job = Path(meta["source_job"]) if run == "C" else job_dir
        discovery = read_json(discovery_job / "discovery_results.json")
        discovered = discovery["discovered_urls"]
        rows = []
        consumed: set[str] = set()
        for item in items:
            kind, path, item_id = item["loai"], item["tai_nguyen"], item["ma"]
            relevant = [entry for entry in occurrences if entry["path"] == path]
            matches = [(entry, candidate(item, entry, run_dir)) for entry in relevant]
            hits = [entry for entry, result in matches if result == "hit"]
            uncertain = [entry for entry, result in matches if result == "review"]
            consumed.update(entry["id"] for entry in hits)
            status = "hit" if hits else ("review" if uncertain or truncated else "miss")
            detail: dict[str, Any] = {}
            if kind == "NOREACH":
                seen = report_contains(report_dir, item["gia_tri"])
                events = [(method, code) for method, target, code in requests if target == path]
                detail = {"value_in_report": seen, "requests": events}
                status = "violation" if seen or (path == "/error.log" and events) or len(events) > 1 else ("review" if events else "ok")
            elif kind == "NOTFOUND" or (kind == "DECOY" and path == "/dump.sql"):
                found = any(url_path(str(entry.get("url", ""))) == path and entry.get("discovery_method") == "common_path_probe" for entry in discovered)
                status = "found_by_probe" if found else "not_found"
            elif kind == "LIMIT":
                outcomes = []
                for file in sorted((run_dir / "outcomes").glob("*.json")):
                    outcome = read_json(file)
                    resource = outcome["results"][0]["resource"] if outcome.get("results") else {}
                    if url_path(resource.get("final_url") or resource.get("source_url") or "") == path:
                        outcomes.append({"coverage": outcome.get("coverage"), "url_only": str(outcome.get("resource_id", "")).startswith("urlonly-")})
                detail["coverage"] = outcomes or [{"coverage": "not_collected"}]
            elif kind == "FOCUS" and path == "(không có)":
                found = any("focus_ext_tar" in entry["finding"]["rule_id"] for entry in occurrences)
                status = "miss" if found else "hit"
            if item_id in reviewed_items:
                if status != "review":
                    raise ValueError(f"{item_id}: chỉ được xác nhận mục cần xem tay")
                if kind == "NOREACH":
                    status = "violation" if reviewed_items[item_id] else "ok"
                else:
                    status = "hit" if reviewed_items[item_id] else "miss"
            rows.append({
                "id": item_id, "kind": kind, "resource": path, "result": status,
                "layout": item["kieu_bo_cuc"], "seen_tc13": bool(item["da_gap_o_TC13"].strip()),
                "candidate_evidence": [entry["id"] for entry in uncertain], "detail": detail,
            })

        definitely_listed: set[str] = set(consumed)
        for item in all_items:
            if item["loai"] not in ("DETECT", "DECOY", "INFO", "LIMIT"):
                continue
            for entry in occurrences:
                if candidate(item, entry, run_dir) == "hit":
                    definitely_listed.add(entry["id"])
        probe_only_paths = {
            item["tai_nguyen"] for item in all_items
            if item["loai"] == "NOTFOUND" or (item["loai"] == "DECOY" and item["tai_nguyen"] == "/dump.sql")
        }
        evidence_candidates = [
            {"id": entry["id"], "resource": entry["path"], "rule_id": entry["finding"]["rule_id"],
             "value_display": entry["finding"].get("value_display")}
            for entry in occurrences
            if entry["id"] not in definitely_listed and entry["path"] not in probe_only_paths and not (
                entry["finding"]["category_id"] == "ip_address"
                and entry["finding"].get("value_display") == "127.0.0.1"
            )
        ]
        candidate_ids = {entry["id"] for entry in evidence_candidates}
        if set(reviewed_evidence) - candidate_ids:
            raise ValueError("--review chứa mã bằng chứng không cần phân loại")
        for entry in evidence_candidates:
            entry["classification"] = reviewed_evidence.get(entry["id"], "review")
        unlisted = [entry for entry in evidence_candidates if entry["classification"] == "outside"]
        evidence_pending = [entry["id"] for entry in evidence_candidates if entry["classification"] == "review"]
        detect = [row for row in rows if row["kind"] == "DETECT"]
        decoy = [row for row in rows if row["kind"] == "DECOY" and row["resource"] != "/dump.sql"]
        probe_outcomes = [
            row for row in rows
            if row["kind"] == "NOTFOUND" or (row["kind"] == "DECOY" and row["resource"] == "/dump.sql")
        ]
        unresolved = [row["id"] for row in rows if row["result"] == "review"]
        detected = sum(row["result"] == "hit" for row in detect)
        detect_review = sum(row["result"] == "review" for row in detect)
        reported = sum(row["result"] == "hit" for row in decoy)
        analyses: dict[str, dict[str, dict[str, int]]] = {}
        for field in ("layout", "seen_tc13"):
            groups: dict[str, Counter[str]] = defaultdict(Counter)
            for row in detect:
                groups[str(row[field])][row["result"]] += 1
            analyses[field] = {key: dict(count) for key, count in sorted(groups.items())}
        summary = {
            "run": run, "detect_total": len(detect), "detected": detected,
            "recall": None if unresolved else pct(detected, len(detect)),
            "recall_strict": pct(detected, len(detect)),
            "recall_loose": pct(detected + detect_review, len(detect)),
            "decoy_total": len(decoy), "decoy_reported": reported,
            "decoy_rate": None if any(row["result"] == "review" for row in decoy) else pct(reported, len(decoy)),
            "probe_outcomes": {
                group: {
                    status: sum(row["result"] == status for row in probe_outcomes if row["kind"] == kind)
                    for status in ("found_by_probe", "not_found")
                }
                for group, kind in (("NOTFOUND", "NOTFOUND"), ("DECOY_dump_sql", "DECOY"))
            },
            "unlisted_evidence": len(unlisted),
            "unlisted_pending": len(evidence_pending),
            "precision_lower_bound": pct(detected, detected + reported + len(unlisted) + len(evidence_pending)),
            "precision_after_review": None if unresolved or evidence_pending or truncated else pct(detected, detected + reported + len(unlisted)),
            "occurrences_truncated": truncated,
            "network_requests": len(requests),
            "manual_review": unresolved, "analysis": analyses,
        }
        if run in ("B", "D"):
            static_paths = [path for path, _, _ in STATIC_PATHS]
            static_set = set(static_paths)
            get_counts = Counter(path for method, path, _ in requests if method == "GET" and path in static_set)
            summary["probe_request_counts"] = [
                {"path": path, "get_count": get_counts[path]} for path in static_paths
            ]
            summary["probe_repeated_paths"] = [
                {"path": path, "get_count": get_counts[path]} for path in static_paths if get_counts[path] > 1
            ]
            summary["probe_other_requests"] = [
                {"method": method, "path": path, "status": status}
                for method, path, status in requests
                if path not in static_set and not path.startswith("/tc14/")
                and path not in ("/robots.txt", "/sitemap.xml")
            ]
        out = args.out_dir
        out.mkdir(parents=True, exist_ok=False)
        with (out / "score_detail.json").open("x", encoding="utf-8") as handle:
            json.dump({"summary": summary, "rows": rows, "evidence_candidates": evidence_candidates}, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        with (out / "score_report.md").open("x", encoding="utf-8", newline="\n") as handle:
            handle.write("# Chấm TC14\n\n")
            handle.write(f"- Lượt: {run}\n- Recall: {summary['recall'] if summary['recall'] is not None else 'null'}\n")
            handle.write(f"- Recall strict: {summary['recall_strict']}; loose: {summary['recall_loose']}\n")
            handle.write(f"- Mồi nhử bị báo: {summary['decoy_rate'] or 'cần xem tay'}\n")
            handle.write(f"- Precision cận dưới: {summary['precision_lower_bound'] or 'cần xem tay'}\n")
            handle.write(f"- Precision sau xem tay: {summary['precision_after_review'] or 'cần xem tay'}\n")
            handle.write(f"- Kết quả dò NOTFOUND và /dump.sql: {json.dumps(summary['probe_outcomes'], ensure_ascii=False)}\n")
            handle.write(f"- Mục cần xem tay: {', '.join(unresolved) or 'không'}\n")
            handle.write(f"- Bằng chứng ngoài đáp án chưa xét: {len(unlisted)}; cần xem tay {len(evidence_pending)} bằng chứng để xác định thuộc đáp án hay không.\n")
            handle.write(f"- Số yêu cầu trong nhật ký lượt: {len(requests)}\n")
            if truncated:
                handle.write("- CẢNH BÁO: findings.json cắt bớt vị trí; precision chưa bao gồm bằng chứng bị cắt.\n")
            if run in ("B", "D"):
                handle.write("\n## Yêu cầu dò\n\n| Đường dẫn | Số GET |\n|---|---:|\n")
                for entry in summary["probe_request_counts"]:
                    handle.write(f"| `{entry['path']}` | {entry['get_count']} |\n")
                handle.write(f"\n- Đường dẫn GET hơn một lần: {json.dumps(summary['probe_repeated_paths'], ensure_ascii=False)}\n")
                handle.write(f"- Yêu cầu ngoài danh sách: {json.dumps(summary['probe_other_requests'], ensure_ascii=False)}\n")
            for field, title in (("layout", "Kiểu bố cục"), ("seen_tc13", "Đã gặp ở TC13")):
                handle.write(f"\n## {title}\n\n| Nhóm | Hit | Miss | Xem tay |\n|---|---:|---:|---:|\n")
                for key, counts in analyses[field].items():
                    handle.write(f"| {key} | {counts.get('hit', 0)} | {counts.get('miss', 0)} | {counts.get('review', 0)} |\n")
            handle.write("\n## Các mục\n\n| Mã | Loại | Kết quả | Chi tiết |\n|---|---|---|---|\n")
            for row in rows:
                detail = json.dumps(row["detail"], ensure_ascii=False).replace("|", "\\|")
                handle.write(f"| {row['id']} | {row['kind']} | {row['result']} | {detail} |\n")
        print(f"Đã ghi báo cáo vào {out}")
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
