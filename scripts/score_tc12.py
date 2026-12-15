"""Chấm kết quả phát hiện (P30b/P30c) theo đáp án TC12.

Đọc ``ground_truth_tc12.json`` và một thư mục kết quả ``output/detection/<run_id>/``; không dùng mạng,
không import mã của dự án, chỉ dùng thư viện chuẩn. Ghi báo cáo (create-only) vào ``--out-dir``:
``score_report.md`` (đọc được) và ``score_detail.json`` (từng mục). Báo cáo KHÔNG chứa giá trị gốc của
bằng chứng (chỉ ``value_display`` đã che của P29 và giá trị đáp án giả của TC12).

Cách chấm từng mục ``detect`` (kết quả):
- ``hit_strong``: có bằng chứng của đúng Rule kỳ vọng chồng lên vị trí của giá trị trong văn bản đã trích.
- ``hit_weak``: không định vị được giá trị trong đơn vị văn bản (ô bảng, dữ liệu cấu trúc) nhưng Rule kỳ vọng
  có bằng chứng trên tài nguyên đó.
- ``hit_rule_level``: mục theo URL/tên tệp hoặc metadata, chấm ở mức (Rule, tài nguyên).
- ``missed`` + nguyên nhân: ``not_collected``, ``coverage_incomplete``, ``not_extracted`` (giá trị không có trong
  văn bản Processing trích được), ``rule_missed`` (giá trị có trong văn bản nhưng không bằng chứng nào),
  ``wrong_rule`` (chỉ Rule khác khớp).
- ``not_measurable``: điều kiện cần của pipeline chưa có (ví dụ OCR chưa chạy, tệp chỉ quét theo URL).
Mục ``decoy`` là mồi nhử: ``reported`` nghĩa là công cụ báo nhầm.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

GT_SCHEMA = "1.0"
IP_RULE = "ip_address.ipv4"
EXPECTED_KINDS = ("detect", "decoy", "gap", "known_limitation", "duplicate_of", "not_reachable")
URL_LOCATIONS = ("tên tệp", "đường dẫn URL", "tên tệp + nội dung")


# ------------------------------------------------------------------ đọc dữ liệu


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def url_path(url: Any) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    return unquote(urlsplit(url).path) or "/"


def load_ground_truth(path: Path) -> dict[str, Any]:
    data = read_json(path)
    if not isinstance(data, dict) or data.get("schema_version") != GT_SCHEMA or not isinstance(data.get("items"), list):
        raise ValueError("ground truth schema_version/items không hợp lệ")
    for item in data["items"]:
        if item.get("expected") not in EXPECTED_KINDS:
            raise ValueError(f"mục {item.get('id')}: expected không hợp lệ")
    return data


class Run:
    """Một thư mục kết quả: outcome theo đường dẫn URL và văn bản đã trích (nếu có)."""

    def __init__(self, run_dir: Path) -> None:
        self.run_dir = run_dir
        self.summary = read_json(run_dir / "summary.json")
        self.info = read_json(run_dir / "run.json")
        self.outcomes: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.url_only_paths: set[str] = set()
        for path in sorted((run_dir / "outcomes").glob("*.json")):
            outcome = read_json(path)
            resource = outcome["results"][0]["resource"] if outcome.get("results") else {}
            key = url_path(resource.get("final_url")) or url_path(resource.get("source_url"))
            if key is None:
                continue
            outcome["_file"] = path.name
            outcome["_resource"] = resource
            self.outcomes[key].append(outcome)
            if str(outcome.get("resource_id", "")).startswith("urlonly-"):
                self.url_only_paths.add(key)
        self._processing_dir = run_dir / "processing" / "resources"
        self._units_cache: dict[str, list[dict[str, Any]] | None] = {}

    def units(self, resource_id: str) -> list[dict[str, Any]] | None:
        if resource_id in self._units_cache:
            return self._units_cache[resource_id]
        result: list[dict[str, Any]] | None = None
        file = self._processing_dir / f"{resource_id}.json"
        if file.is_file():
            result = find_units(read_json(file))
        self._units_cache[resource_id] = result
        return result


def find_units(obj: Any) -> list[dict[str, Any]] | None:
    """Tìm danh sách đơn vị nội dung trong JSON của ``ProcessedResource`` (chịu được lớp bọc)."""
    if isinstance(obj, dict):
        content = obj.get("content")
        if isinstance(content, dict) and isinstance(content.get("units"), list):
            return [u for u in content["units"] if isinstance(u, dict)]
        for key in ("resource", "processed_resource", "data"):
            if key in obj:
                found = find_units(obj[key])
                if found is not None:
                    return found
    return None


# ------------------------------------------------------------------ truy vấn kết quả


def matched_rules(outcome: dict[str, Any]) -> set[str]:
    return {r["rule"]["rule_id"] for r in outcome["results"] if r["status"] == "matched"}


def evidences(outcome: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    for result in outcome["results"]:
        if result["status"] == "matched":
            out.extend((result["rule"]["rule_id"], ev) for ev in result.get("evidence", []))
    return out


def item_scope(item: dict[str, Any]) -> str:
    location = str(item.get("location", ""))
    if location.startswith("metadata"):
        return "metadata"
    if location in URL_LOCATIONS:
        return "url"
    return "content"


def split_values(value: str) -> list[str]:
    return [part for part in (p.strip() for p in str(value).split("; ")) if part]


def occurrences(units: list[dict[str, Any]], needle: str) -> tuple[list[tuple[int, int, int]], bool]:
    """Vị trí (unit_index, start, end) của needle trong đơn vị văn bản; cờ: có trong dữ liệu bảng/cấu trúc."""
    needle = nfc(needle)
    pattern = re.compile(r"\s+".join(re.escape(part) for part in needle.split())) if needle.split() else None
    found: list[tuple[int, int, int]] = []
    in_data = False
    for index, unit in enumerate(units):
        text = unit.get("text")
        if isinstance(text, str) and text:
            text = nfc(text)
            start = text.find(needle)
            while start != -1:
                found.append((index, start, start + len(needle)))
                start = text.find(needle, start + 1)
            if not found and pattern is not None:
                found.extend((index, m.start(), m.end()) for m in pattern.finditer(text))
        data = unit.get("data")
        if data is not None and needle in nfc(json.dumps(data, ensure_ascii=False)):
            in_data = True
    return found, in_data


def overlaps(ev: dict[str, Any], span: tuple[int, int, int]) -> bool:
    loc = ev.get("location") or {}
    if loc.get("unit_index") != span[0]:
        return False
    start, end = ev.get("start"), ev.get("end")
    return isinstance(start, int) and isinstance(end, int) and start < span[2] and span[1] < end


# ------------------------------------------------------------------ chấm


def result_row(item: dict[str, Any], status: str, cause: str = "", rules_hit: Any = (), note: str = "") -> dict[str, Any]:
    return {
        "id": item["id"],
        "expected": item["expected"],
        "resource": item.get("resource"),
        "kind": item.get("kind"),
        "value": item.get("value"),
        "result": status,
        "cause": cause,
        "rules_expected": item.get("rules", []),
        "rules_hit": sorted(rules_hit),
        "requires": item.get("requires", []),
        "note": note,
    }


def evaluate_content(item: dict[str, Any], run: Run, consumed: dict[str, list[tuple[int, int, int]]]) -> dict[str, Any]:
    path = item["resource"]
    outcomes = run.outcomes.get(path, [])
    if not outcomes:
        return result_row(item, "missed", "not_collected")
    outcome = outcomes[0]
    rules = set(item.get("rules", []))
    units = run.units(outcome["resource_id"])
    evs = evidences(outcome)
    if units is None:
        hit = sorted({r for r, _ in evs if r in rules})
        return result_row(item, "hit_weak" if hit else "missed", "" if hit else "text_unavailable", hit)
    strong: set[str] = set()
    other: set[str] = set()
    weak: set[str] = set()
    located_anywhere = False
    any_in_data = False
    for value in split_values(item.get("value", "")):
        spans, in_data = occurrences(units, value)
        any_in_data = any_in_data or in_data
        located_anywhere = located_anywhere or bool(spans)
        consumed[path].extend(spans)
        for span in spans:
            for rule_id, ev in evs:
                if overlaps(ev, span):
                    (strong if rule_id in rules else other).add(rule_id)
        if not spans and in_data:
            weak.update(r for r, ev in evs if r in rules and (ev.get("location") or {}).get("unit_kind") in ("table", "structured_data"))
    if strong:
        return result_row(item, "hit_strong", rules_hit=strong, note=("cũng khớp: " + ", ".join(sorted(other))) if other else "")
    if weak:
        return result_row(item, "hit_weak", rules_hit=weak, note="giá trị nằm trong ô bảng/dữ liệu cấu trúc, chưa định vị chính xác")
    if other:
        return result_row(item, "missed", "wrong_rule", other)
    if not located_anywhere and not any_in_data:
        if outcome["coverage"] != "complete":
            return result_row(item, "missed", "coverage_incomplete")
        return result_row(item, "missed", "not_extracted")
    return result_row(item, "missed", "rule_missed")


def evaluate_rule_level(item: dict[str, Any], run: Run, groups: dict[tuple[str, str], int]) -> dict[str, Any]:
    """Mục theo URL/tên tệp hoặc metadata: chấm ở mức (Rule, tài nguyên)."""
    path = item["resource"]
    outcomes = run.outcomes.get(path, [])
    if not outcomes:
        return result_row(item, "missed", "not_collected")
    outcome = outcomes[0]
    scope = item_scope(item)
    rules = set(item.get("rules", []))
    hit = sorted(matched_rules(outcome) & rules)
    if scope == "metadata":
        # nhiều mục cùng (Rule, tài nguyên): mục thứ k cần ít nhất k bằng chứng của Rule đó
        rule = item["rules"][0] if item.get("rules") else ""
        need = groups[(path, rule)] = groups.get((path, rule), 0) + 1
        have = sum(1 for r, _ in evidences(outcome) if r == rule)
        if have >= need:
            return result_row(item, "hit_rule_level", rules_hit=[rule])
        return result_row(item, "missed", "rule_missed" if not have else "fewer_evidence_than_expected", note=f"bằng chứng {have}/{need}")
    if hit:
        return result_row(item, "hit_rule_level", rules_hit=hit, note=("thiếu: " + ", ".join(sorted(rules - set(hit)))) if rules - set(hit) else "")
    return result_row(item, "missed", "rule_missed")


def not_measurable_reason(item: dict[str, Any], run: Run) -> str | None:
    path = item["resource"]
    outcomes = run.outcomes.get(path, [])
    requires = set(item.get("requires", []))
    if "ocr" in requires and (not outcomes or outcomes[0]["coverage"] != "complete"):
        return "chưa có OCR (coverage không complete)"
    if "env_file_supported" in requires and (path in run.url_only_paths or not outcomes):
        return "tệp .env chỉ quét theo URL (Collection không tải nội dung)"
    if item_scope(item) == "content" and path in run.url_only_paths:
        return "tệp chỉ quét theo URL (không có nội dung)"
    return None


def score(gt: dict[str, Any], run: Run) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    consumed: dict[str, list[tuple[int, int, int]]] = defaultdict(list)
    groups: dict[tuple[str, str], int] = {}
    items = gt["items"]
    # mục detect trước decoy để đếm bằng chứng metadata theo thứ tự
    ordered = sorted(items, key=lambda it: (it["expected"] == "decoy", ))
    for item in ordered:
        kind = item["expected"]
        path = item.get("resource", "")
        reason = not_measurable_reason(item, run) if kind in ("detect", "decoy", "gap", "known_limitation") else None
        if kind in ("duplicate_of",):
            ok = bool(run.outcomes.get(path))
            hashes = {o["_resource"].get("content_hash") for o in run.outcomes.get(path, [])}
            rows.append(result_row(item, "scanned" if ok else "missed", "" if ok else "not_collected", note=f"content_hash={sorted(h for h in hashes if h)}"))
            continue
        if kind == "not_reachable":
            seen = bool(run.outcomes.get(path))
            rows.append(result_row(item, "discovered" if seen else "not_discovered", note="đúng kỳ vọng" if not seen else "Discovery thấy tệp không có liên kết"))
            continue
        if reason:
            rows.append(result_row(item, "not_measurable", note=reason))
            continue
        scope = item_scope(item)
        if kind in ("detect", "gap", "known_limitation"):
            row = evaluate_rule_level(item, run, groups) if scope != "content" else evaluate_content(item, run, consumed)
            if kind != "detect":
                row["result"] = "detected" if row["result"].startswith("hit") else "not_detected"
            rows.append(row)
        else:  # decoy
            if scope == "content":
                row = evaluate_content(item, run, consumed)
                reported = row["result"].startswith("hit") or row["cause"] == "wrong_rule"
            else:
                row = evaluate_rule_level(item, run, groups)
                reported = row["result"].startswith("hit")
            row["result"] = "reported" if reported else "not_reported"
            row["cause"] = ""
            rows.append(row)
    rows.sort(key=lambda r: r["id"])
    unlisted = unlisted_evidence(gt, run, consumed)
    return {"rows": rows, "unlisted": unlisted}


def hash_twins(run: Run) -> dict[str, str]:
    """Đường dẫn → đường dẫn khác có cùng ``content_hash`` (bản trùng nguyên byte)."""
    by_hash: dict[str, list[str]] = defaultdict(list)
    for path, outcomes in run.outcomes.items():
        content_hash = outcomes[0]["_resource"].get("content_hash")
        if isinstance(content_hash, str) and content_hash:
            by_hash[content_hash].append(path)
    twins: dict[str, str] = {}
    for paths in by_hash.values():
        for path in paths:
            for other in paths:
                if other != path:
                    twins.setdefault(path, other)
    return twins


def unlisted_evidence(gt: dict[str, Any], run: Run, consumed: dict[str, list[tuple[int, int, int]]]) -> list[dict[str, Any]]:
    """Bằng chứng nội dung trên tài nguyên của đáp án nhưng không chồng lên mục nào (cần xem tay).

    Bản trùng nguyên byte (cùng ``content_hash``) dùng vị trí của bản đã có mục đáp án.
    """
    paths = {i["resource"] for i in gt["items"] if i.get("resource")}
    twins = hash_twins(run)
    out: list[dict[str, Any]] = []
    for path in sorted(paths):
        spans_for = consumed.get(path) or consumed.get(twins.get(path, ""), [])
        for outcome in run.outcomes.get(path, []):
            for rule_id, ev in evidences(outcome):
                if ev.get("origin") != "content":
                    continue
                if any(overlaps(ev, span) for span in spans_for):
                    continue
                out.append({"resource": path, "rule_id": rule_id, "value_display": ev.get("value_display"), "unit_kind": (ev.get("location") or {}).get("unit_kind")})
    return out


# ------------------------------------------------------------------ tổng hợp và báo cáo


def pct(num: int, den: int) -> str:
    return "n/a" if den == 0 else f"{100.0 * num / den:.1f}% ({num}/{den})"


def summarize(rows: list[dict[str, Any]], unlisted: list[dict[str, Any]]) -> dict[str, Any]:
    detect = [r for r in rows if r["expected"] == "detect"]
    count = Counter(r["result"] for r in detect)
    causes = Counter(r["cause"] for r in detect if r["result"] == "missed")
    measurable = [r for r in detect if r["result"] != "not_measurable"]
    strict = count["hit_strong"] + count["hit_rule_level"]
    loose = strict + count["hit_weak"]
    extractable = [r for r in measurable if not (r["result"] == "missed" and r["cause"] in ("not_collected", "not_extracted", "coverage_incomplete", "text_unavailable"))]
    decoy = [r for r in rows if r["expected"] == "decoy" and r["result"] != "not_measurable"]
    reported = sum(1 for r in decoy if r["result"] == "reported")
    gap = Counter(r["result"] for r in rows if r["expected"] == "gap")
    limit = Counter(r["result"] for r in rows if r["expected"] == "known_limitation")
    unlisted_non_ip = [u for u in unlisted if u["rule_id"] != IP_RULE]
    precision_den = loose + reported + len(unlisted_non_ip)
    per_rule: dict[str, Counter[str]] = defaultdict(Counter)
    for r in detect:
        for rule in r["rules_expected"][:1] if r["result"] == "missed" else r["rules_hit"]:
            per_rule[rule]["tp" if r["result"].startswith("hit") else "fn"] += 1
    for r in rows:
        if r["expected"] == "decoy" and r["result"] == "reported":
            for rule in r["rules_hit"] or r["rules_expected"][:1]:
                per_rule[rule]["decoy_fp"] += 1
    return {
        "detect_total": len(detect),
        "detect_counts": dict(count),
        "miss_causes": dict(causes),
        "measurable": len(measurable),
        "recall_strict": pct(strict, len(measurable)),
        "recall_loose": pct(loose, len(measurable)),
        "recall_rule_scope": pct(loose, len(extractable)),
        "decoy_measurable": len(decoy),
        "decoy_reported": reported,
        "decoy_false_positive_rate": pct(reported, len(decoy)),
        "gap": dict(gap),
        "known_limitation": dict(limit),
        "unlisted_evidence": len(unlisted),
        "unlisted_evidence_excluding_ipv4": len(unlisted_non_ip),
        "precision_estimate_lower_bound": pct(loose, precision_den),
        "per_rule": {k: dict(v) for k, v in sorted(per_rule.items())},
    }


def render_report(gt: dict[str, Any], run: Run, scored: dict[str, Any], summary: dict[str, Any], warnings: list[str]) -> str:
    rows = scored["rows"]
    lines: list[str] = []
    add = lines.append
    add("# Báo cáo chấm TC12")
    add("")
    add(f"- Run: `{run.summary.get('run_id')}` (chế độ `{run.info.get('mode')}`, url_only={run.info.get('url_only')})")
    add(f"- Đáp án: {len(gt['items'])} mục; outcome: {sum(len(v) for v in run.outcomes.values())} tài nguyên")
    for w in warnings[:5]:
        add(f"- CẢNH BÁO: {w}")
    if len(warnings) > 5:
        add(f"- CẢNH BÁO: còn {len(warnings) - 5} cảnh báo hash tương tự")
    add("")
    add("## 1. Tóm tắt")
    add("")
    add("| Chỉ số | Giá trị |")
    add("|---|---|")
    add(f"| Mục `detect` (Rule hiện có phải bắt) | {summary['detect_total']} (đo được: {summary['measurable']}) |")
    add(f"| Recall chặt (strong + mức Rule/tài nguyên) | {summary['recall_strict']} |")
    add(f"| Recall nới (tính cả weak) | {summary['recall_loose']} |")
    add(f"| Recall riêng phần Rule (loại mục không thu thập/không trích được) | {summary['recall_rule_scope']} |")
    add(f"| Mồi nhử bị báo nhầm | {summary['decoy_false_positive_rate']} |")
    add(f"| Bằng chứng ngoài đáp án (cần xem tay; không tính IPv4) | {summary['unlisted_evidence_excluding_ipv4']} |")
    add(f"| Precision ước lượng (cận dưới) | {summary['precision_estimate_lower_bound']} |")
    add("")
    add("Precision ước lượng = hit / (hit + mồi nhử bị báo + bằng chứng ngoài đáp án). Là cận dưới vì bằng chứng ngoài đáp án có thể là phát hiện đúng mà đáp án không liệt kê.")
    add("")
    add(f"Kết quả mục `detect`: {json.dumps(summary['detect_counts'], ensure_ascii=False)}")
    add(f"Nguyên nhân sót: {json.dumps(summary['miss_causes'], ensure_ascii=False)}")
    add(f"Mục `gap` (chưa có Rule): {json.dumps(summary['gap'], ensure_ascii=False)}; `known_limitation`: {json.dumps(summary['known_limitation'], ensure_ascii=False)}")
    add("")
    add("## 2. Theo Rule")
    add("")
    add("| Rule | hit | sót | mồi nhử báo nhầm |")
    add("|---|---:|---:|---:|")
    for rule, c in summary["per_rule"].items():
        add(f"| `{rule}` | {c.get('tp', 0)} | {c.get('fn', 0)} | {c.get('decoy_fp', 0)} |")
    add("")
    add("## 3. Chi tiết từng mục")
    add("")
    add("| Mục | Loại | Kết quả | Nguyên nhân | Rule (kỳ vọng → khớp) | Ghi chú |")
    add("|---|---|---|---|---|---|")
    for r in rows:
        add(f"| {r['id']} | {r['expected']} | **{r['result']}** | {r['cause']} | {', '.join(r['rules_expected'])} → {', '.join(r['rules_hit'])} | {r['note']} |")
    add("")
    add("## 4. Bằng chứng ngoài đáp án (xem tay)")
    add("")
    by: dict[tuple[str, str], list[str]] = defaultdict(list)
    for u in scored["unlisted"]:
        by[(u["resource"], u["rule_id"])].append(str(u["value_display"]))
    if not by:
        add("Không có.")
    for (resource, rule), values in sorted(by.items()):
        add(f"- `{resource}` · `{rule}` · {len(values)} bằng chứng: {', '.join(values[:6])}{' …' if len(values) > 6 else ''}")
    add("")
    return "\n".join(lines) + "\n"


def integrity_warnings(gt: dict[str, Any], run: Run) -> list[str]:
    warnings: list[str] = []
    sha = {r["path"]: r["sha256"] for r in gt.get("resources", [])}
    for path, outcomes in run.outcomes.items():
        for outcome in outcomes:
            content_hash = outcome["_resource"].get("content_hash")
            if path in sha and isinstance(content_hash, str) and content_hash.split(":", 1)[-1] != sha[path]:
                warnings.append(f"{path}: hash đã tải khác hash trong đáp án (web đã đổi so với gói TC12?)")
    return warnings


def write_new(path: Path, text: str) -> None:
    with open(path, "x", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Chấm kết quả phát hiện theo đáp án TC12")
    parser.add_argument("--run-dir", required=True, help="output/detection/<run_id>")
    parser.add_argument("--ground-truth", required=True, help="test_cases/ground_truth_tc12.json")
    parser.add_argument("--out-dir", required=True, help="Thư mục ghi báo cáo (tạo mới; không ghi đè)")
    args = parser.parse_args(argv)
    try:
        gt = load_ground_truth(Path(args.ground_truth))
        run = Run(Path(args.run_dir))
        scored = score(gt, run)
        summary = summarize(scored["rows"], scored["unlisted"])
        report = render_report(gt, run, scored, summary, integrity_warnings(gt, run))
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        write_new(out / "score_report.md", report)
        write_new(out / "score_detail.json", json.dumps({"summary": summary, "rows": scored["rows"], "unlisted": scored["unlisted"]}, ensure_ascii=False, indent=2) + "\n")
    except (OSError, ValueError, KeyError) as exc:
        print(f"ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(f"Đã ghi {out / 'score_report.md'} và {out / 'score_detail.json'}")
    for key in ("recall_strict", "recall_loose", "recall_rule_scope", "decoy_false_positive_rate", "precision_estimate_lower_bound"):
        print(f"{key}: {summary[key]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
