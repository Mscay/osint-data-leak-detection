"""P31 – Report Runner: đọc thư mục run của Detection và ghi ``findings.json`` + ``report.html`` (create-only).

    python -m osint.report.report_runner --run-dir output/.../detection/<run_id> --out-dir output/report/<run_id>

Thư mục đầu ra phải CHƯA tồn tại. Không dùng mạng, không đọc văn bản gốc, không in giá trị khớp.
Mọi file ghi ra coi là NHẠY CẢM (chỉ khoá, mật khẩu, token bị che; còn lại hiện nguyên văn).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from .findings import Clock, ReportInputError, build_document, build_findings, load_run, default_clock
from .html_report import render_html

FINDINGS_FILE = "findings.json"
REPORT_FILE = "report.html"

NonceFactory = Callable[[], str]


def _default_nonce() -> str:
    return secrets.token_hex(16)


@dataclass(frozen=True)
class ReportResult:
    out_dir: Path
    stats: dict[str, Any]
    run_fully_scanned: Any


# P56: ghi tệp lớn (báo cáo có thể hàng trăm MB) qua tệp tạm, từng khối, thử lại khi hệ thống tệp báo lỗi tạm thời
# (OneDrive đang đồng bộ, phần mềm quét virus giữ tệp...). Thất bại cuối cùng thì không để lại tệp dở dang.
_WRITE_CHUNK_CHARS = 4_000_000
_WRITE_RETRY_DELAYS = (0.5, 1.0, 2.0, 4.0)
_sleep = time.sleep


def _write_new(path: Path, text: str) -> None:
    if path.exists():
        raise FileExistsError(f"{path.name} already exists")
    temp = path.with_name(path.name + ".part")
    last_error: OSError | None = None
    for delay in (0.0, *_WRITE_RETRY_DELAYS):
        if delay:
            _sleep(delay)
        try:
            with open(temp, "w", encoding="utf-8", newline="\n") as handle:
                for start in range(0, len(text), _WRITE_CHUNK_CHARS):
                    handle.write(text[start:start + _WRITE_CHUNK_CHARS])
            os.replace(temp, path)
            return
        except OSError as exc:
            last_error = exc
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass
    assert last_error is not None
    raise last_error


def generate_report(
    run_dir: Path,
    out_dir: Path,
    *,
    clock: Clock = default_clock,
    nonce_factory: NonceFactory = _default_nonce,
    scan_info: dict[str, Any] | None = None,
) -> ReportResult:
    """Tạo báo cáo. Mọi thứ dựng trong bộ nhớ trước; chỉ khi thành công mới tạo thư mục và ghi file."""
    out_dir = Path(out_dir)
    if out_dir.exists():
        raise FileExistsError("out_dir already exists")
    loaded = load_run(Path(run_dir))
    found = build_findings(loaded.results)
    document = build_document(loaded, found, clock=clock, scan_info=scan_info)
    html_text = render_html(document, nonce=nonce_factory())
    json_text = json.dumps(document, ensure_ascii=False, allow_nan=False, indent=2) + "\n"
    out_dir.mkdir(parents=True, exist_ok=False)
    try:
        _write_new(out_dir / FINDINGS_FILE, json_text)
        _write_new(out_dir / REPORT_FILE, html_text)
    except BaseException:
        shutil.rmtree(out_dir, ignore_errors=True)  # không để lại thư mục báo cáo dở dang (findings.json 0 byte)
        raise
    return ReportResult(out_dir, dict(found.stats), document["coverage"]["run_fully_scanned"])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tạo báo cáo phát hiện từ một lần chạy Detection.")
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)
    try:
        result = generate_report(Path(args.run_dir), Path(args.out_dir))
    except FileExistsError:
        print("LỖI: thư mục đầu ra đã tồn tại; chọn thư mục mới.", file=sys.stderr)
        return 2
    except ReportInputError as exc:
        print(f"LỖI đầu vào: {exc}", file=sys.stderr)
        return 2
    stats = result.stats
    print(f"report_dir: {result.out_dir}")
    print("CẢNH BÁO: thư mục này chứa dữ liệu nhạy cảm (chỉ khoá, mật khẩu, token bị che); không chia sẻ.")
    print(
        f"evidence_total: {stats['evidence_total']}  occurrences: {stats['occurrences']}  findings: {stats['findings']}"
        f"  merged_by_overlap: {stats['merged_by_overlap']}  merged_by_duplicate: {stats['merged_by_duplicate']}"
    )
    print(f"by_confidence: {json.dumps(stats['by_confidence'])}")
    print(f"run_fully_scanned: {result.run_fully_scanned}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
