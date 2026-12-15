# -*- coding: utf-8 -*-
"""Chạy quét TC13 (qua pipeline) rồi chấm theo đáp án. Chạy trong thư mục dự án (tool_check).
Dùng: python scripts/run_tc13.py --url http://127.0.0.1:8000/tc13/index.html --ground-truth <ground_truth_tc13.json> --out-dir <thư mục mới>"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from osint.pipeline import run_pipeline  # noqa: E402
from scripts import score_tc12  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--ground-truth", required=True)
    ap.add_argument("--out-dir", required=True, help="Thư mục mới: chứa job quét và báo cáo chấm")
    ap.add_argument("--delay", type=float, default=0.5)
    args = ap.parse_args()
    out = Path(args.out_dir).resolve()
    if out.exists():
        print("ERROR: out-dir đã tồn tại", file=sys.stderr)
        return 1
    out.mkdir(parents=True)
    result = run_pipeline(args.url, out / "jobs", max_pages=80, max_depth=4, delay=args.delay, max_downloads=100, progress=print)
    print("job_dir:", result.job_dir)
    print("run_dir:", result.run_dir)
    return score_tc12.main(["--run-dir", str(result.run_dir), "--ground-truth", args.ground_truth, "--out-dir", str(out / "score")])


if __name__ == "__main__":
    raise SystemExit(main())
