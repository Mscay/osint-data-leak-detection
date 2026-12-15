# -*- coding: utf-8 -*-
"""Chạy một lượt TC14; chấm riêng bằng score_tc14.py.

Máy chủ TC14 phải được khởi động riêng trên 127.0.0.1:8766.
Lượt C cần --a-job trỏ tới job đã thu thập của lượt A.
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from osint.pipeline import run_pipeline, run_second_pass  # noqa: E402

BUNDLE = Path(r"C:\tc14\bundle")
URL = "http://127.0.0.1:8766/tc14/index.html"
SERVER_LOG = BUNDLE / "requests_8766.log"
OUTPUT = Path(__file__).resolve().parents[1] / "output"
FOCUS = ["name: Võ Thành Đạt", "extension: .bak", "extension: .tar"]


@contextmanager
def loopback_only(log_path: Path):
    create_connection = socket.create_connection
    connect = socket.socket.connect
    connect_ex = socket.socket.connect_ex
    sendto = socket.socket.sendto
    getaddrinfo = socket.getaddrinfo
    blocked = []

    def check(host, port):
        if host not in ("127.0.0.1", "localhost") or str(port) != "8766":
            message = f"BLOCKED connection to {host!r}:{port!r}"
            with log_path.open("a", encoding="utf-8") as log:
                print(message, file=log, flush=True)
            blocked.append(message)
            raise PermissionError(message)

    def checked_address(address):
        if not isinstance(address, tuple) or len(address) < 2:
            check(repr(address), None)
        check(address[0], address[1])
        if address[0] == "localhost":
            return ("127.0.0.1", *address[1:])
        return address

    def guarded_create_connection(address, *args, **kwargs):
        return create_connection(checked_address(address), *args, **kwargs)

    def guarded_connect(sock, address):
        return connect(sock, checked_address(address))

    def guarded_connect_ex(sock, address):
        return connect_ex(sock, checked_address(address))

    def guarded_sendto(sock, data, *args):
        if not args:
            raise TypeError("sendto requires a destination address")
        return sendto(sock, data, *args[:-1], checked_address(args[-1]))

    def guarded_getaddrinfo(host, port, *args, **kwargs):
        check(host, port)
        return getaddrinfo("127.0.0.1" if host == "localhost" else host, port, *args, **kwargs)

    socket.create_connection = guarded_create_connection
    socket.socket.connect = guarded_connect
    socket.socket.connect_ex = guarded_connect_ex
    socket.socket.sendto = guarded_sendto
    socket.getaddrinfo = guarded_getaddrinfo
    try:
        yield blocked
    finally:
        socket.create_connection = create_connection
        socket.socket.connect = connect
        socket.socket.connect_ex = connect_ex
        socket.socket.sendto = sendto
        socket.getaddrinfo = getaddrinfo


def main() -> int:
    ap = argparse.ArgumentParser(description="Chạy một lượt TC14, không tự chấm")
    ap.add_argument("--run", required=True, choices=("A", "B", "C", "D"))
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--a-job", type=Path, help="Job lượt A, bắt buộc cho lượt C")
    args = ap.parse_args()
    if args.run in ("B", "D") and not args.probe:
        ap.error("lượt B và D yêu cầu --probe")
    if args.run in ("A", "C") and args.probe:
        ap.error("lượt A và C không dùng --probe")
    if (args.run == "C") != (args.a_job is not None):
        ap.error("--a-job chỉ bắt buộc và chỉ được dùng cho lượt C")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = OUTPUT / f"tc14_{args.run}_{stamp}"
    out.mkdir(parents=True, exist_ok=False)
    if not SERVER_LOG.is_file():
        raise FileNotFoundError(f"Không tìm thấy nhật ký máy chủ TC14: {SERVER_LOG}")
    start = SERVER_LOG.stat().st_size
    metadata = {
        "run": args.run,
        "url": URL,
        "probe": args.probe,
        "source_job": str(args.a_job.resolve()) if args.a_job else None,
        "server_log": str(SERVER_LOG),
        "server_log_start": start,
        "server_log_end": None,
    }
    try:
        with loopback_only(out / "blocked_connections.log") as blocked:
            if args.run == "C":
                result = run_second_pass(args.a_job, FOCUS, progress=print)
            else:
                result = run_pipeline(
                    URL, out / "jobs", max_pages=80, max_depth=4, delay=0.5,
                    max_downloads=100, progress=print, probe_common_paths=args.probe,
                )
            if blocked:
                raise PermissionError(f"Đã chặn {len(blocked)} kết nối; xem blocked_connections.log")
        metadata.update(
            job_dir=str(result.job_dir), run_dir=str(result.run_dir),
            report_dir=str(result.report_dir), run_fully_scanned=result.run_fully_scanned,
            blockers=list(result.blockers),
        )
        print("job_dir:", result.job_dir)
        print("run_dir:", result.run_dir)
        print("report_dir:", result.report_dir)
        print("run_fully_scanned:", result.run_fully_scanned)
        print("blockers:", result.blockers)
    finally:
        metadata["server_log_end"] = SERVER_LOG.stat().st_size
        with (out / "run_metadata.json").open("x", encoding="utf-8") as handle:
            json.dump(metadata, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
