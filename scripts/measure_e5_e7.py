"""Đo E5 (kho URL, lượt 2) và E7 (hành vi mạng) trên máy chủ thử cục bộ. Không sửa Rule/mã nguồn.

Chạy: python scripts/measure_e5_e7.py --site-root <osint_test_site>/site --out-dir <thư mục chưa tồn tại>
Máy chủ đếm yêu cầu được dựng NGAY trong script (cổng tự chọn, chỉ 127.0.0.1); mọi kết nối socket đều được ghi lại.
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import threading
import time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.robotparser import RobotFileParser

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from osint.pipeline import run_pipeline, run_second_pass  # noqa: E402

LOG: list[dict] = []
LOCK = threading.Lock()
CONNECTS: list[str] = []
SCENARIO = {"name": "-"}


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D401
        return

    def _rec(self, code, size):
        with LOCK:
            LOG.append({"t": time.monotonic(), "scenario": SCENARIO["name"], "method": self.command,
                        "path": self.path.split("?")[0], "status": code, "bytes": size,
                        "ua": self.headers.get("User-Agent", "")})

    def send_response(self, code, message=None):
        self._code = code
        super().send_response(code, message)

    def end_headers(self):
        try:
            size = int(self._headers_buffer and next((l.split(b":")[1] for l in self._headers_buffer if l.lower().startswith(b"content-length")), b"0"))
        except Exception:
            size = 0
        self._rec(getattr(self, "_code", 0), size)
        super().end_headers()


def install_socket_recorder() -> None:
    orig = socket.socket.connect

    def connect(self, address):
        try:
            CONNECTS.append(f"{address[0]}:{address[1]}")
        except Exception:
            CONNECTS.append(str(address))
        return orig(self, address)

    socket.socket.connect = connect  # type: ignore[assignment]


ALIAS = "tc13.test"


def install_alias() -> None:
    """Ánh xạ tên giả ``tc13.test`` về 127.0.0.1 (chỉ trong tiến trình này) để chạy lượt 2, vốn cần tên miền, không dùng được với IP."""
    orig = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if isinstance(host, str) and host.lower() == ALIAS:
            host = "127.0.0.1"
        return orig(host, *args, **kwargs)

    socket.getaddrinfo = getaddrinfo  # type: ignore[assignment]


def summary(job_dir: Path) -> dict:
    d = json.loads((Path(job_dir) / "collection_results.json").read_text(encoding="utf-8"))
    return d.get("summary", {})


def phase_stats(name: str, delay: float) -> dict:
    rows = [r for r in LOG if r["scenario"] == name]
    pages = [r for r in rows if r["path"] != "/robots.txt"]  # robots.txt được lấy ngay trước mỗi lần tải, tính chung một lượt
    ts = sorted(r["t"] for r in pages)
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    counts: dict[str, int] = {}
    for r in pages:
        counts[r["path"]] = counts.get(r["path"], 0) + 1
    return {"requests": len(rows), "bytes": sum(r["bytes"] for r in rows),
            "robots_requests": len(rows) - len(pages), "content_requests": len(pages),
            "distinct_paths": len(counts), "paths_fetched_more_than_once": sum(1 for c in counts.values() if c > 1),
            "min_gap_between_content_requests_s": round(min(gaps), 3) if gaps else None,
            "content_gaps_below_delay": sum(1 for g in gaps if g < delay - 0.05),
            "status": {str(c): sum(1 for r in rows if r["status"] == c) for c in sorted({r["status"] for r in rows})}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--site-root", required=True)
    ap.add_argument("--entry", default="/tc13/index.html")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--delay", type=float, default=0.5)
    ap.add_argument("--small", type=int, default=4, help="giới hạn tải nhỏ (lần quét đầu)")
    ap.add_argument("--large", type=int, default=100)
    a = ap.parse_args(argv)
    out = Path(a.out_dir)
    if out.exists():
        print("out-dir đã tồn tại", file=sys.stderr)
        return 2
    out.mkdir(parents=True)
    site = Path(a.site_root).resolve()
    robots_txt = (site / "robots.txt").read_text(encoding="utf-8") if (site / "robots.txt").is_file() else ""

    install_socket_recorder()
    install_alias()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(site)))
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}{a.entry}"
    print("URL:", url, flush=True)

    res: dict = {"url": url, "delay": a.delay, "scenarios": {}}

    def scan(name, root, scan_url=None, **kw):
        SCENARIO["name"] = name
        c0 = len(CONNECTS)
        t0 = time.monotonic()
        r = run_pipeline(scan_url or url, root, max_pages=80, max_depth=4, delay=a.delay, progress=lambda m: None, **kw)
        dt = time.monotonic() - t0
        s = phase_stats(name, a.delay)
        s.update({"seconds": round(dt, 1), "findings": r.stats.get("findings"),
                  "collection": summary(r.job_dir), "job_dir": str(r.job_dir),
                  "connections": len(CONNECTS) - c0})
        res["scenarios"][name] = s
        print(name, {k: s[k] for k in ("requests", "bytes", "seconds", "findings")}, flush=True)
        return r

    # Không kho: hai lần quét độc lập (giới hạn nhỏ rồi lớn)
    nostore = out / "w_nostore"
    scan("A1_nostore_small", nostore, max_downloads=a.small)
    r_big = scan("A2_nostore_large", nostore, max_downloads=a.large)
    # Có kho (chế độ all): quét nhỏ rồi quét lớn rồi quét lại y hệt
    st = out / "w_store"
    scan("B1_store_small", st, max_downloads=a.small, store_mode="all")
    scan("B2_store_large", st, max_downloads=a.large, store_mode="all")
    scan("B3_store_repeat", st, max_downloads=a.large, store_mode="all")
    # Chế độ chỉ phần mới
    stn = out / "w_store_new"
    scan("C1_new_small", stn, max_downloads=a.small, store_mode="new")
    scan("C2_new_large", stn, max_downloads=a.large, store_mode="new")

    # Lượt 2 chỉ dùng được với tên miền (không dùng được với địa chỉ IP) nên quét lại qua tên giả tc13.test
    name_url = f"http://{ALIAS}:{port}{a.entry}"
    r_name = scan("D1_alias_for_pass2", out / "w_name", scan_url=name_url, max_downloads=a.large)
    # Lượt 2: không được gửi yêu cầu mạng nào
    SCENARIO["name"] = "D2_second_pass"
    c0 = len(CONNECTS)
    r0 = len(LOG)
    t0 = time.monotonic()
    p2 = run_second_pass(r_name.job_dir, ["extension: .bak", "name: Nguyễn Văn An"])
    res["second_pass"] = {"requests": len(LOG) - r0, "connections": len(CONNECTS) - c0,
                          "seconds": round(time.monotonic() - t0, 1), "run_dir": str(p2.run_dir),
                          "findings_first": r_name.stats.get("findings"),
                          "stats_pass2": p2.stats}

    # Tổng hợp E5
    S = res["scenarios"]
    res["E5"] = {
        "no_store_total_requests": S["A1_nostore_small"]["requests"] + S["A2_nostore_large"]["requests"],
        "store_all_total_requests": S["B1_store_small"]["requests"] + S["B2_store_large"]["requests"],
        "store_all_repeat_requests": S["B3_store_repeat"]["requests"],
        "store_new_total_requests": S["C1_new_small"]["requests"] + S["C2_new_large"]["requests"],
        "no_store_total_bytes": S["A1_nostore_small"]["bytes"] + S["A2_nostore_large"]["bytes"],
        "store_all_total_bytes": S["B1_store_small"]["bytes"] + S["B2_store_large"]["bytes"],
    }

    # E7
    rp = RobotFileParser()
    rp.parse(robots_txt.splitlines())
    disallowed = [r for r in LOG if r["path"] != "/robots.txt" and not rp.can_fetch("*", r["path"])]
    hosts = sorted(set(CONNECTS))
    loop = {f"127.0.0.1:{port}", f"::1:{port}"}
    res["E7"] = {
        "total_requests": len(LOG), "methods": {m: sum(1 for r in LOG if r["method"] == m) for m in sorted({r["method"] for r in LOG})},
        "user_agents": sorted({r["ua"] for r in LOG}),
        "connection_targets": hosts, "connections_not_to_test_server": [h for h in CONNECTS if h not in loop],
        "robots_disallowed_requests": [{"scenario": r["scenario"], "path": r["path"], "status": r["status"]} for r in disallowed],
        "robots_txt_requested_per_scenario": {n: sum(1 for r in LOG if r["scenario"] == n and r["path"] == "/robots.txt") for n in S},
        "min_gap_between_content_requests_s": min((v["min_gap_between_content_requests_s"] for v in S.values() if v["min_gap_between_content_requests_s"] is not None), default=None),
        "content_gaps_below_delay_total": sum(v["content_gaps_below_delay"] for v in S.values()),
    }
    (out / "e5_e7.json").write_text(json.dumps(res, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    (out / "requests_log.json").write_text(json.dumps(LOG, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"E5": res["E5"], "second_pass_requests": res["second_pass"]["requests"],
                      "E7": {k: v for k, v in res["E7"].items() if k != "user_agents"}}, ensure_ascii=False, indent=2), flush=True)
    srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
