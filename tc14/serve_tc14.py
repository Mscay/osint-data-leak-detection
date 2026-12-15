#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Máy chủ thử TC14 (chỉ lắng nghe 127.0.0.1).

  python serve_tc14.py [--port 8766] [--ratelimit-after N]

- Phục vụ thư mục site/ (trang và tài liệu) và các tuyến dò trong routes.json.
- Ghi nhật ký mọi yêu cầu vào requests_<port>.log (phương thức, đường dẫn, mã trạng thái, thời điểm).
- --ratelimit-after N: sau N yêu cầu tới đường dẫn NGOÀI /tc14/ (trừ robots.txt, sitemap.xml)
  máy chủ trả 429 (để thử cơ chế dừng của bước dò). Mặc định tắt.
- /dump.sql (trong routes.json, soft404=true) trả HTTP 200 nhưng là trang "không tìm thấy".
- --soft404-all: MỌI đường dẫn không tồn tại ngoài /tc14/ trả HTTP 200, text/plain, cùng một nội dung "không tìm thấy"
  (mô phỏng máy chủ không trả 404 thật). Dùng cho lượt E để thử so sánh với yêu cầu mẫu ngẫu nhiên của bước dò.
"""
import argparse
import json
import mimetypes
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
SITE = os.path.join(HERE, "site")
PROBE = os.path.join(HERE, "probe_files")
with open(os.path.join(HERE, "routes.json"), encoding="utf-8") as fh:
    ROUTES = json.load(fh)

MIME = {
    ".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
    ".txt": "text/plain; charset=utf-8", ".bak": "text/plain; charset=utf-8",
    ".csv": "text/csv; charset=utf-8", ".json": "application/json; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
    ".pdf": "application/pdf", ".zip": "application/zip",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}

ARGS = None
LOCK = threading.Lock()
OUTSIDE_COUNT = 0
LOGF = None


def log(method, path, status):
    with LOCK:
        LOGF.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')}\t{method}\t{path}\t{status}\n")
        LOGF.flush()


class H(BaseHTTPRequestHandler):
    server_version = "TC14/1.0"

    def log_message(self, *a):  # tắt nhật ký mặc định
        pass

    def _send(self, status, body=b"", ctype="text/plain; charset=utf-8", extra=None, head=False):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if not head:
            self.wfile.write(body)
        log(self.command, self.path, status)

    def _handle(self, head=False):
        global OUTSIDE_COUNT
        path = unquote(urlsplit(self.path).path)
        outside = not path.startswith("/tc14/") and path not in ("/robots.txt", "/sitemap.xml")
        if outside and ARGS.ratelimit_after:
            with LOCK:
                OUTSIDE_COUNT += 1
                n = OUTSIDE_COUNT
            if n > ARGS.ratelimit_after:
                return self._send(429, "Too Many Requests".encode(), extra={"Retry-After": "60"}, head=head)
        # tuyến dò
        if path in ROUTES:
            r = ROUTES[path]
            with open(os.path.join(PROBE, r["file"]), "rb") as fh:
                return self._send(200, fh.read(), r["ctype"] + ("; charset=utf-8" if r["ctype"].startswith("text/") else ""), head=head)
        # tệp tĩnh
        rel = path.lstrip("/")
        full = os.path.normpath(os.path.join(SITE, rel))
        if not full.startswith(SITE):
            return self._send(403, b"Forbidden", head=head)
        if os.path.isdir(full):
            full = os.path.join(full, "index.html")
        if os.path.isfile(full):
            ext = os.path.splitext(full)[1].lower()
            with open(full, "rb") as fh:
                return self._send(200, fh.read(), MIME.get(ext, mimetypes.guess_type(full)[0] or "application/octet-stream"), head=head)
        if outside and ARGS.soft404_all:
            return self._send(200, "404 - Không tìm thấy trang được yêu cầu.\n".encode("utf-8"), "text/plain; charset=utf-8", head=head)
        return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>".encode(), "text/html; charset=utf-8", head=head)

    def do_GET(self):
        self._handle()

    def do_HEAD(self):
        self._handle(head=True)


def main():
    global ARGS, LOGF
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--ratelimit-after", type=int, default=0)
    ap.add_argument("--soft404-all", action="store_true")
    ARGS = ap.parse_args()
    LOGF = open(os.path.join(HERE, f"requests_{ARGS.port}.log"), "a", encoding="utf-8")
    srv = ThreadingHTTPServer(("127.0.0.1", ARGS.port), H)
    print(f"TC14 đang chạy tại http://127.0.0.1:{ARGS.port}/tc14/index.html (Ctrl+C để dừng)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
