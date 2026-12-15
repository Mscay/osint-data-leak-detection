"""P59: danh sách cố định các đường dẫn nhạy cảm phổ biến (tệp sao lưu, cấu hình, nhật ký, thư mục liệt kê được).

Chỉ là danh sách cố định, không phải dò vét cạn. Mỗi mục: (đường dẫn, loại, chữ ký). Loại:
``text`` = nội dung không phải HTML; ``binary`` = tệp nhị phân có chữ ký đầu tệp; ``html`` = chấp nhận HTML nhưng phải có chuỗi đặc trưng.
Chữ ký (``bytes``) phải xuất hiện trong phần đầu phản hồi (không phân biệt hoa/thường) hoặc, với ``binary``, là phần mở đầu tệp.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

CommonPath = Tuple[str, str, Optional[bytes]]

STATIC_PATHS: List[CommonPath] = [
    # biến môi trường, khóa, thông tin xác thực
    ("/.env", "text", b"="),
    ("/.env.local", "text", b"="),
    ("/.env.production", "text", b"="),
    ("/.env.backup", "text", b"="),
    ("/.htpasswd", "text", b":"),
    ("/id_rsa", "text", b"PRIVATE KEY"),
    ("/.ssh/id_rsa", "text", b"PRIVATE KEY"),
    ("/.aws/credentials", "text", b"aws_"),
    ("/credentials.json", "text", None),
    ("/secrets.json", "text", None),
    # kho mã nguồn / siêu dữ liệu
    ("/.git/config", "text", b"[core]"),
    ("/.git/HEAD", "text", b"ref:"),
    ("/.svn/wc.db", "binary", b"SQLite format 3"),
    ("/.DS_Store", "binary", b"\x00\x00\x00\x01Bud1"),
    # cấu hình ứng dụng (kể cả bản sao lưu)
    ("/web.config", "text", b"<configuration"),
    ("/web.config.bak", "text", None),
    ("/web.config.old", "text", None),
    ("/wp-config.php.bak", "text", b"DB_"),
    ("/wp-config.php.old", "text", b"DB_"),
    ("/wp-config.php.save", "text", b"DB_"),
    ("/wp-config.php~", "text", b"DB_"),
    ("/config.php.bak", "text", None),
    ("/config.php.old", "text", None),
    ("/config.php~", "text", None),
    ("/configuration.php.bak", "text", None),
    ("/config.inc.php.bak", "text", None),
    ("/config.json", "text", None),
    ("/config.yml", "text", None),
    ("/appsettings.json", "text", None),
    ("/application.properties", "text", None),
    ("/docker-compose.yml", "text", b"services"),
    # sao lưu, kết xuất cơ sở dữ liệu
    ("/backup.zip", "binary", b"PK"),
    ("/backup.tar.gz", "binary", b"\x1f\x8b"),
    ("/backup.rar", "binary", b"Rar!"),
    ("/backup.7z", "binary", b"7z\xbc\xaf"),
    ("/backup.sql", "text", None),
    ("/backup.bak", "text", None),
    ("/backups.zip", "binary", b"PK"),
    ("/site.zip", "binary", b"PK"),
    ("/www.zip", "binary", b"PK"),
    ("/website.zip", "binary", b"PK"),
    ("/public_html.zip", "binary", b"PK"),
    ("/db.zip", "binary", b"PK"),
    ("/db.sql", "text", None),
    ("/database.sql", "text", None),
    ("/dump.sql", "text", None),
    ("/data.sql", "text", None),
    ("/mysql.sql", "text", None),
    ("/db_backup.sql", "text", None),
    # nhật ký
    ("/error.log", "text", None),
    ("/error_log", "text", None),
    ("/debug.log", "text", None),
    ("/access.log", "text", None),
    ("/logs/error.log", "text", None),
    ("/storage/logs/laravel.log", "text", None),
    # trang chẩn đoán lộ ra
    ("/phpinfo.php", "html", b"phpinfo"),
    ("/info.php", "html", b"phpinfo"),
    ("/server-status", "html", b"Apache Server Status"),
    ("/server-info", "html", b"Apache Server Information"),
    ("/phpmyadmin/", "html", b"phpMyAdmin"),
    ("/adminer.php", "html", b"Adminer"),
    # thư mục cho phép liệt kê nội dung
    ("/backup/", "html", b"Index of"),
    ("/backups/", "html", b"Index of"),
    ("/old/", "html", b"Index of"),
    ("/bak/", "html", b"Index of"),
    ("/temp/", "html", b"Index of"),
    ("/uploads/", "html", b"Index of"),
    ("/files/", "html", b"Index of"),
    ("/sql/", "html", b"Index of"),
    ("/db/", "html", b"Index of"),
    ("/dump/", "html", b"Index of"),
    ("/private/", "html", b"Index of"),
]

HOST_SUFFIXES: List[Tuple[str, str, Optional[bytes]]] = [
    (".zip", "binary", b"PK"),
    (".tar.gz", "binary", b"\x1f\x8b"),
    (".rar", "binary", b"Rar!"),
    (".sql", "text", None),
]


def host_named_paths(host: str) -> List[CommonPath]:
    """Tên tệp sao lưu theo tên miền: ``<host>.zip``, ``<host không www>.zip``, ``<nhãn đầu>.zip``... (cố định, ít)."""
    host = (host or "").strip().lower().rstrip(".")
    if not host or host.replace(".", "").isdigit() or ":" in host:
        return []
    bare = host[4:] if host.startswith("www.") else host
    names: List[str] = []
    for name in (bare, bare.split(".")[0]):
        if name and name not in names:
            names.append(name)
    return [(f"/{name}{suffix}", kind, sig) for name in names for suffix, kind, sig in HOST_SUFFIXES]


def build_probe_list(host: str) -> List[CommonPath]:
    seen = set()
    out: List[CommonPath] = []
    for item in list(STATIC_PATHS) + host_named_paths(host):
        if item[0] not in seen:
            seen.add(item[0])
            out.append(item)
    return out
