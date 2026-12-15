"""P44 – Kho dữ liệu theo URL: lần quét sau chỉ tải URL chưa có.

Mỗi trang (scheme, host, port) có một kho ``<kho>/<scheme>_<host>_<port>/``: ``index.json`` (URL chuẩn hoá → các phiên bản đã
tải, mỗi phiên bản có SHA-256, thời điểm tải, độ sâu...) và ``files/<2 ký tự đầu SHA>/<SHA>`` (nội dung, lưu theo băm nên hai URL
cùng nội dung chỉ tốn một bản). Hash khác với bản đã lưu thì giữ thêm một phiên bản mới (bản cũ không mất).

Chế độ phân tích của lần quét có dùng kho (``mode``):

- ``all``: URL đã có trong kho được lấy từ kho (không gửi yêu cầu, không tính vào số tệp tải) và vẫn nằm trong dữ liệu phân tích;
- ``new``: URL đã có trong kho bị bỏ qua; chỉ phân tích phần mới tải.

``refresh=True``: bỏ qua kho, tải lại mọi URL (phiên bản mới nếu nội dung đổi). Kho chỉ chứa nội dung công khai đã tải hợp lệ
qua Collection (đã tuân thủ robots.txt và phạm vi); thư mục kho chứa dữ liệu nhạy cảm, không chia sẻ.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

MODES = ("all", "new")
CATEGORIES = ("html", "images", "documents", "other")
INDEX_VERSION = 1


def origin_key(url: str) -> str:
    """Khoá thư mục kho của một trang: ``scheme_host_port``."""
    parts = urlsplit(url.strip())
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "unknown").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return re.sub(r"[^a-z0-9._-]", "_", f"{scheme}_{host}_{port}")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class UrlStore:
    def __init__(
        self,
        root: Path,
        site_url: str,
        *,
        mode: str = "all",
        refresh: bool = False,
        normalize: Callable[[str], str] | None = None,
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        if normalize is None:
            from .collection import DataCollector  # tránh nhập vòng ở mức module

            normalize = DataCollector.normalize_url
        self.dir = Path(root) / origin_key(site_url)
        self.site_url = site_url
        self.mode = mode
        self.refresh = bool(refresh)
        self._normalize = normalize
        self.entries: dict[str, list[dict[str, Any]]] = {}
        self._load()

    # ------------------------------------------------------------------ đọc/ghi chỉ mục
    @property
    def include(self) -> bool:
        """True nếu URL đã có trong kho vẫn nằm trong dữ liệu phân tích (chế độ ``all``)."""
        return self.mode == "all"

    @property
    def index_path(self) -> Path:
        return self.dir / "index.json"

    def _load(self) -> None:
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        entries = data.get("entries") if isinstance(data, dict) else None
        if isinstance(entries, dict):
            self.entries = {
                str(url): [v for v in versions if isinstance(v, dict) and isinstance(v.get("sha256"), str)]
                for url, versions in entries.items()
                if isinstance(versions, list)
            }

    def save(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        payload = {"version": INDEX_VERSION, "site": self.site_url, "entries": self.entries}
        descriptor, temp = tempfile.mkstemp(prefix=".index_", suffix=".tmp", dir=self.dir)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False, indent=1))
        os.replace(temp, self.index_path)

    # ------------------------------------------------------------------ tra cứu
    def _file(self, sha: str) -> Path:
        return self.dir / "files" / sha[:2] / sha

    def lookup(self, url: str) -> dict[str, Any] | None:
        """Phiên bản mới nhất của URL nếu dùng được (không ở chế độ làm mới và tệp còn trong kho)."""
        if self.refresh:
            return None
        versions = self.entries.get(self._normalize(url)) or []
        for version in reversed(versions):
            if self._file(version["sha256"]).is_file():
                return version
        return None

    def stats(self) -> dict[str, int]:
        return {
            "urls": len(self.entries),
            "versions": sum(len(v) for v in self.entries.values()),
        }

    # ------------------------------------------------------------------ lấy từ kho ra thư mục thu thập của lần quét
    def materialize(self, version: dict[str, Any], storage_dir: str | Path, source_url: str) -> tuple[str, str]:
        """Sao nội dung từ kho vào ``<storage_dir>/<nhóm>/``; trả về (đường dẫn, tên tệp). ``OSError`` nếu thất bại."""
        category = str(version.get("category") or "other")
        file_name = Path(str(version.get("file_name") or version["sha256"][:12])).name or version["sha256"][:12]
        directory = Path(storage_dir) / category
        directory.mkdir(parents=True, exist_ok=True)
        destination = directory / file_name
        if destination.exists():
            path = Path(file_name)
            suffix = hashlib.sha256(source_url.encode("utf-8")).hexdigest()[:10]
            destination = directory / f"{path.stem}_{suffix}{path.suffix}"
            counter = 1
            while destination.exists():
                destination = directory / f"{path.stem}_{suffix}_{counter}{path.suffix}"
                counter += 1
        shutil.copyfile(self._file(version["sha256"]), destination)
        return str(destination), destination.name

    # ------------------------------------------------------------------ cập nhật kho sau khi tải
    def update_from(self, collection_result: dict[str, Any], job_name: str = "") -> dict[str, int]:
        """Ghi các tệp vừa tải thành công (không tính tệp lấy từ kho) vào kho. Trả về số URL mới / phiên bản mới / không đổi."""
        added = changed = same = 0
        for record in collection_result.get("resources") or []:
            if not isinstance(record, dict) or record.get("collection_status") != "success" or record.get("reused_from_store"):
                continue
            source, path = record.get("source_url"), record.get("storage_path")
            if not isinstance(source, str) or not isinstance(path, str) or not Path(path).is_file():
                continue
            key = self._normalize(source)
            sha = _sha256(Path(path))
            target = self._file(sha)
            if not target.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
            versions = self.entries.setdefault(key, [])
            known = next((v for v in versions if v.get("sha256") == sha), None)
            if known is not None:
                known["last_seen"] = _now()
                same += 1
                continue
            versions.append(
                {
                    "sha256": sha,
                    "size": record.get("file_size"),
                    "collected_at": record.get("collected_at"),
                    "last_seen": _now(),
                    "depth": record.get("depth"),
                    "content_type": record.get("content_type"),
                    "resource_type": record.get("resource_type"),
                    "final_url": record.get("final_url"),
                    "http_status": record.get("http_status"),
                    "file_name": record.get("file_name"),
                    "category": Path(path).parent.name if Path(path).parent.name in CATEGORIES else "other",
                    "job": job_name,
                }
            )
            if len(versions) == 1:
                added += 1
            else:
                changed += 1
        if added or changed or same:
            self.save()
        return {"new_urls": added, "new_versions": changed, "unchanged": same}

    # ------------------------------------------------------------------ xuất toàn bộ kho thành một "lần quét" để phân tích
    def export_job(self, job_dir: Path) -> int:
        """Dựng ``job_dir`` (mới) từ bản mới nhất của mọi URL trong kho: ``collected/``, ``collection_results.json`` và
        ``discovery_results.json`` tối thiểu. Trả về số tài nguyên. Dùng cho phân tích lượt 2 trên toàn bộ dữ liệu của trang."""
        job_dir = Path(job_dir)
        storage = job_dir / "collected"
        storage.mkdir(parents=True, exist_ok=False)
        records: list[dict[str, Any]] = []
        for url, versions in sorted(self.entries.items()):
            version = next((v for v in reversed(versions) if self._file(v["sha256"]).is_file()), None)
            if version is None:
                continue
            path, name = self.materialize(version, storage, url)
            records.append(
                {
                    "source_url": url,
                    "discovered_from": None,
                    "discovery_method": "store",
                    "final_url": version.get("final_url") or url,
                    "collected_at": version.get("collected_at") or _now(),
                    "http_status": version.get("http_status") or 200,
                    "content_type": version.get("content_type"),
                    "content_length": version.get("size"),
                    "file_size": version.get("size") or 0,
                    "resource_type": version.get("resource_type"),
                    "file_name": name,
                    "storage_path": path,
                    "robots_status": "allowed",
                    "robots_disallowed": False,
                    "scope_status": "internal",
                    "crawl_status": "fetched",
                    "depth": version.get("depth"),
                    "collection_status": "success",
                    "error": None,
                    "reused_from_store": True,
                }
            )
        (job_dir / "discovery_results.json").write_text(
            json.dumps({"target_url": self.site_url, "discovered_urls": [], "pages": []}, ensure_ascii=False), encoding="utf-8"
        )
        (job_dir / "collection_results.json").write_text(
            json.dumps(
                {
                    "target_url": self.site_url,
                    "collected_at": _now(),
                    "discovery_input": str(job_dir / "discovery_results.json"),
                    "summary": {
                        "candidates": len(records),
                        "stopped_by_user": False,
                        "reused_from_store": len(records),
                        "skipped_in_store": 0,
                        "downloads_attempted": 0,
                        "requests_sent": 0,
                        "bytes_collected": 0,
                        "succeeded": len(records),
                        "failed": 0,
                        "skipped": 0,
                        "too_large": 0,
                        "redirect_rejected": 0,
                    },
                    "resources": records,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        return len(records)
