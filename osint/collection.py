from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Protocol, Set, Tuple
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

import requests


LOGGER = logging.getLogger(__name__)

REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
RETRYABLE_STATUS_CODES = {408, 429, 500, 502, 503, 504}
MIME_TYPES: Dict[str, Tuple[str, str, str]] = {
    "text/html": ("html", ".html", "html"),
    "application/pdf": ("pdf", ".pdf", "documents"),
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": (
        "docx",
        ".docx",
        "documents",
    ),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": (
        "xlsx",
        ".xlsx",
        "documents",
    ),
    "text/csv": ("csv", ".csv", "documents"),
    "application/vnd.ms-excel": ("csv", ".csv", "documents"),
    "application/json": ("json", ".json", "documents"),
    "text/plain": ("txt", ".txt", "documents"),
    "image/png": ("image", ".png", "images"),
    "image/jpeg": ("image", ".jpg", "images"),
    "image/gif": ("image", ".gif", "images"),
}
WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}


class _ResponseProtocol(Protocol):
    @property
    def status_code(self) -> int: ...

    @property
    def headers(self) -> Any: ...

    @property
    def reason(self) -> Any: ...

    def iter_content(self, *args: Any, **kwargs: Any) -> Any: ...

    def iter_lines(self, *args: Any, **kwargs: Any) -> Any: ...

    def close(self) -> None: ...


class _SessionProtocol(Protocol):
    @property
    def headers(self) -> Any: ...

    def get(self, url: str, **kwargs: Any) -> Any: ...


@dataclass
class CollectionConfig:
    input_file: str = "output/discovery_results.json"
    output_file: str = "output/collection_results.json"
    storage_dir: str = "output/collected"
    user_agent: str = "OSINTResearchBot"
    timeout_seconds: float = 10.0
    max_retries: int = 2
    request_delay_seconds: float = 0.2
    max_downloads: int = 100
    max_requests: int = 500
    max_file_size_bytes: int = 20_000_000
    max_total_size_bytes: int = 100_000_000
    max_redirects: int = 10
    follow_redirects: bool = True
    allowed_content_types: Dict[str, str] = field(default_factory=lambda: {
        "text/html": "html",
        "application/pdf": "pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
        "text/csv": "csv",
        "application/vnd.ms-excel": "csv",
        "application/json": "json",
        "text/plain": "txt",
        "image/png": "image",
        "image/jpeg": "image",
        "image/gif": "image",
    })
    allowed_hosts: List[str] = field(default_factory=lambda: ["127.0.0.1"])
    allowed_ports: List[int] = field(default_factory=lambda: [8000])
    allowed_schemes: List[str] = field(default_factory=lambda: ["http", "https"])
    allow_unknown_robots: bool = False
    # True = không tải URL bị robots.txt chặn (robots_status "blocked" hoặc robots_disallowed); bản ghi
    # thành "skipped" (vẫn quét theo URL/tên tệp ở P30c). Mặc định False giữ hành vi cũ cho web thử.
    skip_robots_disallowed: bool = False
    # True = trong cùng ngân sách tải, tải trước các URL có đuôi tài liệu xử lý được (pdf, docx, xlsx, csv, json, txt)
    # rồi mới tới các URL còn lại; thứ tự tương đối trong mỗi nhóm giữ nguyên. Mặc định False giữ hành vi cũ.
    prioritize_documents: bool = False
    # P55: số yêu cầu thăm dò tối đa ở bước ước lượng (None = thăm dò mọi URL chưa rõ kích thước, như trước). Quá số này,
    # URL được xếp loại theo đuôi tệp (hoặc "unknown" nếu không có đuôi quen thuộc) và dung lượng được ước tính từ mẫu.
    preview_probe_limit: Optional[int] = None
    # P55: True = đã biết loại từ đuôi tệp thì không gửi yêu cầu thăm dò (đuôi không hỗ trợ -> "unsupported").
    preview_skip_by_extension: bool = False
    # P56: tổng thời gian tối đa cho MỘT tệp (giây, tính từ lúc nhận phần thân); None = không giới hạn như trước. Timeout
    # của requests chỉ áp cho từng lần đọc, nên một máy chủ nhả dữ liệu từng giọt có thể giữ một tệp rất lâu.
    max_file_seconds: Optional[float] = None

    def __post_init__(self) -> None:
        if self.max_file_seconds is not None and (
            isinstance(self.max_file_seconds, bool)
            or not isinstance(self.max_file_seconds, (int, float))
            or not math.isfinite(self.max_file_seconds)
            or self.max_file_seconds <= 0
        ):
            raise ValueError("max_file_seconds must be None or a positive number")
        if self.preview_probe_limit is not None and (type(self.preview_probe_limit) is not int or self.preview_probe_limit < 0):
            raise ValueError("preview_probe_limit must be None or a non-negative integer")
        if type(self.preview_skip_by_extension) is not bool:
            raise ValueError("preview_skip_by_extension must be a boolean")
        if type(self.skip_robots_disallowed) is not bool:
            raise ValueError("skip_robots_disallowed must be a boolean")
        if type(self.prioritize_documents) is not bool:
            raise ValueError("prioritize_documents must be a boolean")
        for field_name in ("input_file", "output_file", "storage_dir", "user_agent"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must be a non-empty string")
        positive_int_fields = (
            "max_downloads",
            "max_requests",
            "max_file_size_bytes",
            "max_total_size_bytes",
            "max_redirects",
        )
        for field_name in positive_int_fields:
            value = getattr(self, field_name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{field_name} must be a positive integer")
        if type(self.max_retries) is not int or self.max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be positive")
        if (
            isinstance(self.request_delay_seconds, bool)
            or not isinstance(self.request_delay_seconds, (int, float))
            or not math.isfinite(self.request_delay_seconds)
            or self.request_delay_seconds < 0
        ):
            raise ValueError("request_delay_seconds must be non-negative")
        if not self.allowed_hosts or any(not isinstance(host, str) or not host for host in self.allowed_hosts):
            raise ValueError("allowed_hosts must contain non-empty host names")
        if not self.allowed_ports or any(
            type(port) is not int or not 1 <= port <= 65535
            for port in self.allowed_ports
        ):
            raise ValueError("allowed_ports must contain valid port numbers")
        if not self.allowed_schemes or any(
            scheme not in {"http", "https"} for scheme in self.allowed_schemes
        ):
            raise ValueError("allowed_schemes may contain only http and https")
        if not isinstance(self.allowed_content_types, dict) or any(
            not isinstance(mime, str)
            or not isinstance(resource_type, str)
            or not mime
            or not resource_type
            for mime, resource_type in self.allowed_content_types.items()
        ):
            raise ValueError("allowed_content_types must map MIME types to resource types")
        if type(self.allow_unknown_robots) is not bool:
            raise ValueError("allow_unknown_robots must be a boolean")
        if type(self.follow_redirects) is not bool:
            raise ValueError("follow_redirects must be a boolean")

    @classmethod
    def load(
        cls,
        path: str | Path,
        discovery_config: Optional[Any] = None,
    ) -> "CollectionConfig":
        config_path = Path(path)
        if not config_path.exists():
            data: Dict[str, Any] = {}
        else:
            with config_path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
        if not isinstance(data, dict):
            raise ValueError("Collection configuration must be a JSON object")
        if discovery_config is not None:
            for name in (
                "user_agent",
                "timeout_seconds",
                "request_delay_seconds",
                "allow_unknown_robots",
                "follow_redirects",
            ):
                data.setdefault(name, getattr(discovery_config, name))
            data.setdefault(
                "skip_robots_disallowed",
                not getattr(discovery_config, "verify_disallowed_access", True),
            )
            for name in ("allowed_hosts", "allowed_ports", "allowed_schemes"):
                discovery_values = getattr(discovery_config, name)
                collection_values = data.get(name, discovery_values)
                if not isinstance(collection_values, list):
                    raise ValueError(f"Collection {name} must be a list")
                if name == "allowed_hosts":
                    discovery_values = {value.lower() for value in discovery_values}
                    data[name] = [
                        value for value in collection_values
                        if isinstance(value, str) and value.lower() in discovery_values
                    ]
                elif name == "allowed_schemes":
                    discovery_values = {value.lower() for value in discovery_values}
                    data[name] = [
                        value for value in collection_values
                        if isinstance(value, str) and value.lower() in discovery_values
                    ]
                else:
                    data[name] = [
                        value for value in collection_values
                        if value in discovery_values
                    ]
                if not data[name]:
                    raise ValueError(
                        f"Collection {name} has no overlap with Discovery scope"
                    )
        return cls(**data)


class _CollectionError(Exception):
    def __init__(
        self,
        message: str,
        status: str = "failed",
        final_url: Optional[str] = None,
        http_status: Optional[int] = None,
        content_type: Optional[str] = None,
        content_length: Optional[int] = None,
    ):
        self.status = status
        self.final_url = final_url
        self.http_status = http_status
        self.content_type = content_type
        self.content_length = content_length
        self.file_size = 0
        self.resource_type: Optional[str] = None
        self.total_limit = False  # P56: lỗi do chạm tổng dung lượng tối đa (không phải lỗi của riêng tệp này)
        super().__init__(message)


# P56: số lần liên tiếp tệp bị loại vì chạm tổng dung lượng thì coi là đã chạm trần (dừng gửi yêu cầu cho các tệp sau).
TOTAL_LIMIT_CONSECUTIVE_HITS = 3
# P56: khi người dùng bấm Dừng lúc một tệp đang tải, tệp đó được tải nốt (giữ hợp đồng P40) nhưng chỉ trong khoảng này;
# quá thời gian ân hạn thì bỏ tệp đó (thành "skipped", vẫn quét theo URL/tên tệp) để Dừng có hiệu lực nhanh.
STOP_GRACE_SECONDS = 5.0
LIMIT_SKIP_MESSAGE = "Total download size limit reached; scanned by URL and file name only"
STOP_SKIP_MESSAGE = "Stopped by user; scanned by URL and file name only"

DOCUMENT_EXTENSIONS = (".pdf", ".docx", ".xlsx", ".csv", ".json", ".txt")
# P55: đuôi tệp chắc chắn không thuộc loại nào được hỗ trợ tải/trích xuất (ảnh png/jpg/gif và html thì có, nên không nằm ở đây).
UNSUPPORTED_EXTENSIONS = frozenset({
    ".zip", ".rar", ".7z", ".gz", ".tar", ".tgz", ".bz2", ".mp4", ".mp3", ".avi", ".mov", ".wmv", ".flv", ".wav",
    ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".ico", ".svg", ".webp", ".bmp", ".tif", ".tiff",
    ".doc", ".xls", ".ppt", ".pptx", ".rtf", ".odt", ".exe", ".msi", ".apk", ".iso", ".dmg",
    ".sql", ".bak", ".old", ".log", ".env", ".xml", ".yml", ".yaml", ".ini", ".conf", ".pem", ".key",
})
_IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".gif"})


class DataCollector:
    def __init__(
        self,
        config: Optional[CollectionConfig] = None,
        session: Optional[_SessionProtocol] = None,
    ):
        self.config = config or CollectionConfig()
        self.session = session if session is not None else requests.Session()
        self.session.headers.update({"User-Agent": self.config.user_agent})
        self.request_count = 0
        self.download_count = 0
        self.total_size_bytes = 0
        self.robots_cache: Dict[str, Tuple[str, Optional[RobotFileParser]]] = {}
        self._last_request_started: Optional[float] = None
        # P40: hàm không đối số; trả True khi người dùng yêu cầu dừng (dừng sau tệp đang tải, giữ phần đã có).
        self.should_stop: Optional[Callable[[], bool]] = None
        # P44: kho dữ liệu theo URL (osint.store.UrlStore); URL đã có trong kho không bị tải lại.
        self.store_reuse: Optional[Any] = None
        # P55: bộ phát sự kiện tiến độ (osint.progress.ProgressEmitter) hoặc None.
        self.progress: Optional[Any] = None
        # P56: chạm trần tổng dung lượng thì không gửi thêm yêu cầu tải.
        self._total_limit_hits = 0
        self.size_limit_hit = False

    def _size_limit_reached(self) -> bool:
        return self.size_limit_hit or self.total_size_bytes >= self.config.max_total_size_bytes

    def _emit(self, stage: str, *, force: bool = False, **fields: Any) -> None:
        if self.progress is not None:
            self.progress.emit(stage, force=force or fields.get("state") in {"start", "end"}, **fields)

    def _stop_requested(self) -> bool:
        return bool(self.should_stop is not None and self.should_stop())

    @staticmethod
    def normalize_url(url: str) -> str:
        try:
            parts = urlsplit(url)
            scheme = parts.scheme.lower()
            hostname = (parts.hostname or "").lower()
            port = parts.port
        except ValueError:
            return url
        if not scheme or not hostname:
            return url
        netloc = hostname
        if port is not None:
            netloc = f"{hostname}:{port}"
        path = parts.path
        if not path and scheme in {"http", "https"}:
            path = "/"  # https://host và https://host/ là cùng một trang
        return urlunsplit((scheme, netloc, path, parts.query, ""))

    def is_allowed_origin(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
            if parts.scheme.lower() not in {
                scheme.lower() for scheme in self.config.allowed_schemes
            }:
                return False
            if (parts.hostname or "").lower() not in {
                host.lower() for host in self.config.allowed_hosts
            }:
                return False
            port = parts.port
            if port is None:
                port = 80 if parts.scheme.lower() == "http" else 443
            return (
                port in self.config.allowed_ports
                and not parts.username
                and not parts.password
            )
        except ValueError:
            return False

    @staticmethod
    def _content_length(response: _ResponseProtocol) -> Optional[int]:
        value = response.headers.get("Content-Length")
        if value is None:
            return None
        try:
            length = int(value)
        except (TypeError, ValueError):
            return None
        return length if length >= 0 else None

    @staticmethod
    def _mime_type(content_type: Optional[str]) -> str:
        return (content_type or "").split(";", 1)[0].strip().lower()

    @staticmethod
    def _resource_type(
        mime_type: str,
        url: str,
        allowed_types: Dict[str, str],
    ) -> Optional[str]:
        configured = {mime.lower(): kind for mime, kind in allowed_types.items()}
        if mime_type in configured:
            extension = Path(unquote(urlsplit(url).path)).suffix.lower()
            if mime_type == "text/plain" and extension == ".csv" and "text/csv" in configured:
                return configured["text/csv"]
            return configured[mime_type]
        if mime_type not in {"", "application/octet-stream"}:
            return None

        extension = Path(unquote(urlsplit(url).path)).suffix.lower()
        extension_types = {
            ".html": ("text/html", "html"),
            ".htm": ("text/html", "html"),
            ".pdf": ("application/pdf", "pdf"),
            ".docx": (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "docx",
            ),
            ".xlsx": (
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "xlsx",
            ),
            ".csv": ("text/csv", "csv"),
            ".json": ("application/json", "json"),
            ".txt": ("text/plain", "txt"),
        }
        mapped = extension_types.get(extension)
        if mapped and mapped[0] in configured:
            return configured[mapped[0]]
        return None

    @staticmethod
    def _filename(url: str, resource_type: str, extension: str) -> str:
        raw_name = unquote(Path(urlsplit(url).path).name)
        raw_stem = Path(raw_name).stem or resource_type
        raw_extension = Path(raw_name).suffix
        safe_stem = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", raw_stem).strip(" .")
        if not safe_stem:
            safe_stem = resource_type
        if safe_stem.upper() in WINDOWS_RESERVED_NAMES:
            safe_stem = f"_{safe_stem}"
        candidate_extension = extension if extension else raw_extension
        safe_extension = (
            candidate_extension
            if re.fullmatch(r"\.[A-Za-z0-9._-]{1,16}", candidate_extension)
            else ".bin"
        )
        return f"{safe_stem[:120]}{safe_extension}"

    @staticmethod
    def _storage_category(resource_type: str) -> str:
        if resource_type == "html":
            return "html"
        if resource_type == "image":
            return "images"
        if resource_type in {"pdf", "docx", "xlsx", "csv", "json", "txt"}:
            return "documents"
        return "other"

    def _allocate_path(
        self,
        source_url: str,
        resource_type: str,
        extension: str,
        filename_url: Optional[str] = None,
    ) -> Tuple[Path, str]:
        category = self._storage_category(resource_type)
        directory = Path(self.config.storage_dir) / category
        directory.mkdir(parents=True, exist_ok=True)
        file_name = self._filename(filename_url or source_url, resource_type, extension)
        destination = directory / file_name
        if destination.exists():
            path = Path(file_name)
            suffix = hashlib.sha256(source_url.encode("utf-8")).hexdigest()[:10]
            destination = directory / f"{path.stem}_{suffix}{path.suffix}"
            file_name = destination.name
            counter = 1
            while destination.exists():
                destination = directory / f"{path.stem}_{suffix}_{counter}{path.suffix}"
                file_name = destination.name
                counter += 1
        return destination, file_name

    def _request_once(self, url: str) -> _ResponseProtocol:
        if self.request_count >= self.config.max_requests:
            raise _CollectionError("Collection request budget exhausted")
        if self._last_request_started is not None and self.config.request_delay_seconds:
            elapsed = time.monotonic() - self._last_request_started
            delay = self.config.request_delay_seconds - elapsed
            if delay > 0:
                time.sleep(delay)
        self.request_count += 1
        self._last_request_started = time.monotonic()
        return self.session.get(
            url,
            allow_redirects=False,
            stream=True,
            timeout=self.config.timeout_seconds,
            headers={"User-Agent": self.config.user_agent},
        )

    def _robots_for_origin(
        self,
        url: str,
    ) -> Tuple[str, Optional[RobotFileParser]]:
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        if origin in self.robots_cache:
            return self.robots_cache[origin]

        robots_url = self.normalize_url(f"{origin}/robots.txt")
        visited = {robots_url}
        current_url = robots_url
        parser: Optional[RobotFileParser] = None
        state = "unknown"
        try:
            for redirect_count in range(self.config.max_redirects + 1):
                if not self.is_allowed_origin(current_url):
                    state = "unknown"
                    break
                response = self._request_once(current_url)
                try:
                    if response.status_code in REDIRECT_STATUS_CODES:
                        location = response.headers.get("Location")
                        if not location or redirect_count >= self.config.max_redirects:
                            state = "unknown"
                            break
                        target = self.normalize_url(urljoin(current_url, location))
                        if target in visited or not self.is_allowed_origin(target):
                            state = "unknown"
                            break
                        visited.add(target)
                        current_url = target
                        continue
                    if response.status_code == 404:
                        state = "missing"
                    elif 200 <= response.status_code < 300:
                        lines = list(response.iter_lines(decode_unicode=True))
                        parser = RobotFileParser(robots_url)
                        parser.parse([
                            line.decode("utf-8", errors="replace")
                            if isinstance(line, bytes)
                            else line
                            for line in lines
                        ])
                        state = "success"
                    else:
                        state = "unknown"
                finally:
                    response.close()
                break
        except (requests.RequestException, _CollectionError):
            state = "unknown"

        self.robots_cache[origin] = (state, parser)
        return state, parser

    def _redirect_allowed(self, url: str) -> Tuple[bool, str]:
        state, parser = self._robots_for_origin(url)
        if state == "missing":
            return True, ""
        if state != "success" or parser is None:
            if self.config.allow_unknown_robots:
                return True, ""
            return False, "robots status is unknown and allow_unknown_robots is false"
        try:
            if parser.can_fetch(self.config.user_agent, url):
                return True, ""
        except Exception:
            if self.config.allow_unknown_robots:
                return True, ""
            return False, "could not evaluate robots policy for redirect target"
        return False, "redirect target is disallowed by robots.txt"

    def _open_response(self, source_url: str) -> Tuple[_ResponseProtocol, str]:
        current_url = self.normalize_url(source_url)
        visited = {current_url}
        redirects_followed = 0
        retries = 0

        while True:
            try:
                response = self._request_once(current_url)
            except requests.Timeout as exc:
                if retries < self.config.max_retries:
                    retries += 1
                    continue
                raise _CollectionError(f"request timed out: {exc}") from exc
            except requests.RequestException as exc:
                if retries < self.config.max_retries:
                    retries += 1
                    continue
                raise _CollectionError(f"connection error: {exc}") from exc

            if response.status_code in REDIRECT_STATUS_CODES:
                location = response.headers.get("Location")
                if not location:
                    return response, current_url
                target_url = self.normalize_url(urljoin(current_url, location))
                if not self.is_allowed_origin(target_url):
                    status_code = response.status_code
                    response.close()
                    raise _CollectionError(
                        f"redirect target is outside configured scope: {target_url}",
                        status="redirect_rejected",
                        final_url=target_url,
                        http_status=status_code,
                    )
                if not self.config.follow_redirects:
                    return response, current_url
                if target_url in visited or redirects_followed >= self.config.max_redirects:
                    status_code = response.status_code
                    response.close()
                    reason = "redirect loop" if target_url in visited else "redirect limit exceeded"
                    raise _CollectionError(
                        reason,
                        status="redirect_rejected",
                        final_url=target_url,
                        http_status=status_code,
                    )
                allowed, reason = self._redirect_allowed(target_url)
                if not allowed:
                    status_code = response.status_code
                    response.close()
                    raise _CollectionError(
                        reason,
                        status="redirect_rejected",
                        final_url=target_url,
                        http_status=status_code,
                    )
                response.close()
                visited.add(target_url)
                current_url = target_url
                redirects_followed += 1
                retries = 0
                continue

            if (
                response.status_code in RETRYABLE_STATUS_CODES
                and retries < self.config.max_retries
            ):
                response.close()
                retries += 1
                continue
            return response, current_url

    def _download_allowed(self, candidate: Dict[str, Any]) -> bool:
        """Cùng điều kiện phạm vi/robots với ``_collect_one`` (dùng để quyết định có lấy từ kho hay không)."""
        if not self.is_allowed_origin(candidate["source_url"]):
            return False
        if self.config.skip_robots_disallowed and (
            candidate.get("robots_status") == "blocked" or candidate.get("robots_disallowed")
        ):
            return False
        if (
            candidate.get("robots_status") not in {"allowed", "blocked", "missing"}
            and not self.config.allow_unknown_robots
        ):
            return False
        return True

    def _stored_version(self, candidate: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if self.store_reuse is None or not self._download_allowed(candidate):
            return None
        return self.store_reuse.lookup(candidate["source_url"])

    def _reused_record(self, candidate: Dict[str, Any], version: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Bản ghi cho URL lấy từ kho (không gửi yêu cầu mạng); ``None`` nếu không sao chép được (khi đó tải bình thường)."""
        try:
            path, name = self.store_reuse.materialize(version, self.config.storage_dir, candidate["source_url"])
        except OSError:
            return None
        record = self._candidate_record(
            candidate,
            final_url=version.get("final_url") or candidate["source_url"],
            http_status=version.get("http_status") or 200,
            content_type=version.get("content_type"),
            content_length=version.get("size"),
            file_size=int(version.get("size") or 0),
            resource_type=version.get("resource_type"),
            file_name=name,
            storage_path=path,
            collection_status="success",
        )
        record["collected_at"] = version.get("collected_at") or record["collected_at"]
        record["reused_from_store"] = True
        return record

    def _candidate_record(
        self,
        candidate: Dict[str, Any],
        *,
        final_url: Optional[str] = None,
        http_status: Optional[int] = None,
        content_type: Optional[str] = None,
        content_length: Optional[int] = None,
        file_size: int = 0,
        resource_type: Optional[str] = None,
        file_name: Optional[str] = None,
        storage_path: Optional[str] = None,
        collection_status: str,
        error: Optional[str] = None,
    ) -> Dict[str, Any]:
        return {
            "source_url": candidate["source_url"],
            "discovered_from": candidate.get("discovered_from"),
            "discovery_method": candidate.get("discovery_method"),
            "final_url": final_url,
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "http_status": http_status,
            "content_type": content_type,
            "content_length": content_length,
            "file_size": file_size,
            "resource_type": resource_type,
            "file_name": file_name,
            "storage_path": storage_path,
            "robots_status": candidate.get("robots_status", "unknown"),
            "robots_disallowed": candidate.get("robots_disallowed", False),
            "scope_status": candidate.get("scope_status"),
            "crawl_status": candidate.get("crawl_status"),
            "depth": candidate.get("depth"),
            "collection_status": collection_status,
            "error": error,
        }

    def _collect_one(self, candidate: Dict[str, Any]) -> Dict[str, Any]:
        source_url = candidate["source_url"]
        if not self.is_allowed_origin(source_url):
            return self._candidate_record(
                candidate,
                collection_status="skipped",
                error="URL is outside configured scope",
            )
        if self.config.skip_robots_disallowed and (
            candidate.get("robots_status") == "blocked" or candidate.get("robots_disallowed")
        ):
            return self._candidate_record(
                candidate,
                collection_status="skipped",
                error="URL is blocked by robots.txt and skip_robots_disallowed is true",
            )
        if (
            candidate.get("robots_status") not in {"allowed", "blocked", "missing"}
            and not self.config.allow_unknown_robots
        ):
            return self._candidate_record(
                candidate,
                collection_status="skipped",
                error="robots status is unknown and allow_unknown_robots is false",
            )
        if self.download_count >= self.config.max_downloads:
            return self._candidate_record(
                candidate,
                collection_status="skipped",
                error="Collection download limit reached",
            )

        self.download_count += 1
        temporary_path: Optional[Path] = None
        response: Optional[_ResponseProtocol] = None
        final_url: Optional[str] = None
        status_code: Optional[int] = None
        content_type: Optional[str] = None
        content_length: Optional[int] = None
        resource_type: Optional[str] = None
        try:
            response, final_url = self._open_response(source_url)
            status_code = response.status_code
            content_type = response.headers.get("Content-Type")
            mime_type = self._mime_type(content_type)
            resource_type = self._resource_type(
                mime_type,
                final_url,
                self.config.allowed_content_types,
            )
            content_length = self._content_length(response)
            if not 200 <= status_code < 300:
                error = _CollectionError(
                    f"HTTP {status_code} {response.reason or ''}".strip(),
                    final_url=final_url,
                    http_status=status_code,
                    content_type=content_type,
                    content_length=content_length,
                )
                error.resource_type = resource_type
                raise error
            if resource_type is None:
                raise _CollectionError(
                    f"unsupported content type: {content_type or 'unknown'}",
                    status="skipped",
                    final_url=final_url,
                    http_status=status_code,
                    content_type=content_type,
                    content_length=content_length,
                )
            if content_length is not None and content_length > self.config.max_file_size_bytes:
                error = _CollectionError(
                    "Content-Length exceeds max_file_size_bytes",
                    status="too_large",
                    final_url=final_url,
                    http_status=status_code,
                    content_type=content_type,
                    content_length=content_length,
                )
                error.resource_type = resource_type
                raise error
            remaining_total = self.config.max_total_size_bytes - self.total_size_bytes
            if content_length is not None and content_length > remaining_total:
                error = _CollectionError(
                    "Content-Length exceeds remaining max_total_size_bytes",
                    status="too_large",
                    final_url=final_url,
                    http_status=status_code,
                    content_type=content_type,
                    content_length=content_length,
                )
                error.resource_type = resource_type
                error.total_limit = True
                raise error

            type_info = MIME_TYPES.get(mime_type)
            if type_info and type_info[0] == resource_type:
                extension = type_info[1]
            else:
                resource_extensions = {
                    "html": ".html",
                    "pdf": ".pdf",
                    "docx": ".docx",
                    "xlsx": ".xlsx",
                    "csv": ".csv",
                    "json": ".json",
                    "txt": ".txt",
                    "image": Path(urlsplit(final_url).path).suffix or ".img",
                }
                extension = resource_extensions.get(
                    resource_type,
                    Path(urlsplit(final_url).path).suffix,
                )
            destination, file_name = self._allocate_path(
                source_url,
                resource_type,
                extension,
                filename_url=final_url,
            )
            descriptor, temp_name = tempfile.mkstemp(
                prefix=".collection_",
                suffix=".part",
                dir=destination.parent,
            )
            temporary_path = Path(temp_name)
            file_size = 0
            stop_noticed_at: Optional[float] = None
            deadline = (
                time.monotonic() + float(self.config.max_file_seconds) if self.config.max_file_seconds is not None else None
            )
            with os.fdopen(descriptor, "wb") as output_file:
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    file_size += len(chunk)
                    if file_size > self.config.max_file_size_bytes:
                        error = _CollectionError(
                            "Downloaded bytes exceed max_file_size_bytes",
                            status="too_large",
                            final_url=final_url,
                            http_status=status_code,
                            content_type=content_type,
                            content_length=content_length,
                        )
                        error.file_size = file_size
                        error.resource_type = resource_type
                        raise error
                    if file_size > remaining_total:
                        error = _CollectionError(
                            "Downloaded bytes exceed remaining max_total_size_bytes",
                            status="too_large",
                            final_url=final_url,
                            http_status=status_code,
                            content_type=content_type,
                            content_length=content_length,
                        )
                        error.file_size = file_size
                        error.resource_type = resource_type
                        error.total_limit = True
                        raise error
                    if deadline is not None and time.monotonic() > deadline:
                        error = _CollectionError(
                            f"Download exceeded max_file_seconds ({self.config.max_file_seconds:g}s)",
                            final_url=final_url,
                            http_status=status_code,
                            content_type=content_type,
                            content_length=content_length,
                        )
                        error.file_size = file_size
                        error.resource_type = resource_type
                        raise error
                    if self._stop_requested():
                        if stop_noticed_at is None:
                            stop_noticed_at = time.monotonic()
                    if stop_noticed_at is not None and time.monotonic() - stop_noticed_at > STOP_GRACE_SECONDS:
                        error = _CollectionError(
                            "Stopped by user during download; scanned by URL and file name only",
                            status="skipped",
                            final_url=final_url,
                            http_status=status_code,
                            content_type=content_type,
                            content_length=content_length,
                        )
                        error.file_size = file_size
                        error.resource_type = resource_type
                        raise error
                    output_file.write(chunk)
            os.rename(temporary_path, destination)
            temporary_path = None
            self.total_size_bytes += file_size
            self._total_limit_hits = 0
            return self._candidate_record(
                candidate,
                final_url=final_url,
                http_status=status_code,
                content_type=content_type,
                content_length=content_length,
                file_size=file_size,
                resource_type=resource_type,
                file_name=file_name,
                storage_path=str(destination),
                collection_status="success",
            )
        except _CollectionError as exc:
            if exc.total_limit:
                self._total_limit_hits += 1
                if self._total_limit_hits >= TOTAL_LIMIT_CONSECUTIVE_HITS:
                    self.size_limit_hit = True
            return self._candidate_record(
                candidate,
                final_url=exc.final_url,
                http_status=exc.http_status,
                content_type=exc.content_type,
                content_length=exc.content_length,
                file_size=exc.file_size,
                resource_type=exc.resource_type,
                collection_status=exc.status,
                error=str(exc),
            )
        except requests.RequestException as exc:
            return self._candidate_record(
                candidate,
                final_url=final_url,
                http_status=status_code,
                content_type=content_type,
                content_length=content_length,
                resource_type=resource_type,
                collection_status="failed",
                error=f"request error: {exc}",
            )
        except OSError as exc:
            return self._candidate_record(
                candidate,
                final_url=final_url,
                http_status=status_code,
                content_type=content_type,
                content_length=content_length,
                resource_type=resource_type,
                collection_status="failed",
                error=f"storage error: {exc}",
            )
        finally:
            if response is not None:
                response.close()
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError as cleanup_error:
                    LOGGER.error(
                        "Could not remove temporary collection file %s: %s",
                        temporary_path,
                        cleanup_error,
                    )

    @staticmethod
    def _pages_by_url(pages: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        indexed: Dict[str, Dict[str, Any]] = {}
        for page in pages:
            for field_name in ("requested_url", "final_url"):
                page_url = page.get(field_name)
                if isinstance(page_url, str) and page_url:
                    indexed.setdefault(DataCollector.normalize_url(page_url), page)
        return indexed

    def select_candidates(self, discovery_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        discovered_urls = discovery_result.get("discovered_urls")
        if not isinstance(discovered_urls, list):
            raise ValueError("Discovery JSON must contain a discovered_urls list")
        pages = discovery_result.get("pages", [])
        if not isinstance(pages, list):
            raise ValueError("Discovery JSON pages must be a list")
        robots_data = discovery_result.get("robots", {})
        robots_state = robots_data.get("status") if isinstance(robots_data, dict) else None
        pages_by_url = self._pages_by_url(pages)
        candidates: List[Dict[str, Any]] = []
        seen_urls: Set[str] = set()

        for discovered in discovered_urls:
            if not isinstance(discovered, dict):
                continue
            source_url = discovered.get("url")
            if not isinstance(source_url, str) or not source_url:
                continue
            normalized = self.normalize_url(source_url)
            if normalized in seen_urls:
                continue
            seen_urls.add(normalized)
            scope_status = discovered.get("scope_status")
            crawl_status = discovered.get("crawl_status")
            if scope_status != "internal":
                continue
            if crawl_status in {"external", "url_limit"}:
                continue
            page = pages_by_url.get(normalized)
            if page is None:
                final_url = discovered.get("http_final_url")
                if isinstance(final_url, str):
                    page = pages_by_url.get(self.normalize_url(final_url))
            robots_status = discovered.get("robots_status", "unknown")
            if robots_status == "unknown" and robots_state == "missing":
                robots_status = "missing"
            candidates.append({
                "source_url": normalized,
                "discovered_from": discovered.get("source_url"),
                "discovery_method": discovered.get("discovery_method"),
                "scope_status": scope_status,
                "robots_status": robots_status,
                "robots_disallowed": bool(discovered.get("robots_disallowed", False)),
                "crawl_status": crawl_status,
                "depth": discovered.get("depth"),
                "http_status": (
                    page.get("status_code") if page is not None
                    else discovered.get("http_status_code")
                ),
                "content_type": page.get("content_type") if page is not None else None,
                "http_final_url": (
                    page.get("final_url") if page is not None
                    else discovered.get("http_final_url")
                ),
                "http_headers": page.get("http_headers", {}) if page is not None else {},
                "fetch_status": page.get("fetch_status") if page is not None else None,
            })
        if self.config.prioritize_documents:
            candidates.sort(key=self._document_priority)  # sắp xếp ổn định
        return candidates

    @staticmethod
    def _document_priority(candidate: Dict[str, Any]) -> int:
        path = urlsplit(str(candidate.get("source_url") or "")).path.lower()
        return 0 if path.endswith(DOCUMENT_EXTENSIONS) else 1

    def preview(self, discovery_result: Dict[str, Any]) -> Dict[str, Any]:
        """Ước lượng phạm vi tải mà KHÔNG tải nội dung: mỗi URL chưa có thông tin kích thước chỉ nhận phần đầu phản hồi
        (mã trạng thái, loại nội dung, Content-Length) rồi đóng kết nối. Cùng quy tắc phạm vi/robots với ``collect``.

        P55: với ``preview_probe_limit`` thì số yêu cầu thăm dò bị chặn trên; URL vượt mức được xếp loại theo đuôi tệp
        (không rõ thì ``unknown``) và dung lượng tổng được ước tính từ các mẫu đã thăm dò."""
        self.request_count = 0
        self.download_count = 0
        self.total_size_bytes = 0
        self.robots_cache = {}
        self._last_request_started = None
        candidates = self.select_candidates(discovery_result)
        by_type: Dict[str, Dict[str, int]] = {}
        items: List[Dict[str, Any]] = []
        counts = {"robots_blocked": 0, "robots_unknown": 0, "out_of_scope": 0, "unsupported": 0, "probe_failed": 0, "too_large": 0, "in_store": 0}
        probe_error_kinds: Counter = Counter()
        stopped = False
        probes = 0
        limit = self.config.preview_probe_limit
        total = len(candidates)
        self._emit("preview", state="start", done=0, total=total, probes=0, errors=0, error_kinds={})
        for index, candidate in enumerate(candidates):
            if self._stop_requested():
                stopped = True
                break
            url = candidate["source_url"]
            self._emit(
                "preview", done=index, total=total, probes=probes, errors=counts["probe_failed"], url=url,
                error_kinds=dict(probe_error_kinds),
            )
            if not self.is_allowed_origin(url):
                counts["out_of_scope"] += 1
                continue
            if self.config.skip_robots_disallowed and (
                candidate.get("robots_status") == "blocked" or candidate.get("robots_disallowed")
            ):
                counts["robots_blocked"] += 1
                continue
            if (
                candidate.get("robots_status") not in {"allowed", "blocked", "missing"}
                and not self.config.allow_unknown_robots
            ):
                counts["robots_unknown"] += 1
                continue
            if self._stored_version(candidate) is not None:
                counts["in_store"] += 1
                continue
            resource_type: Optional[str] = None
            size: Optional[int] = None
            headers = candidate.get("http_headers") or {}
            known_type = candidate.get("content_type")
            if known_type and candidate.get("fetch_status") is not None:
                resource_type = self._resource_type(
                    self._mime_type(known_type), url, self.config.allowed_content_types
                )
                length = {str(k).lower(): v for k, v in headers.items()}.get("content-length") if isinstance(headers, dict) else None
                try:
                    size = int(length) if length is not None and int(length) >= 0 else None
                except (TypeError, ValueError):
                    size = None
            else:
                extension = Path(unquote(urlsplit(url).path)).suffix.lower()
                if self.config.preview_skip_by_extension and extension in UNSUPPORTED_EXTENSIONS:
                    counts["unsupported"] += 1
                    continue
                if limit is not None and probes >= limit:
                    # Hết lượt thăm dò: xếp loại theo đuôi tệp, dung lượng chưa rõ (việc tải sẽ kiểm tra loại thật).
                    if extension in _IMAGE_EXTENSIONS:
                        resource_type = "image"
                    else:
                        resource_type = self._resource_type("", url, self.config.allowed_content_types) or "unknown"
                else:
                    response: Optional[_ResponseProtocol] = None
                    probes += 1
                    try:
                        response, final_url = self._open_response(url)
                        if 200 <= response.status_code < 300:
                            resource_type = self._resource_type(
                                self._mime_type(response.headers.get("Content-Type")),
                                final_url,
                                self.config.allowed_content_types,
                            )
                            size = self._content_length(response)
                        else:
                            counts["probe_failed"] += 1
                            probe_error_kinds[f"HTTP {response.status_code}"] += 1
                            continue
                    except (requests.RequestException, _CollectionError) as exc:
                        counts["probe_failed"] += 1
                        probe_error_kinds["hết thời gian chờ" if isinstance(exc, requests.Timeout) or "timed out" in str(exc) else "lỗi kết nối"] += 1
                        continue
                    finally:
                        if response is not None:
                            response.close()
            if resource_type is None:
                counts["unsupported"] += 1
                continue
            if size is not None and size > self.config.max_file_size_bytes:
                counts["too_large"] += 1
                continue
            entry = by_type.setdefault(resource_type, {"count": 0, "known_bytes": 0, "unknown_size": 0})
            entry["count"] += 1
            if size is None:
                entry["unknown_size"] += 1
            else:
                entry["known_bytes"] += size
            items.append({"url": url, "resource_type": resource_type, "size": size})
        known_bytes = sum(v["known_bytes"] for v in by_type.values())
        unknown_size = sum(v["unknown_size"] for v in by_type.values())
        sampled = sum(1 for item in items if item["size"] is not None)
        estimated: Optional[int] = None
        if unknown_size and sampled >= 5:
            estimated = known_bytes + int(known_bytes / sampled * unknown_size)
        self._emit(
            "preview", state="end", done=total if not stopped else index, total=total, probes=probes,
            errors=counts["probe_failed"], error_kinds=dict(probe_error_kinds),
        )
        return {
            "target_url": discovery_result.get("target_url"),
            "candidates": len(candidates),
            "eligible": len(items),
            "known_bytes": known_bytes,
            "unknown_size": unknown_size,
            "estimated_bytes": estimated,
            "sampled": sampled,
            "by_type": by_type,
            **counts,
            "probe_error_kinds": dict(probe_error_kinds),
            "stopped_by_user": stopped,
            "requests_sent": self.request_count,
            "items": items,
        }

    def collect(
        self,
        discovery_result: Dict[str, Any],
        *,
        only_urls: Optional[Set[str]] = None,
        name_scan_rest: bool = False,
    ) -> Dict[str, Any]:
        """Tải các URL ứng viên. ``only_urls`` giới hạn danh sách tải; với ``name_scan_rest=True`` (P55) các URL còn lại
        không bị bỏ mà được ghi thành bản ghi ``skipped`` (không gửi yêu cầu), để Phát hiện vẫn quét theo URL/tên tệp."""
        self.request_count = 0
        self.download_count = 0
        self.total_size_bytes = 0
        self._total_limit_hits = 0
        self.size_limit_hit = False
        self.robots_cache = {}
        self._last_request_started = None
        candidates = self.select_candidates(discovery_result)
        reuse = self.store_reuse
        rest: List[Dict[str, Any]] = []
        if only_urls is not None:
            allowed = {self.normalize_url(u) for u in only_urls}
            selected: List[Dict[str, Any]] = []
            for c in candidates:
                if c["source_url"] in allowed or (reuse is not None and reuse.include and self._stored_version(c) is not None):
                    selected.append(c)
                else:
                    rest.append(c)
            candidates = selected
        records: List[Dict[str, Any]] = []
        stopped = False
        limit_reached = False
        limit_skipped = 0
        reused_count = 0
        skipped_in_store = 0
        total = len(candidates)
        failed = 0
        index = 0
        self._emit("download", state="start", done=0, total=total, bytes=0, errors=0)
        for index, candidate in enumerate(candidates):
            if self._stop_requested():
                stopped = True
                break
            self._emit(
                "download", done=index, total=total, bytes=self.total_size_bytes, errors=failed,
                url=candidate["source_url"], reused=reused_count, limit_reached=limit_reached,
            )
            version = self._stored_version(candidate)
            if version is not None:
                if not reuse.include:
                    skipped_in_store += 1
                    continue
                reused = self._reused_record(candidate, version)
                if reused is not None:
                    records.append(reused)
                    reused_count += 1
                    continue
            if limit_reached or self._size_limit_reached():
                # P56: đã chạm trần dung lượng: không gửi yêu cầu nữa; URL còn lại vẫn được quét theo URL/tên tệp.
                limit_reached = True
                records.append(self._candidate_record(candidate, collection_status="skipped", error=LIMIT_SKIP_MESSAGE))
                limit_skipped += 1
                continue
            record = self._collect_one(candidate)
            if record.get("collection_status") == "failed":
                failed += 1
            records.append(record)
        limit_reached = limit_reached or self.size_limit_hit
        stopped_name_only = 0
        if stopped and name_scan_rest:
            for candidate in candidates[index:]:
                records.append(self._candidate_record(candidate, collection_status="skipped", error=STOP_SKIP_MESSAGE))
                stopped_name_only += 1
        self._emit(
            "download", state="end", done=len(records) if not stopped else index, total=total,
            bytes=self.total_size_bytes, errors=failed, limit_reached=limit_reached, reused=reused_count,
        )
        name_only = 0
        if name_scan_rest:
            for candidate in rest:
                records.append(
                    self._candidate_record(
                        candidate,
                        collection_status="skipped",
                        error="Not selected for download; scanned by URL and file name only",
                    )
                )
                name_only += 1
        return {
            "target_url": discovery_result.get("target_url"),
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "discovery_input": self.config.input_file,
            "summary": {
                "candidates": len(candidates),
                "name_only_urls": name_only,
                "stopped_by_user": stopped,
                "size_limit_reached": limit_reached,
                "limit_skipped": limit_skipped,
                "stopped_name_only": stopped_name_only,
                "reused_from_store": reused_count,
                "skipped_in_store": skipped_in_store,
                "downloads_attempted": self.download_count,
                "requests_sent": self.request_count,
                "bytes_collected": self.total_size_bytes,
                "succeeded": sum(
                    record["collection_status"] == "success" and not record.get("reused_from_store") for record in records
                ),
                "failed": sum(record["collection_status"] == "failed" for record in records),
                "skipped": sum(record["collection_status"] == "skipped" for record in records),
                "too_large": sum(record["collection_status"] == "too_large" for record in records),
                "redirect_rejected": sum(
                    record["collection_status"] == "redirect_rejected"
                    for record in records
                ),
            },
            "resources": records,
        }

    def run(
        self,
        discovery_path: Optional[str | Path] = None,
        output_path: Optional[str | Path] = None,
        *,
        only_urls: Optional[Set[str]] = None,
        name_scan_rest: bool = False,
    ) -> Dict[str, Any]:
        input_path = Path(discovery_path or self.config.input_file)
        with input_path.open("r", encoding="utf-8") as handle:
            discovery_result = json.load(handle)
        if not isinstance(discovery_result, dict):
            raise ValueError("Discovery result must be a JSON object")
        result = self.collect(discovery_result, only_urls=only_urls, name_scan_rest=name_scan_rest)
        result["discovery_input"] = str(input_path)
        destination = Path(output_path or self.config.output_file)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(result, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return result
