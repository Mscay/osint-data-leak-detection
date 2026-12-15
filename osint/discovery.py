from __future__ import annotations

import difflib
import hashlib
import json
import logging
import re
import time
import uuid
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser
import xml.etree.ElementTree as ET

import requests
from bs4 import BeautifulSoup

from osint.common_paths import build_probe_list


LOGGER = logging.getLogger(__name__)

MAX_REDIRECTS = 10
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}


class _RedirectError(Exception):
    def __init__(
        self,
        source_url: str,
        target_url: str,
        status_code: int,
        reason: str,
    ):
        self.source_url = source_url
        self.target_url = target_url
        self.status_code = status_code
        self.reason = reason
        super().__init__(
            f"Redirect from {source_url} to {target_url} rejected: {reason} "
            f"(HTTP {status_code})"
        )

    def as_dict(self) -> Dict[str, Any]:
        return {
            "source_url": self.source_url,
            "target_url": self.target_url,
            "status_code": self.status_code,
            "reason": self.reason,
        }


class _RequestBudgetExceeded(Exception):
    pass


class _UrlBudgetExceeded(Exception):
    def __init__(self, source_url: str, target_url: str, status_code: int):
        self.source_url = source_url
        self.target_url = target_url
        self.status_code = status_code
        super().__init__(
            f"URL budget exhausted before redirect from {source_url} to {target_url}"
        )


class DiscoveryProbeFingerprint:
    """P59: so sánh phản hồi với mẫu "trang không tồn tại" của chính máy chủ (chống soft-404)."""

    SIMILARITY = 0.9

    @staticmethod
    def same(baseline: Dict[str, Any], reply: Dict[str, Any]) -> bool:
        a, b = baseline.get("head") or b"", reply.get("head") or b""
        if a == b:
            return True  # cùng phần đầu
        type_a = str(baseline.get("content_type") or "").split(";", 1)[0].strip().lower()
        type_b = str(reply.get("content_type") or "").split(";", 1)[0].strip().lower()
        if type_a != type_b or not a or not b:
            return False
        # trang lỗi mềm thường chỉ khác nhau ở đường dẫn được in lại trong nội dung: so độ giống thay vì so tuyệt đối
        return difflib.SequenceMatcher(None, a[:2048], b[:2048], autojunk=False).ratio() >= DiscoveryProbeFingerprint.SIMILARITY


@dataclass
class DiscoveryConfig:
    default_url: str = "http://127.0.0.1:8000/"
    user_agent: str = "OSINTResearchBot"
    allowed_hosts: List[str] = field(default_factory=lambda: ["127.0.0.1"])
    allowed_ports: List[int] = field(default_factory=lambda: [8000])
    allowed_schemes: List[str] = field(default_factory=lambda: ["http", "https"])
    max_pages: int = 50
    max_depth: int = 3
    max_requests: int = 1000
    max_urls: int = 500
    timeout_seconds: float = 10.0
    request_delay_seconds: float = 0.2
    follow_redirects: bool = True
    allow_unknown_robots: bool = False
    probe_disallowed_paths: List[str] = field(default_factory=lambda: ["/restricted/internal_sample.txt"])
    # False = tuân thủ robots.txt tuyệt đối: không gửi yêu cầu trực tiếp tới URL bị robots cấm
    # (kiểm tra "disallowed_but_accessible"); dùng khi quét web thật. Mặc định True giữ hành vi cũ cho web thử.
    verify_disallowed_access: bool = True
    # P57: True = ghi nhận thêm URL từ <link>, <script src>, <iframe>, <embed>, <object>, <source>, <area> (chỉ ghi nhận,
    # không duyệt như trang). Mặc định False giữ hành vi cũ.
    extract_resources: bool = False
    # P57: True = nếu robots.txt không khai báo sitemap thì thử /sitemap.xml; sitemap lồng nhau (sitemapindex) luôn được đọc đệ quy.
    sitemap_fallback: bool = False
    max_sitemaps: int = 50
    # P57: thời gian khám phá tối đa (giây); None = không giới hạn. Hết giờ thì dừng và trả phần đã khám phá.
    max_seconds: Optional[float] = None
    # P59: True = sau khi duyệt xong, thử một danh sách CỐ ĐỊNH các đường dẫn nhạy cảm phổ biến (.env, .git/config, backup.zip...)
    # mà không trang nào nhắc tới. Dò chủ động, mặc định tắt. Bỏ qua URL bị robots.txt cấm; mỗi đường dẫn một yêu cầu.
    probe_common_paths: bool = False

    def __post_init__(self) -> None:
        if type(self.probe_common_paths) is not bool:
            raise ValueError("probe_common_paths must be a boolean")
        if self.max_seconds is not None and (
            isinstance(self.max_seconds, bool) or not isinstance(self.max_seconds, (int, float)) or self.max_seconds <= 0
        ):
            raise ValueError("max_seconds must be a positive number or None")
        if type(self.max_sitemaps) is not int or self.max_sitemaps <= 0:
            raise ValueError("max_sitemaps must be a positive integer")
        if type(self.verify_disallowed_access) is not bool:
            raise ValueError("verify_disallowed_access must be a boolean")
        if type(self.max_requests) is not int or self.max_requests <= 0:
            raise ValueError("max_requests must be a positive integer")
        if type(self.max_urls) is not int or self.max_urls <= 0:
            raise ValueError("max_urls must be a positive integer")

    @classmethod
    def load(cls, path: str | Path) -> "DiscoveryConfig":
        p = Path(path)
        if not p.exists():
            return cls()
        with p.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return cls(**data)


class WebDiscovery:
    def __init__(self, config: Optional[DiscoveryConfig] = None):
        self.config = config or DiscoveryConfig()
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": self.config.user_agent})
        self.robot_parser: Optional[RobotFileParser] = None
        self.robot_state: str = "unknown"
        self.robots_url: Optional[str] = None
        self.discovered: Dict[str, Dict[str, Any]] = {}
        self.pages: List[Dict[str, Any]] = []
        self.errors: List[str] = []
        self.external_urls: Set[str] = set()
        self.blocked_urls: Set[str] = set()
        self.robot_rules: List[str] = []
        self._robots_text: Optional[str] = None
        self._sitemaps_done = False
        self.disallowed_access_checks: Dict[str, Dict[str, Any]] = {}
        self.redirect_rejections: List[Dict[str, Any]] = []
        self.request_count = 0
        self.request_budget_exhausted = False
        self.accepted_urls: Set[str] = set()
        self.url_budget_exhausted = False
        self.fetch_count = 0
        # P40: hàm không đối số; trả True khi người dùng yêu cầu dừng. Dừng giữa chừng vẫn trả về phần đã khám phá.
        self.should_stop: Optional[Callable[[], bool]] = None
        self.stopped_by_user = False
        # P55: bộ phát sự kiện tiến độ (osint.progress.ProgressEmitter) hoặc None.
        self.progress: Optional[Any] = None
        self.fetch_failed = 0
        self.error_kinds: Counter = Counter()
        self.last_error: Optional[str] = None
        self.time_limit_reached = False
        self._started_at: Optional[float] = None
        self.probe_info: Dict[str, Any] = {}
        self._sitemaps_read = 0

    @staticmethod
    def _error_kind(error: Any) -> str:
        """P57: gom lỗi tải trang thành nhóm ngắn để hiển thị (không chứa URL)."""
        text = str(error or "").strip()
        if text.startswith("HTTP_"):
            return "HTTP " + text[5:]
        if text == "timeout":
            return "hết thời gian chờ"
        if text in {"redirect_loop", "too_many_redirects", "outside_origin", "invalid_redirect_target"}:
            return "chuyển hướng bị từ chối"
        if "budget" in text.lower():
            return "hết ngân sách"
        return "lỗi kết nối"

    def _time_up(self) -> bool:
        limit = self.config.max_seconds
        if limit is None or self._started_at is None:
            return False
        if time.monotonic() - self._started_at >= limit:
            self.time_limit_reached = True
        return self.time_limit_reached

    @staticmethod
    def is_garbage_url(raw: str) -> bool:
        """P57: URL rác do mẫu JS/template (``${...}``, ``{{...}}``, ``<%``, ``undefined``) hoặc liên kết sitemap kèm tham số."""
        text = (raw or "").strip()
        lowered = text.lower()
        if any(mark in text for mark in ("${", "{{", "}}", "<%", "%>")):
            return True
        if any(mark in lowered for mark in ("%24%7b", "%7b%7b", "%7d%7d", "[object", "javascript:")):
            return True
        last = lowered.split("#", 1)[0].split("?", 1)
        path = last[0].rstrip("/")
        if path.endswith("/sitemap.xml") and len(last) > 1 and last[1]:
            return True
        tail = path.rsplit("/", 1)[-1]
        return tail in {"undefined", "null", "nan"}

    def _stop_requested(self) -> bool:
        if self.should_stop is not None and self.should_stop():
            self.stopped_by_user = True
        return self.stopped_by_user

    def _emit_progress(self, url: Optional[str], queued: int, *, force: bool = False, state: str = "progress") -> None:
        """P55: báo tiến độ khám phá (số trang đã đọc, URL tìm thấy, hàng chờ, lỗi, URL đang tải)."""
        if self.progress is None:
            return
        self.progress.emit(
            "discovery",
            force=force or state != "progress",
            state=state,
            pages=self.fetch_count,
            found=len(self.discovered),
            queued=queued,
            errors=self.fetch_failed,
            requests=self.request_count,
            url=url,
            error_kinds=dict(self.error_kinds),
            last_error=self.last_error,
        )

    def _accept_internal_url(self, url: str) -> bool:
        normalized = self.normalize_url(url)
        if normalized in self.accepted_urls:
            return True
        if len(self.accepted_urls) >= self.config.max_urls:
            self.url_budget_exhausted = True
            return False
        self.accepted_urls.add(normalized)
        return True

    def _update_discovery_depth(
        self,
        url: str,
        source_url: str,
        discovery_method: str,
        depth: int,
        queue: Deque[Tuple[str, int, str, str]],
        queued_urls: Set[str],
        fetch_started_urls: Set[str],
    ) -> None:
        normalized = self.normalize_url(url)
        record = self.discovered.get(normalized)
        if record is None:
            return

        if depth < record["depth"]:
            record.update({
                "depth": depth,
                "source_url": source_url,
                "discovery_method": discovery_method,
            })
            for page in self.pages:
                page_urls = {
                    self.normalize_url(page.get("requested_url", "")),
                    self.normalize_url(page.get("final_url", "")),
                }
                if normalized in page_urls:
                    page["depth"] = min(page.get("depth", depth), depth)

        if (
            normalized in self.accepted_urls
            and record.get("scope_status") == "internal"
            and record["depth"] <= self.config.max_depth
            and not self.should_skip_for_robots(normalized)
            and normalized not in fetch_started_urls
            and normalized not in queued_urls
        ):
            queue.append((
                normalized,
                record["depth"],
                record["source_url"],
                record["discovery_method"],
            ))
            queued_urls.add(normalized)

    def _get_with_scope_redirects(
        self,
        url: str,
        request_kind: str,
        **kwargs: Any,
    ) -> requests.Response:
        current_url = url
        visited_urls = {current_url}
        redirects_followed = 0

        while True:
            if self.request_count >= self.config.max_requests:
                self.request_budget_exhausted = True
                raise _RequestBudgetExceeded(
                    f"HTTP request budget exhausted ({self.config.max_requests})"
                )
            self.request_count += 1
            if self.request_count >= self.config.max_requests:
                self.request_budget_exhausted = True
            response = self.session.get(
                current_url,
                allow_redirects=False,
                **kwargs,
            )
            if response.status_code not in REDIRECT_STATUS_CODES:
                return response

            location = response.headers.get("Location")
            if not location:
                return response

            invalid_target = False
            try:
                target_url = urljoin(current_url, location)
                target_allowed = self.is_allowed_origin(target_url)
            except ValueError:
                target_url = location
                target_allowed = False
                invalid_target = True

            reason = None
            if not target_allowed:
                reason = "invalid_redirect_target" if invalid_target else "outside_origin"
            elif not self.config.follow_redirects:
                return response
            elif target_url in visited_urls:
                reason = "redirect_loop"
            elif redirects_followed >= MAX_REDIRECTS:
                reason = "too_many_redirects"
            elif request_kind == "page" and not self._accept_internal_url(target_url):
                response.close()
                raise _UrlBudgetExceeded(
                    current_url,
                    target_url,
                    response.status_code,
                )

            if reason:
                response.close()
                rejection = {
                    "request_kind": request_kind,
                    **_RedirectError(
                        current_url,
                        target_url,
                        response.status_code,
                        reason,
                    ).as_dict(),
                }
                self.redirect_rejections.append(rejection)
                raise _RedirectError(
                    current_url,
                    target_url,
                    response.status_code,
                    reason,
                )

            response.close()
            visited_urls.add(target_url)
            current_url = target_url
            redirects_followed += 1

    def normalize_url(self, url: str) -> str:
        if not url:
            return ""
        parts = urlsplit(url)
        scheme = (parts.scheme or "http").lower()
        hostname = (parts.hostname or "").lower()
        port = parts.port
        netloc = hostname
        if port is not None:
            netloc = f"{hostname}:{port}"
        if not hostname:
            return url
        path = parts.path
        if not path and scheme in {"http", "https"}:
            path = "/"  # https://host và https://host/ là cùng một trang
        return urlunsplit((scheme, netloc, path, parts.query, ""))

    def is_supported_scheme(self, url: str) -> bool:
        scheme = urlsplit(url).scheme.lower()
        return scheme in {s.lower() for s in self.config.allowed_schemes}

    def is_allowed_origin(self, url: str) -> bool:
        if not url:
            return False
        parts = urlsplit(url)
        if parts.scheme.lower() not in {s.lower() for s in self.config.allowed_schemes}:
            return False

        hostname = (parts.hostname or "").lower()
        if hostname not in {host.lower() for host in self.config.allowed_hosts}:
            return False

        port = parts.port
        if port is None and parts.scheme.lower() == "http":
            port = 80
        if port is None and parts.scheme.lower() == "https":
            port = 443

        if port not in self.config.allowed_ports:
            return False

        if parts.username or parts.password:
            return False

        return True

    def classify_url(self, url: str) -> str:
        if not url:
            return "skipped"
        if not self.is_supported_scheme(url):
            return "unsupported_scheme"
        if urlsplit(url).scheme.lower() not in {"http", "https"}:
            return "unsupported_scheme"
        if urlsplit(url).fragment and not urlsplit(url).path:
            return "skipped"
        normalized = self.normalize_url(url)
        if normalized in self.discovered:
            return "duplicate"
        if self.is_allowed_origin(normalized):
            return "internal"
        return "external"

    def should_skip_for_robots(self, url: str) -> bool:
        if not self.config.allow_unknown_robots and self.robot_state == "unknown":
            return True
        if self.robot_parser is None:
            return False
        try:
            return not self.robot_parser.can_fetch(self.config.user_agent, url)
        except Exception:
            return True

    def get_robots_rules_for_agent(self, robots_text: str) -> List[str]:
        rules: List[str] = []
        current_agents: List[str] = []
        current_disallow: List[str] = []

        def flush_group() -> None:
            nonlocal current_agents, current_disallow
            if not current_agents:
                return
            for agent in current_agents:
                if agent.lower() in {"*", self.config.user_agent.lower()}:
                    rules.extend(current_disallow)
                    break
            current_agents = []
            current_disallow = []

        for raw_line in robots_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            lowered = line.lower()
            if lowered.startswith("user-agent:"):
                flush_group()
                value = line.split(":", 1)[1].strip()
                if value:
                    current_agents.append(value)
                continue
            if lowered.startswith("allow:"):
                if current_agents:
                    continue
                continue
            if lowered.startswith("disallow:"):
                if current_agents:
                    value = line.split(":", 1)[1].strip()
                    current_disallow.append(value)
                continue
        flush_group()
        return [rule for rule in rules if rule]

    def is_url_disallowed_by_robots(self, url: str) -> bool:
        if not url:
            return False
        if not self.is_allowed_origin(url):
            return False
        parsed = urlsplit(url)
        path = parsed.path or "/"
        for rule in self.robot_rules:
            if not rule:
                continue
            if rule == "/":
                continue
            if path.startswith(rule):
                return True
        return False

    def verify_direct_http_access(
        self,
        url: str,
        request_kind: str = "direct_access_check",
    ) -> Dict[str, Any]:
        if not self.is_allowed_origin(url):
            return {
                "http_accessible": False,
                "status_code": None,
                "final_url": url,
                "content_type": "",
                "reason": "outside_origin",
            }
        if not self.config.verify_disallowed_access:
            return {
                "http_accessible": False,
                "status_code": None,
                "final_url": url,
                "content_type": "",
                "reason": "not_checked",
            }

        try:
            response = self._get_with_scope_redirects(
                url,
                request_kind,
                timeout=self.config.timeout_seconds,
                headers={"User-Agent": self.config.user_agent},
            )
            final_url = self.normalize_url(response.url)
            status = response.status_code
            content_present = bool(response.content)
            if status not in range(200, 300):
                http_accessible = False
            elif status in {204, 205}:
                http_accessible = False
            elif not content_present:
                http_accessible = False
            else:
                http_accessible = True
            return {
                "http_accessible": bool(http_accessible),
                "status_code": status,
                "final_url": final_url,
                "content_type": response.headers.get("Content-Type", ""),
                "reason": None if http_accessible else f"HTTP_{status}",
            }
        except _RedirectError as exc:
            return {
                "http_accessible": False,
                "status_code": exc.status_code,
                "final_url": exc.target_url,
                "content_type": "",
                "reason": exc.reason,
                "redirect_rejection": exc.as_dict(),
            }
        except _RequestBudgetExceeded as exc:
            return {
                "http_accessible": False,
                "status_code": None,
                "final_url": url,
                "content_type": "",
                "reason": str(exc),
            }
        except requests.RequestException as exc:
            return {
                "http_accessible": False,
                "status_code": None,
                "final_url": url,
                "content_type": "",
                "reason": str(exc),
            }

    def extract_sitemap_urls(self, robots_text: str) -> List[str]:
        urls: List[str] = []
        pattern = re.compile(r"^\s*Sitemap\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
        for match in pattern.finditer(robots_text):
            sitemap_url = match.group(1).strip()
            if self.is_allowed_origin(sitemap_url):
                urls.append(sitemap_url)
        return urls

    def read_robots(self, target_url: str) -> None:
        parts = urlsplit(target_url)
        origin_url = f"{parts.scheme}://{parts.netloc}"
        robots_url = f"{origin_url}/robots.txt"
        self.robots_url = robots_url
        self.robot_parser = None
        self.robot_state = "unknown"
        self.robot_rules = []
        self._robots_text = None

        try:
            response = self._get_with_scope_redirects(
                robots_url,
                "robots",
                timeout=self.config.timeout_seconds,
                headers={"User-Agent": self.config.user_agent},
            )
            if response.status_code >= 500:
                # Lỗi tạm thời phía máy chủ: thử lại đúng một lần sau khoảng nghỉ lịch sự.
                time.sleep(self.config.request_delay_seconds)
                response = self._get_with_scope_redirects(
                    robots_url,
                    "robots",
                    timeout=self.config.timeout_seconds,
                    headers={"User-Agent": self.config.user_agent},
                )
            if response.status_code == 404:
                self.robot_state = "missing"
                return
            if response.status_code >= 400:
                self.robot_state = "error"
                return
            if "text/plain" not in response.headers.get("Content-Type", "").lower() and "text/html" not in response.headers.get("Content-Type", "").lower():
                self.robot_state = "error"
                return
            self.robot_parser = RobotFileParser()
            self.robot_parser.set_url(robots_url)
            self.robot_parser.parse(response.text.splitlines())
            self.robot_state = "success"
            self._robots_text = response.text
            self.robot_rules = self.get_robots_rules_for_agent(response.text)
        except _RedirectError as exc:
            self.errors.append(f"robots error: {robots_url} -> {exc}")
            self.robot_state = "error"
        except _RequestBudgetExceeded as exc:
            self.errors.append(f"robots error: {robots_url} -> {exc}")
            self.robot_state = "error"
        except requests.RequestException as exc:
            self.errors.append(f"robots error: {robots_url} -> {exc}")
            self.robot_state = "failed"
            if not getattr(self, "_robots_retried", False):
                # Lỗi mạng/hết thời gian chờ: thử lại đúng một lần.
                self._robots_retried = True
                time.sleep(self.config.request_delay_seconds)
                self.read_robots(target_url)
            self._robots_retried = False

    def fetch_url(self, url: str) -> Dict[str, Any]:
        start_time = time.time()
        headers = {"User-Agent": self.config.user_agent}
        try:
            response = self._get_with_scope_redirects(
                url,
                "page",
                timeout=self.config.timeout_seconds,
                headers=headers,
            )
            final_url = response.url
            status = response.status_code
            content_type = response.headers.get("Content-Type", "")

            http_headers = {
                "content-length": response.headers.get("Content-Length"),
                "last-modified": response.headers.get("Last-Modified"),
                "etag": response.headers.get("ETag"),
                "server": response.headers.get("Server"),
                "cache-control": response.headers.get("Cache-Control"),
            }

            if "html" not in content_type.lower():
                content_hash = None

                if (
                    "application/pdf" in content_type.lower()
                    and 200 <= status < 300
                ):
                    content_hash = hashlib.sha256(
                        response.content
                    ).hexdigest()

                return {
                    "requested_url": url,
                    "final_url": final_url,
                    "depth": 0,
                    "status_code": status,
                    "content_type": content_type,
                    "response_time": round(time.time() - start_time, 3),
                    "fetch_status": "skipped" if status < 400 else "failed",
                    "error": None if status < 400 else f"HTTP_{status}",
                    "links_found": [],
                    "content_hash": content_hash,
                    "duplicate_of": None,
                }
            
            soup = BeautifulSoup(response.text, "html.parser")
            links: List[str] = []
            for tag in soup.find_all("a", href=True):
                href = tag.get("href").strip()
                if not href or href.startswith("#"):
                    continue
                if href.lower().startswith(("mailto:", "javascript:", "tel:", "data:")):
                    continue
                resolved = urljoin(final_url, href)
                if not self.is_supported_scheme(resolved):
                    continue
                if self.is_garbage_url(href) or self.is_garbage_url(resolved):
                    continue
                normalized = self.normalize_url(resolved)
                if not normalized:
                    continue
                links.append(normalized)
            resources: List[str] = []
            if self.config.extract_resources:
                seen_resources: Set[str] = set()
                for tag_name, attr in (
                    ("link", "href"), ("script", "src"), ("iframe", "src"), ("embed", "src"),
                    ("object", "data"), ("source", "src"), ("area", "href"),
                ):
                    for tag in soup.find_all(tag_name):
                        value = tag.get(attr)
                        if not isinstance(value, str):
                            continue
                        value = value.strip()
                        if not value or value.startswith("#") or value.lower().startswith(
                            ("mailto:", "javascript:", "tel:", "data:", "about:", "blob:")
                        ):
                            continue
                        if tag_name == "link":
                            rel = {str(x).lower() for x in (tag.get("rel") or [])}
                            if rel & {"stylesheet", "icon", "shortcut", "preload", "prefetch", "preconnect", "dns-prefetch", "apple-touch-icon", "manifest"}:
                                continue
                        try:
                            resolved = urljoin(final_url, value)
                        except ValueError:
                            continue
                        if not self.is_supported_scheme(resolved) or self.is_garbage_url(value) or self.is_garbage_url(resolved):
                            continue
                        normalized = self.normalize_url(resolved)
                        if normalized and normalized not in seen_resources:
                            seen_resources.add(normalized)
                            resources.append(normalized)
            record = {
                "requested_url": url,
                "final_url": final_url,
                "status_code": status,
                "content_type": content_type,
                "http_headers": http_headers,
                "response_time": round(time.time() - start_time, 3),
                "fetch_status": "fetched" if status < 400 else "failed",
                "error": None if status < 400 else f"HTTP_{status}",
                "links_found": links,
                **({"resources_found": resources} if self.config.extract_resources else {}),
                "depth": 0,
            }
            return record
        except _RedirectError as exc:
            return {
                "requested_url": url,
                "final_url": exc.target_url,
                "depth": 0,
                "status_code": exc.status_code,
                "content_type": "",
                "response_time": round(time.time() - start_time, 3),
                "fetch_status": "failed",
                "error": exc.reason,
                "links_found": [],
                "redirect_rejection": exc.as_dict(),
            }
        except _UrlBudgetExceeded as exc:
            return {
                "requested_url": url,
                "final_url": exc.target_url,
                "depth": 0,
                "status_code": exc.status_code,
                "content_type": "",
                "response_time": round(time.time() - start_time, 3),
                "fetch_status": "failed",
                "error": str(exc),
                "links_found": [],
                "url_budget_rejected": {
                    "source_url": exc.source_url,
                    "target_url": exc.target_url,
                    "status_code": exc.status_code,
                },
            }
        except _RequestBudgetExceeded as exc:
            return {
                "requested_url": url,
                "final_url": url,
                "depth": 0,
                "status_code": None,
                "content_type": "",
                "response_time": round(time.time() - start_time, 3),
                "fetch_status": "failed",
                "error": str(exc),
                "links_found": [],
            }
        except requests.Timeout:
            return {
                "requested_url": url,
                "final_url": url,
                "depth": 0,
                "status_code": None,
                "content_type": "",
                "response_time": round(time.time() - start_time, 3),
                "fetch_status": "failed",
                "error": "timeout",
                "links_found": [],
            }
        except requests.RequestException as exc:
            return {
                "requested_url": url,
                "final_url": url,
                "depth": 0,
                "status_code": None,
                "content_type": "",
                "response_time": round(time.time() - start_time, 3),
                "fetch_status": "failed",
                "error": str(exc),
                "links_found": [],
            }

    def parse_sitemap(self, sitemap_url: str, _level: int = 0) -> List[str]:
        """Đọc sitemap; ``sitemapindex`` (sitemap lồng nhau) được đọc đệ quy (tối đa 3 tầng, ``max_sitemaps`` tệp)."""
        if self._sitemaps_read >= self.config.max_sitemaps:
            return []
        self._sitemaps_read += 1
        try:
            response = self._get_with_scope_redirects(
                sitemap_url,
                "sitemap",
                timeout=self.config.timeout_seconds,
                headers={"User-Agent": self.config.user_agent},
            )
            if response.status_code >= 400:
                return []
            ct = response.headers.get("Content-Type", "").lower()
            if "xml" not in ct and "text/plain" not in ct:
                return []
            root = ET.fromstring(response.text)
            is_index = root.tag.rsplit("}", 1)[-1].lower() == "sitemapindex"
            urls: List[str] = []
            for elem in root.iter():
                if elem.tag.endswith("loc") and elem.text:
                    raw = elem.text.strip()
                    if self.is_garbage_url(raw):
                        continue
                    candidate = self.normalize_url(raw)
                    if not self.is_allowed_origin(candidate):
                        continue
                    if is_index:
                        if _level < 2:
                            urls.extend(self.parse_sitemap(candidate, _level + 1))
                    else:
                        urls.append(candidate)
            return urls
        except _RedirectError as exc:
            self.errors.append(f"sitemap error: {sitemap_url} -> {exc}")
            return []
        except _RequestBudgetExceeded as exc:
            self.errors.append(f"sitemap error: {sitemap_url} -> {exc}")
            return []
        except Exception as exc:
            self.errors.append(f"sitemap error: {sitemap_url} -> {exc}")
            return []

    # ------------------------------------------------------------------ P59: dò đường dẫn nhạy cảm phổ biến
    @staticmethod
    def _probe_group(path: str) -> str:
        if path.endswith("/"):
            return "dir"
        name = path.rsplit("/", 1)[-1]
        return name[name.rfind("."):].lower() if "." in name else ""

    def _probe_get(self, url: str) -> Optional[Dict[str, Any]]:
        """Một yêu cầu GET không theo chuyển hướng; chỉ đọc tối đa 4 KB đầu rồi đóng kết nối. Trả None nếu lỗi kết nối."""
        self.request_count += 1
        self.probe_info["requests"] = self.probe_info.get("requests", 0) + 1
        try:
            response = self.session.get(
                url,
                allow_redirects=False,
                stream=True,
                timeout=self.config.timeout_seconds,
                headers={"User-Agent": self.config.user_agent},
            )
        except requests.RequestException:
            return None
        try:
            head = b""
            for chunk in response.iter_content(chunk_size=4096):
                head = chunk[:4096]
                break
            return {
                "status": response.status_code,
                "content_type": response.headers.get("Content-Type", ""),
                "content_length": response.headers.get("Content-Length"),
                "head": head,
            }
        except requests.RequestException:
            return None
        finally:
            response.close()

    @staticmethod
    def _fingerprint(reply: Dict[str, Any]) -> Tuple[Any, ...]:
        main_type = str(reply.get("content_type") or "").split(";", 1)[0].strip().lower()
        return (reply.get("status"), main_type, hashlib.sha256(reply.get("head") or b"").hexdigest(), reply.get("content_length"))

    @staticmethod
    def judge_probe(kind: str, signature: Optional[bytes], reply: Dict[str, Any], baseline: Optional[Dict[str, Any]]) -> Tuple[bool, str]:
        """Quyết định một phản hồi có phải tệp thật không. Trả (đúng/sai, lý do)."""
        if reply.get("status") != 200:
            return False, "status"
        head: bytes = reply.get("head") or b""
        if not head:
            return False, "empty"
        main_type = str(reply.get("content_type") or "").split(";", 1)[0].strip().lower()
        is_html = "html" in main_type or head.lstrip()[:15].lower().startswith((b"<!doctype html", b"<html"))
        if kind != "html" and (is_html or b"<html" in head[:512].lower()):
            return False, "html_for_non_html"
        if baseline is not None and baseline.get("status") == 200:
            if DiscoveryProbeFingerprint.same(baseline, reply):
                return False, "soft_404"
        if kind == "binary":
            if signature and not head.startswith(signature):
                return False, "signature"
        elif signature and signature.lower() not in head.lower():
            return False, "signature"
        return True, "ok"

    def _probe_common_paths(self, start_url: str) -> None:
        origin = f"{urlsplit(start_url).scheme}://{urlsplit(start_url).netloc}"
        host = urlsplit(start_url).hostname or ""
        entries = build_probe_list(host)
        info = self.probe_info
        info.update({
            "enabled": True, "paths_in_list": len(entries), "paths_tried": 0, "hits": 0,
            "skipped_robots": 0, "rejected": {}, "soft_404_groups": 0, "aborted": None, "requests": info.get("requests", 0),
        })
        baselines: Dict[str, Optional[Dict[str, Any]]] = {}
        consecutive_failures = 0
        consecutive_denied = 0
        for path, kind, signature in entries:
            if self._stop_requested() or self._time_up():
                info["aborted"] = "stopped" if self.stopped_by_user else "time_limit"
                break
            if consecutive_failures >= 8:
                info["aborted"] = "connection_failures"
                break
            if consecutive_denied >= 8:
                info["aborted"] = "blocked"  # P61: máy chủ liên tục từ chối (403/503): có thể đang chặn, dừng ngay
                break
            url = self.normalize_url(urljoin(origin + "/", path.lstrip("/")))
            if not self.is_allowed_origin(url) or self.is_garbage_url(url):
                continue
            if self.is_url_disallowed_by_robots(url):
                info["skipped_robots"] += 1  # tuân thủ robots.txt: không gửi bất kỳ yêu cầu nào tới URL bị cấm
                continue
            if url in self.discovered:
                continue  # đã được khám phá qua liên kết/sitemap: không dò lại
            group = self._probe_group(path)
            if group not in baselines:
                time.sleep(self.config.request_delay_seconds)
                random_path = f"/osint-probe-{uuid.uuid4().hex[:12]}" + ("/" if group == "dir" else group)
                reply = self._probe_get(self.normalize_url(urljoin(origin + "/", random_path.lstrip("/"))))
                baselines[group] = reply
                if reply is not None and reply.get("status") == 429:
                    info["aborted"] = "rate_limited"
                    break
                if reply is not None and reply.get("status") == 200:
                    info["soft_404_groups"] += 1
            time.sleep(self.config.request_delay_seconds)
            reply = self._probe_get(url)
            info["paths_tried"] += 1
            if reply is None:
                consecutive_failures += 1
                info["rejected"]["error"] = info["rejected"].get("error", 0) + 1
                continue
            consecutive_failures = 0
            if reply.get("status") == 429:
                info["aborted"] = "rate_limited"  # P61: máy chủ báo giới hạn tốc độ: dừng dò ngay
                break
            consecutive_denied = consecutive_denied + 1 if reply.get("status") in (403, 503) else 0
            ok, reason = self.judge_probe(kind, signature, reply, baselines.get(group))
            if not ok:
                if reason != "status":
                    info["rejected"][reason] = info["rejected"].get(reason, 0) + 1
                continue
            accepted = self._accept_internal_url(url)
            info["hits"] += 1
            self.discovered[url] = {
                "url": url,
                "source_url": start_url,
                "discovery_method": "common_path_probe",
                "scope_status": "internal",
                "robots_status": "allowed" if self.robot_state == "success" else "unknown",
                "robots_disallowed": False,
                "http_accessible": True,
                "http_status_code": reply["status"],
                "http_final_url": url,
                "crawl_status": "discovered" if accepted else "url_limit",
                "depth": 0,
                "redirect_rejection": None,
            }
            self._emit_progress(url, 0)


    def discover(self, start_url: str) -> Dict[str, Any]:
        start_url = self.normalize_url(start_url)
        self.discovered = {}
        self.pages = []
        self.errors = []
        self.external_urls = set()
        self.blocked_urls = set()
        self.disallowed_access_checks = {}
        self.redirect_rejections = []
        self.request_count = 0
        self.request_budget_exhausted = False
        self.accepted_urls = set()
        self.url_budget_exhausted = False
        self.fetch_count = 0
        self.stopped_by_user = False
        self._sitemaps_done = False
        self.fetch_failed = 0
        self.error_kinds = Counter()
        self.last_error = None
        self.time_limit_reached = False
        self._sitemaps_read = 0
        self._started_at = time.monotonic()
        self.probe_info: Dict[str, Any] = {"enabled": bool(self.config.probe_common_paths)}
        pdf_hash_index: Dict[str, str] = {}

        if not self.is_allowed_origin(start_url):
            raise ValueError(f"Starting URL is outside the configured allowed origin: {start_url}")

        self._accept_internal_url(start_url)
        self.read_robots(start_url)

        for probe_path in self.config.probe_disallowed_paths:
            if self.request_count >= self.config.max_requests:
                break
            candidate_url = self.normalize_url(urljoin(start_url, probe_path))
            if not self.is_allowed_origin(candidate_url):
                continue
            if not self.is_url_disallowed_by_robots(candidate_url):
                continue
            accepted = self._accept_internal_url(candidate_url)
            if not accepted:
                self.discovered.setdefault(candidate_url, {
                    "url": candidate_url,
                    "source_url": self.robots_url,
                    "discovery_method": "robots_probe",
                    "scope_status": "internal",
                    "robots_status": "blocked",
                    "robots_disallowed": True,
                    "http_accessible": False,
                    "http_status_code": None,
                    "http_final_url": candidate_url,
                    "crawl_status": "url_limit",
                    "depth": 0,
                })
                continue
            direct_check = self.verify_direct_http_access(
                candidate_url,
                request_kind="robots_probe",
            )
            self.disallowed_access_checks[candidate_url] = direct_check
            self.discovered.setdefault(candidate_url, {
                "url": candidate_url,
                "source_url": self.robots_url,
                "discovery_method": "robots_probe",
                "scope_status": "internal",
                "robots_status": "blocked",
                "robots_disallowed": True,
                "http_accessible": direct_check["http_accessible"],
                "http_status_code": direct_check["status_code"],
                "http_final_url": direct_check["final_url"],
                "crawl_status": "verified",
                "depth": 0,
                "redirect_rejection": direct_check.get("redirect_rejection"),
            })

        queue: Deque[Tuple[str, int, str, str]] = deque([(start_url, 0, start_url, "seed")])
        queued_urls: Set[str] = {start_url}
        fetch_started_urls: Set[str] = set()

        while (
            queue
            and self.fetch_count < self.config.max_pages
            and self.request_count < self.config.max_requests
            and not self._stop_requested()
            and not self._time_up()
        ):
            current_url, depth, source_url, discovery_method = queue.popleft()
            current_url = self.normalize_url(current_url)
            queued_urls.discard(current_url)
            if current_url in fetch_started_urls:
                continue
            current_record = self.discovered.get(current_url)
            if current_record is not None and current_record["depth"] < depth:
                depth = current_record["depth"]
                source_url = current_record["source_url"]
                discovery_method = current_record["discovery_method"]

            if not self.is_allowed_origin(current_url):
                self.external_urls.add(current_url)
                self.discovered.setdefault(current_url, {"url": current_url, "source_url": source_url, "discovery_method": discovery_method, "scope_status": "external", "robots_status": "not_applicable", "crawl_status": "skipped", "depth": depth})
                continue

            if self.should_skip_for_robots(current_url):
                self.blocked_urls.add(current_url)
                robots_disallowed = self.is_url_disallowed_by_robots(current_url)
                access_check = self.verify_direct_http_access(current_url) if robots_disallowed else {"http_accessible": False, "status_code": None, "final_url": current_url, "content_type": "", "reason": "not_checked"}
                self.disallowed_access_checks[current_url] = access_check
                self.discovered.setdefault(current_url, {
                    "url": current_url,
                    "source_url": source_url,
                    "discovery_method": discovery_method,
                    "scope_status": "internal",
                    "robots_status": "blocked",
                    "robots_disallowed": robots_disallowed,
                    "http_accessible": access_check["http_accessible"],
                    "http_status_code": access_check["status_code"],
                    "http_final_url": access_check["final_url"],
                    "crawl_status": "blocked",
                    "depth": depth,
                    "redirect_rejection": access_check.get("redirect_rejection"),
                })
                continue

            if depth > self.config.max_depth:
                self.discovered.setdefault(current_url, {"url": current_url, "source_url": source_url, "discovery_method": discovery_method, "scope_status": "internal", "robots_status": "allowed", "crawl_status": "skipped", "depth": depth})
                continue

            fetch_started_urls.add(current_url)
            self._emit_progress(current_url, len(queue))
            page_record = self.fetch_url(current_url)
            page_record["depth"] = depth
            fetch_started_urls.add(self.normalize_url(page_record["final_url"]))

            content_hash = page_record.get("content_hash")

            if content_hash:
                if content_hash in pdf_hash_index:
                    page_record["duplicate_of"] = pdf_hash_index[content_hash]
                else:
                    pdf_hash_index[content_hash] = page_record["requested_url"]

            self.pages.append(page_record)
            self.fetch_count += 1
            if page_record.get("fetch_status") == "failed":
                self.fetch_failed += 1
                self.last_error = self._error_kind(page_record.get("error"))
                self.error_kinds[self.last_error] += 1
            self._emit_progress(None, len(queue))

            normalized_final = self.normalize_url(page_record["final_url"])
            redirect_rejection = page_record.get("redirect_rejection")
            url_budget_rejected = page_record.get("url_budget_rejected")
            if redirect_rejection:
                self.external_urls.add(redirect_rejection["target_url"])

            record = self.discovered.setdefault(normalized_final, {
                "url": normalized_final,
                "source_url": (
                    redirect_rejection["source_url"] if redirect_rejection
                    else url_budget_rejected["source_url"] if url_budget_rejected
                    else source_url
                ),
                "discovery_method": discovery_method,
                "scope_status": "external" if redirect_rejection else "internal",
                "robots_status": "allowed" if self.robot_state == "success" else "unknown",
                "robots_disallowed": self.is_url_disallowed_by_robots(normalized_final),
                "http_accessible": False,
                "http_status_code": None,
                "http_final_url": normalized_final,
                "crawl_status": "url_limit" if url_budget_rejected else "discovered",
                "depth": depth,
                "redirect_rejection": redirect_rejection,
                "url_budget_rejected": url_budget_rejected,
            })

            best_depth = min(record["depth"], depth)
            record.update({
                "http_accessible": (
                    not url_budget_rejected
                    and page_record["status_code"] is not None
                    and 200 <= page_record["status_code"] < 400
                ),
                "http_status_code": page_record["status_code"],
                "http_final_url": page_record["final_url"],
                "crawl_status": "url_limit" if url_budget_rejected else page_record["fetch_status"],
                "depth": best_depth,
                "redirect_rejection": redirect_rejection,
                "url_budget_rejected": url_budget_rejected,
            })
            page_record["depth"] = best_depth
            self.pages[-1]["depth"] = best_depth

            if page_record["fetch_status"] == "failed":
                record["error"] = page_record.get("error")
                continue

            if page_record["fetch_status"] == "failed":
                self.discovered[normalized_final]["error"] = page_record.get("error")
                continue

            if self.robot_state == "success":
                self.discovered[normalized_final]["robots_status"] = "allowed"

            if self.discovered[normalized_final].get("robots_disallowed"):
                direct_check = self.verify_direct_http_access(normalized_final)
                self.discovered[normalized_final].update({
                    "http_accessible": direct_check["http_accessible"],
                    "http_status_code": direct_check["status_code"],
                    "http_final_url": direct_check["final_url"],
                    "redirect_rejection": direct_check.get("redirect_rejection"),
                })
                self.disallowed_access_checks[normalized_final] = direct_check

            if current_url.startswith("http") and "robots.txt" not in current_url:
                if (
                    self.robot_state == "success"
                    or (self.config.sitemap_fallback and self.robot_state in {"missing", "error", "failed"})
                ) and not self._sitemaps_done:
                    # P47: sitemap khai báo trong robots.txt chỉ cần đọc MỘT lần (trước đây tải lại robots.txt sau mỗi trang duyệt).
                    self._sitemaps_done = True
                    sitemap_urls = self.extract_sitemap_urls(self._robots_text or "")
                    if not sitemap_urls and self.config.sitemap_fallback:
                        fallback = self.normalize_url(urljoin(start_url, "/sitemap.xml"))
                        if self.is_allowed_origin(fallback):
                            sitemap_urls = [fallback]
                    for sitemap_url in sitemap_urls:
                        for sitemap_item in self.parse_sitemap(sitemap_url):
                            sitemap_item = self.normalize_url(sitemap_item)
                            accepted = self._accept_internal_url(sitemap_item)
                            if sitemap_item not in self.discovered:
                                robots_blocked = self.should_skip_for_robots(sitemap_item)
                                robots_disallowed = self.is_url_disallowed_by_robots(sitemap_item)
                                if robots_blocked and accepted:
                                    self.blocked_urls.add(sitemap_item)
                                    access_check = self.disallowed_access_checks.get(sitemap_item)
                                    if access_check is None:
                                        access_check = (
                                            self.verify_direct_http_access(sitemap_item)
                                            if robots_disallowed
                                            else {
                                                "http_accessible": False,
                                                "status_code": None,
                                                "final_url": sitemap_item,
                                                "content_type": "",
                                                "reason": "not_checked",
                                            }
                                        )
                                        self.disallowed_access_checks[sitemap_item] = access_check
                                self.discovered[sitemap_item] = {
                                    "url": sitemap_item,
                                    "source_url": sitemap_url,
                                    "discovery_method": "sitemap",
                                    "scope_status": "internal",
                                    "robots_status": "blocked" if robots_blocked else "allowed",
                                    "robots_disallowed": robots_disallowed,
                                    "http_accessible": access_check["http_accessible"] if robots_blocked and accepted else False,
                                    "http_status_code": access_check["status_code"] if robots_blocked and accepted else None,
                                    "http_final_url": access_check["final_url"] if robots_blocked and accepted else sitemap_item,
                                    "crawl_status": (
                                        "url_limit" if not accepted
                                        else "blocked" if robots_blocked
                                        else "discovered"
                                    ),
                                    "depth": depth + 1,
                                    "redirect_rejection": (
                                        access_check.get("redirect_rejection")
                                        if robots_blocked and accepted
                                        else None
                                    ),
                                }
                            self._update_discovery_depth(
                                sitemap_item,
                                sitemap_url,
                                "sitemap",
                                depth + 1,
                                queue,
                                queued_urls,
                                fetch_started_urls,
                            )

            for link in page_record.get("links_found", []):
                link = self.normalize_url(link)
                if not self.is_allowed_origin(link):
                    self.external_urls.add(link)
                    self.discovered.setdefault(link, {"url": link, "source_url": current_url, "discovery_method": "html_link", "scope_status": "external", "robots_status": "not_applicable", "crawl_status": "external", "depth": depth + 1})
                    continue
                robots_blocked = self.should_skip_for_robots(link)
                accepted = self._accept_internal_url(link)
                if not accepted:
                    robots_disallowed = self.is_url_disallowed_by_robots(link)
                    if robots_blocked:
                        self.blocked_urls.add(link)
                    self.discovered.setdefault(link, {
                        "url": link,
                        "source_url": current_url,
                        "discovery_method": "html_link",
                        "scope_status": "internal",
                        "robots_status": "blocked" if robots_blocked else "allowed",
                        "robots_disallowed": robots_disallowed,
                        "http_accessible": False,
                        "http_status_code": None,
                        "http_final_url": link,
                        "crawl_status": "url_limit",
                        "depth": depth + 1,
                    })
                    self._update_discovery_depth(
                        link,
                        current_url,
                        "html_link",
                        depth + 1,
                        queue,
                        queued_urls,
                        fetch_started_urls,
                    )
                    continue
                if robots_blocked:
                    self.blocked_urls.add(link)
                    robots_disallowed = self.is_url_disallowed_by_robots(link)
                    access_check = self.disallowed_access_checks.get(link)
                    if access_check is None:
                        access_check = self.verify_direct_http_access(link) if robots_disallowed else {"http_accessible": False, "status_code": None, "final_url": link, "content_type": "", "reason": "not_checked"}
                        self.disallowed_access_checks[link] = access_check
                    self.discovered.setdefault(link, {
                        "url": link,
                        "source_url": current_url,
                        "discovery_method": "html_link",
                        "scope_status": "internal",
                        "robots_status": "blocked",
                        "robots_disallowed": robots_disallowed,
                        "http_accessible": access_check["http_accessible"],
                        "http_status_code": access_check["status_code"],
                        "http_final_url": access_check["final_url"],
                        "crawl_status": "blocked",
                        "depth": depth + 1,
                        "redirect_rejection": access_check.get("redirect_rejection"),
                    })
                    self._update_discovery_depth(
                        link,
                        current_url,
                        "html_link",
                        depth + 1,
                        queue,
                        queued_urls,
                        fetch_started_urls,
                    )
                    continue
                if link not in self.discovered:
                    record = {
                        "url": link,
                        "source_url": current_url,
                        "discovery_method": "html_link",
                        "scope_status": "internal",
                        "robots_status": "allowed" if self.robot_state == "success" else "unknown",
                        "robots_disallowed": False,
                        "http_accessible": False,
                        "http_status_code": None,
                        "http_final_url": link,
                        "crawl_status": "discovered",
                        "depth": depth + 1,
                        "redirect_rejection": None,
                    }
                    self.discovered[link] = record
                self._update_discovery_depth(
                    link,
                    current_url,
                    "html_link",
                    depth + 1,
                    queue,
                    queued_urls,
                    fetch_started_urls,
                )

            for resource in page_record.get("resources_found", []) or []:
                resource = self.normalize_url(resource)
                if resource in self.discovered:
                    continue
                if not self.is_allowed_origin(resource):
                    self.external_urls.add(resource)
                    self.discovered.setdefault(resource, {"url": resource, "source_url": current_url, "discovery_method": "html_resource", "scope_status": "external", "robots_status": "not_applicable", "crawl_status": "external", "depth": depth + 1})
                    continue
                accepted = self._accept_internal_url(resource)
                robots_blocked = self.should_skip_for_robots(resource)
                if robots_blocked:
                    self.blocked_urls.add(resource)
                self.discovered[resource] = {
                    "url": resource,
                    "source_url": current_url,
                    "discovery_method": "html_resource",
                    "scope_status": "internal",
                    "robots_status": "blocked" if robots_blocked else ("allowed" if self.robot_state == "success" else "unknown"),
                    "robots_disallowed": self.is_url_disallowed_by_robots(resource),
                    "http_accessible": False,
                    "http_status_code": None,
                    "http_final_url": resource,
                    "crawl_status": "url_limit" if not accepted else ("blocked" if robots_blocked else "discovered"),
                    "depth": depth + 1,
                    "redirect_rejection": None,
                }

            time.sleep(self.config.request_delay_seconds)

        if self.config.probe_common_paths:
            if self._stop_requested() or self._time_up():
                # P61: không dò khi người dùng đã dừng hoặc hết giờ; ghi rõ để GUI/báo cáo không im lặng.
                self.probe_info["skipped"] = "stopped" if self.stopped_by_user else "time_limit"
            else:
                self._probe_common_paths(start_url)

        result = {
            "target_url": start_url,
            "origin": f"{urlsplit(start_url).scheme}://{urlsplit(start_url).netloc}",
            "robots": {
                "url": self.robots_url,
                "status": self.robot_state,
                "user_agent": self.config.user_agent,
            },
            "summary": {
                "pages_fetched": len(self.pages),
                "max_requests": self.config.max_requests,
                "requests_sent": self.request_count,
                "request_budget_exhausted": self.request_budget_exhausted,
                "stopped_by_user": self.stopped_by_user,
                "time_limit_reached": self.time_limit_reached,
                "max_seconds": self.config.max_seconds,
                "elapsed_seconds": round(time.monotonic() - self._started_at, 1) if self._started_at is not None else None,
                "pages_failed": self.fetch_failed,
                "max_depth_reached": max((int(p.get("depth") or 0) for p in self.pages), default=0),
                "error_kinds": dict(self.error_kinds),
                "max_urls": self.config.max_urls,
                "urls_discovered": len(self.discovered),
                "urls_accepted": len(self.accepted_urls),
                "url_budget_exhausted": self.url_budget_exhausted,
                "internal_urls": sum(1 for item in self.discovered.values() if item.get("scope_status") == "internal"),
                "external_urls": len(self.external_urls),
                "blocked_by_robots": len(self.blocked_urls),
                "robots_disallowed_urls": len({item["url"] for item in self.discovered.values() if item.get("robots_disallowed")}),
                "disallowed_but_accessible": sum(1 for item in self.discovered.values() if item.get("robots_disallowed") and item.get("http_accessible")),
                "failed_urls": sum(1 for item in self.discovered.values() if item.get("crawl_status") == "failed"),
                **({"common_path_probe": dict(self.probe_info)} if self.config.probe_common_paths else {}),
            },
            "pages": self.pages,
            "discovered_urls": [
                {
                    "url": item["url"],
                    "source_url": item["source_url"],
                    "discovery_method": item["discovery_method"],
                    "scope_status": item["scope_status"],
                    "robots_status": item["robots_status"],
                    "robots_disallowed": item.get("robots_disallowed", False),
                    "http_accessible": item.get("http_accessible", False),
                    "http_status_code": item.get("http_status_code"),
                    "http_final_url": item.get("http_final_url"),
                    "crawl_status": item["crawl_status"],
                    "depth": item["depth"],
                    "redirect_rejection": item.get("redirect_rejection"),
                }
                for item in self.discovered.values()
            ],
            "redirect_rejections": self.redirect_rejections,
            "errors": self.errors,
        }
        return result

    def run(self, start_url: str) -> Dict[str, Any]:
        self._emit_progress(None, 0, state="start")
        result = self.discover(start_url)
        self._emit_progress(None, 0, state="end")
        return result
