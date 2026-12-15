"""P32 – Chạy Discovery + Collection trên MỘT website thật với giới hạn thận trọng, tuân thủ robots.txt tuyệt đối.

    python -m osint.site_scan --url https://www.example.gov.vn/vi --out-root output/real/example_20261116

Khác ``main.py``: ghi mọi kết quả vào ``--out-root`` (thư mục PHẢI chưa tồn tại, không đè ``output/`` của web thử):

    discovery_results.json, collection_results.json, collected/

Hành vi an toàn (cố định, không có tùy chọn tắt):
- ``allowed_hosts`` chỉ là host của URL đầu vào (không đi sang subdomain khác, ví dụ trang quản trị).
- ``verify_disallowed_access=True``: với URL đã phát hiện mà robots.txt cấm, chỉ gửi MỘT yêu cầu để biết có truy cập
  được không (mã trạng thái + loại nội dung); nội dung KHÔNG được lưu. P41: kết quả chỉ là THÔNG TIN tham khảo (robots.txt
  chỉ hướng dẫn crawler, truy cập được là bình thường), không phải phát hiện bảo mật.
  Không thăm dò đường dẫn đoán trước (``probe_disallowed_paths=[]``).
- ``skip_robots_disallowed=True`` ở Collection: KHÔNG tải về URL bị robots chặn (chỉ ghi nhận trạng thái).
- ``prioritize_documents=True``: trong cùng ngân sách tải, tải trước URL có đuôi tài liệu (pdf, docx, xlsx, csv, json, txt).
- ``allow_unknown_robots=True`` (P49): robots.txt đọc được thì tuân thủ tuyệt đối; không có (404) hoặc không đọc được
  (sau một lần thử lại) thì quét tiếp với giới hạn thận trọng, và báo cáo ghi rõ trạng thái robots.txt.
- Mặc định chậm (1 giây giữa các yêu cầu) và giới hạn nhỏ (trang, độ sâu, số tệp tải, dung lượng).
Sau bước này chạy Detection (``--target``) và Report như thường.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path
from typing import Any, Callable, Sequence
from urllib.parse import urlsplit

from .collection import CollectionConfig, DataCollector
from .discovery import DiscoveryConfig, WebDiscovery
from .progress import _error_kinds_text, emitter_for

DEFAULT_MAX_PAGES = 40
DEFAULT_MAX_DEPTH = 2
DEFAULT_DELAY = 1.0
DEFAULT_MAX_DOWNLOADS = 40
MAX_URLS = 400
MAX_REQUESTS = 200
MAX_FILE_BYTES = 10_000_000
MAX_TOTAL_BYTES = 80_000_000
MAX_FILE_SECONDS = 60.0  # P56: tổng thời gian tối đa cho một tệp tải (timeout của requests chỉ áp cho từng lần đọc)
# Chế độ "không giới hạn" (P38): vẫn có trần an toàn rất lớn, vẫn tuân thủ robots.txt, giữ nguyên phạm vi một host,
# giữ khoảng cách tối thiểu giữa các yêu cầu và trần dung lượng mỗi tệp.
UNLIMITED_MAX_PAGES = 5_000
UNLIMITED_MAX_DEPTH = 8
UNLIMITED_MAX_DOWNLOADS = 5_000
UNLIMITED_MAX_URLS = 50_000
UNLIMITED_MAX_REQUESTS = 20_000
UNLIMITED_TOTAL_BYTES = 2_000_000_000
PREVIEW_MAX_REQUESTS = UNLIMITED_MAX_URLS + 100  # mỗi URL chưa rõ kích thước tốn tối đa một yêu cầu (chỉ đọc phần đầu)
PREVIEW_PROBE_LIMIT = 100  # P55: số yêu cầu thăm dò tối đa ở bước ước lượng; phần còn lại xếp loại theo đuôi tệp
PREVIEW_TIMEOUT_SECONDS = 5.0  # P55: chờ tối đa mỗi yêu cầu thăm dò
DOCUMENT_TYPES = frozenset({"pdf", "docx", "xlsx", "csv", "json", "txt"})
USER_AGENT = "OSINTResearchBot"

DiscoveryFactory = Callable[[DiscoveryConfig], Any]
CollectorFactory = Callable[[CollectionConfig], Any]


class ScanInputError(ValueError):
    """Tham số không hợp lệ."""


def _attach_stop(instance: Any, stop: Any) -> Any:
    """P40: gắn tín hiệu dừng (đối tượng có ``is_set()``, ví dụ ``threading.Event``) vào Discovery/Collector."""
    if stop is not None:
        instance.should_stop = stop.is_set
    return instance


def _attach_store(collector: Any, store: Any) -> Any:
    """P44: gắn kho dữ liệu theo URL (``osint.store.UrlStore``) vào Collector: URL đã có trong kho không bị tải lại."""
    if store is not None:
        collector.store_reuse = store
    return collector


def _attach_progress(instance: Any, callback: Any) -> Any:
    """P55: gắn bộ phát sự kiện tiến độ (``osint.progress``) vào Discovery/Collector; ``callback`` None thì không làm gì."""
    if callback is not None:
        instance.progress = emitter_for(callback)
    return instance


def _update_store(store: Any, collection_result: dict[str, Any], out_root: Path) -> None:
    if store is not None:
        store.update_from(collection_result, Path(out_root).name)


def parse_site(url: str) -> tuple[str, str, int]:
    """Trả về (scheme, host, port) của URL web; từ chối URL không phải http(s) hoặc thiếu host."""
    if not isinstance(url, str):
        raise ScanInputError("url must be a string")
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        raise ScanInputError("url must be an http(s) URL with a host")
    if parts.username or parts.password:
        raise ScanInputError("url must not contain credentials")
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def build_configs(
    url: str,
    out_root: Path,
    *,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    delay: float = DEFAULT_DELAY,
    max_downloads: int = DEFAULT_MAX_DOWNLOADS,
    unlimited: bool = False,
    max_discovery_seconds: float | None = None,
    probe_common_paths: bool = False,
) -> tuple[DiscoveryConfig, CollectionConfig]:
    """Dựng cấu hình Discovery và Collection thận trọng cho một website.

    ``unlimited=True`` thay các giới hạn số trang, độ sâu, số tệp tải, số URL, số yêu cầu và tổng dung lượng bằng các
    trần lớn (``UNLIMITED_*``); ``delay`` và mọi quy tắc an toàn khác không đổi.
    """
    if type(unlimited) is not bool:
        raise ScanInputError("unlimited must be a bool")
    if max_discovery_seconds is not None and (
        isinstance(max_discovery_seconds, bool) or not isinstance(max_discovery_seconds, (int, float)) or max_discovery_seconds <= 0
    ):
        raise ScanInputError("max_discovery_seconds must be a positive number or None")
    if type(probe_common_paths) is not bool:
        raise ScanInputError("probe_common_paths must be a bool")
    scheme, host, port = parse_site(url)
    for name, value in (("max_pages", max_pages), ("max_downloads", max_downloads)):
        if type(value) is not int or value <= 0:
            raise ScanInputError(f"{name} must be a positive integer")
    if type(max_depth) is not int or max_depth < 0:
        raise ScanInputError("max_depth must be a non-negative integer")
    if isinstance(delay, bool) or not isinstance(delay, (int, float)) or delay < 0.5:
        raise ScanInputError("delay must be a number >= 0.5 seconds")
    max_urls, max_requests, total_bytes = MAX_URLS, MAX_REQUESTS, MAX_TOTAL_BYTES
    if unlimited:
        max_pages, max_depth, max_downloads = UNLIMITED_MAX_PAGES, UNLIMITED_MAX_DEPTH, UNLIMITED_MAX_DOWNLOADS
        max_urls, max_requests, total_bytes = UNLIMITED_MAX_URLS, UNLIMITED_MAX_REQUESTS, UNLIMITED_TOTAL_BYTES
    discovery = DiscoveryConfig(
        default_url=url,
        user_agent=USER_AGENT,
        allowed_hosts=[host],
        allowed_ports=[port],
        allowed_schemes=[scheme],
        max_pages=max_pages,
        max_depth=max_depth,
        max_requests=max_requests,
        max_urls=max_urls,
        request_delay_seconds=float(delay),
        allow_unknown_robots=True,
        probe_disallowed_paths=[],
        verify_disallowed_access=True,
        # P57: chế độ không giới hạn ghi nhận thêm tài nguyên trong trang (iframe, embed, script...) và thử /sitemap.xml.
        extract_resources=unlimited,
        sitemap_fallback=unlimited,
        max_seconds=max_discovery_seconds if unlimited else None,
        # P59: dò đường dẫn nhạy cảm phổ biến (chủ động) chỉ khi người dùng bật, ở cả hai chế độ.
        probe_common_paths=probe_common_paths,
    )
    inherited = CollectionConfig.load(out_root / "no_collection_config.json", discovery)
    collection = dataclasses.replace(
        inherited,
        input_file=str(out_root / "discovery_results.json"),
        output_file=str(out_root / "collection_results.json"),
        storage_dir=str(out_root / "collected"),
        max_downloads=max_downloads,
        max_requests=max(1, max_downloads * 2),
        max_file_size_bytes=MAX_FILE_BYTES,
        max_total_size_bytes=total_bytes,
        max_file_seconds=MAX_FILE_SECONDS,
        skip_robots_disallowed=True,
        prioritize_documents=True,
    )
    return discovery, collection


def run_discovery(
    url: str,
    out_root: Path,
    *,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    delay: float = DEFAULT_DELAY,
    max_downloads: int = DEFAULT_MAX_DOWNLOADS,
    unlimited: bool = False,
    max_discovery_seconds: float | None = None,
    probe_common_paths: bool = False,
    stop: Any = None,
    store: Any = None,  # nhận để pipeline truyền cùng một bộ tham số; Discovery không dùng kho
    on_progress: Any = None,
    discovery_factory: DiscoveryFactory = WebDiscovery,
) -> dict[str, Any]:
    """Chỉ chạy Discovery (tạo ``out_root`` mới, ghi ``discovery_results.json``); trả về kết quả Discovery."""
    out_root = Path(out_root)
    discovery_config, _ = build_configs(
        url, out_root, max_pages=max_pages, max_depth=max_depth, delay=delay, max_downloads=max_downloads,
        unlimited=unlimited, max_discovery_seconds=max_discovery_seconds, probe_common_paths=probe_common_paths,
    )
    if out_root.exists():
        raise FileExistsError("out_root already exists")
    out_root.mkdir(parents=True, exist_ok=False)
    discovery_result = _attach_progress(_attach_stop(discovery_factory(discovery_config), stop), on_progress).run(url)
    _write_new(out_root / "discovery_results.json", discovery_result)
    return discovery_result


def run_preview(
    url: str,
    out_root: Path,
    *,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    delay: float = DEFAULT_DELAY,
    max_downloads: int = DEFAULT_MAX_DOWNLOADS,
    unlimited: bool = False,
    max_discovery_seconds: float | None = None,
    probe_common_paths: bool = False,
    stop: Any = None,
    store: Any = None,
    on_progress: Any = None,
    collector_factory: CollectorFactory = DataCollector,
) -> dict[str, Any]:
    """Ước lượng số URL/tệp và dung lượng từ ``discovery_results.json`` (không tải nội dung); ghi ``preview.json``."""
    out_root = Path(out_root)
    _, collection_config = build_configs(
        url, out_root, max_pages=max_pages, max_depth=max_depth, delay=delay, max_downloads=max_downloads,
        unlimited=unlimited, max_discovery_seconds=max_discovery_seconds, probe_common_paths=probe_common_paths,
    )
    with open(out_root / "discovery_results.json", encoding="utf-8") as handle:
        discovery_result = json.load(handle)
    probe_config = dataclasses.replace(
        collection_config,
        max_requests=PREVIEW_MAX_REQUESTS,
        max_downloads=1,
        timeout_seconds=min(collection_config.timeout_seconds, PREVIEW_TIMEOUT_SECONDS),
        preview_probe_limit=PREVIEW_PROBE_LIMIT,
        preview_skip_by_extension=True,
    )
    collector = _attach_progress(_attach_store(_attach_stop(collector_factory(probe_config), stop), store), on_progress)
    preview = collector.preview(discovery_result)
    _write_new(out_root / "preview.json", preview)
    return preview


def make_decision(
    preview: dict[str, Any],
    *,
    types: Sequence[str] | None = None,
    max_files: int | None = None,
    max_mb: float | None = None,
) -> dict[str, Any]:
    """Từ bản xem trước và lựa chọn của người dùng, dựng phạm vi tải: ``max_downloads``, ``max_total_bytes``, ``only_urls``.

    ``types=None`` là mọi loại đã hỗ trợ; ``max_files``/``max_mb`` ``None`` hoặc 0 là không đặt thêm giới hạn (vẫn dưới trần
    ``UNLIMITED_*``). Tài liệu được giữ trước khi cắt theo ``max_files``. ``ValueError`` nếu không còn tệp nào
    (trừ khi các URL đã có trong kho dữ liệu: khi đó ``only_urls`` rỗng, chỉ phân tích dữ liệu đã có)."""
    items = [i for i in preview.get("items", []) if isinstance(i, dict) and isinstance(i.get("url"), str)]
    if types is not None:
        wanted = set(types)
        items = [i for i in items if i.get("resource_type") in wanted]
    items.sort(key=lambda i: 0 if i.get("resource_type") in DOCUMENT_TYPES else 1)  # sắp xếp ổn định
    if max_files:
        if type(max_files) is not int or max_files < 0:
            raise ValueError("max_files must be a non-negative integer")
        items = items[:max_files]
    budget = UNLIMITED_TOTAL_BYTES
    if max_mb:
        if isinstance(max_mb, bool) or not isinstance(max_mb, (int, float)) or max_mb < 0:
            raise ValueError("max_mb must be a non-negative number")
        budget = min(budget, int(max_mb * 1_000_000))
    if not items:
        if preview.get("in_store"):
            # Mọi URL đã có trong kho: không còn gì để tải thêm, vẫn tiếp tục để phân tích dữ liệu đã có (P44).
            return {"max_downloads": 1, "max_total_bytes": budget, "only_urls": []}
        raise ValueError("no files selected")
    return {
        "max_downloads": min(len(items), UNLIMITED_MAX_DOWNLOADS),
        "max_total_bytes": budget,
        "only_urls": [i["url"] for i in items],
    }


def _eligible_line(preview: dict[str, Any], mb: Any) -> str:
    """P61: dòng "Có thể tải" nói rõ dung lượng nào đã biết, nào chưa ước lượng được (không đổ cho máy chủ)."""
    eligible, unknown = int(preview.get("eligible", 0) or 0), int(preview.get("unknown_size", 0) or 0)
    base = f"Có thể tải: {eligible} tài nguyên"
    if not unknown:
        return f"{base}; dung lượng {mb(int(preview.get('known_bytes', 0)))}"
    if unknown >= eligible:
        return f"{base}; chưa ước lượng được dung lượng (công cụ chưa hỏi máy chủ về các tệp này; việc tải sẽ kiểm tra thật)"
    return (
        f"{base}; đã biết dung lượng của {eligible - unknown} tệp (≈ {mb(int(preview.get('known_bytes', 0)))}), "
        f"{unknown} tệp chưa ước lượng được"
    )


def format_preview(preview: dict[str, Any]) -> str:
    """Tóm tắt tiếng Việt cho người dùng quyết định (chỉ số đếm và dung lượng, không có nội dung)."""
    def mb(value: int) -> str:
        if value < 1_000:
            return f"{value} B"
        if value < 1_000_000:
            return f"{value / 1_000:.1f} KB"
        return f"{value / 1_000_000:.1f} MB"

    estimated = preview.get("estimated_bytes")
    lines = [
        f"URL phát hiện (trong phạm vi): {preview.get('candidates', 0)}",
        *([f"Đã có trong kho dữ liệu (không tải lại): {preview['in_store']}"] if preview.get("in_store") else []),
        _eligible_line(preview, mb),
    ]
    if isinstance(estimated, int) and not isinstance(estimated, bool) and estimated > 0:
        lines.append(f"Ước tính tổng dung lượng ≈ {mb(estimated)} (suy ra từ {preview.get('sampled', 0)} tệp đã biết kích thước)")
    for kind, info in sorted((preview.get("by_type") or {}).items()):
        count, unknown_n = info.get("count", 0), info.get("unknown_size", 0)
        if unknown_n and unknown_n >= count:
            lines.append(f"  - {kind}: {count} tệp, chưa ước lượng được dung lượng")
        elif unknown_n:
            lines.append(f"  - {kind}: {count} tệp, ≥ {mb(int(info.get('known_bytes', 0)))} ({unknown_n} chưa ước lượng được)")
        else:
            lines.append(f"  - {kind}: {count} tệp, {mb(int(info.get('known_bytes', 0)))}")
    skipped = []
    for key, label in (
        ("robots_blocked", "bị robots.txt chặn (không tải)"),
        ("robots_unknown", "chưa rõ trạng thái robots.txt (không tải)"),
        ("unsupported", "loại nội dung chưa hỗ trợ"),
        ("too_large", "vượt dung lượng tối đa mỗi tệp"),
        ("probe_failed", "không kiểm tra được"),
    ):
        if preview.get(key):
            extra = ""
            if key == "probe_failed":
                kinds = _error_kinds_text(preview.get("probe_error_kinds"), None).strip()
                extra = f" {kinds}" if kinds else ""
            skipped.append(f"{preview[key]} {label}{extra}")
    if skipped:
        lines.append("Không đưa vào danh sách tải: " + "; ".join(skipped))
    return "\n".join(lines)


def run_collection(
    url: str,
    out_root: Path,
    *,
    decision: dict[str, Any],
    max_pages: int = DEFAULT_MAX_PAGES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    delay: float = DEFAULT_DELAY,
    max_downloads: int = DEFAULT_MAX_DOWNLOADS,
    unlimited: bool = False,
    max_discovery_seconds: float | None = None,
    probe_common_paths: bool = False,
    stop: Any = None,
    store: Any = None,
    on_progress: Any = None,
    collector_factory: CollectorFactory = DataCollector,
) -> dict[str, Any]:
    """Tải theo phạm vi người dùng đã chọn sau bước xem trước; ghi ``collection_results.json`` và ``collected/``."""
    out_root = Path(out_root)
    if not isinstance(decision, dict) or not isinstance(decision.get("only_urls"), list) or (
        not decision["only_urls"] and store is None  # rỗng chỉ hợp lệ khi mọi URL đã có trong kho (P44)
    ):
        raise ScanInputError("decision must select at least one URL")
    limit, budget = decision.get("max_downloads"), decision.get("max_total_bytes")
    if type(limit) is not int or limit <= 0 or type(budget) is not int or budget <= 0:
        raise ScanInputError("decision limits must be positive integers")
    _, collection_config = build_configs(
        url, out_root, max_pages=max_pages, max_depth=max_depth, delay=delay, max_downloads=max_downloads,
        unlimited=unlimited, max_discovery_seconds=max_discovery_seconds, probe_common_paths=probe_common_paths,
    )
    collection_config = dataclasses.replace(
        collection_config,
        max_downloads=limit,
        max_requests=max(1, limit * 2),
        max_total_size_bytes=min(budget, collection_config.max_total_size_bytes),
    )
    collector = _attach_progress(_attach_store(_attach_stop(collector_factory(collection_config), stop), store), on_progress)
    # P55: URL không nằm trong danh sách tải (loại chưa hỗ trợ, bị robots chặn, ngoài lựa chọn) vẫn được quét theo URL/tên tệp.
    collection_result = collector.run(
        out_root / "discovery_results.json",
        out_root / "collection_results.json",
        only_urls=set(decision["only_urls"]),
        name_scan_rest=True,
    )
    _update_store(store, collection_result, out_root)
    return collection_result


def _write_new(path: Path, payload: Any) -> None:
    with open(path, "x", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False))


def run_scan(
    url: str,
    out_root: Path,
    *,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    delay: float = DEFAULT_DELAY,
    max_downloads: int = DEFAULT_MAX_DOWNLOADS,
    unlimited: bool = False,
    max_discovery_seconds: float | None = None,
    probe_common_paths: bool = False,
    stop: Any = None,
    store: Any = None,
    on_progress: Any = None,
    discovery_factory: DiscoveryFactory = WebDiscovery,
    collector_factory: CollectorFactory = DataCollector,
) -> dict[str, Any]:
    """Chạy Discovery rồi Collection; trả về phần tóm tắt (không có giá trị nhạy cảm).

    ``stop`` (P40, tuỳ chọn): đối tượng có ``is_set()``/``clear()``. Dừng khi đang khám phá thì Collection vẫn chạy trên phần đã
    khám phá (``stop`` được ``clear()`` giữa hai bước); dừng khi đang tải thì giữ các tệp đã tải."""
    out_root = Path(out_root)
    discovery_config, collection_config = build_configs(
        url, out_root, max_pages=max_pages, max_depth=max_depth, delay=delay, max_downloads=max_downloads,
        unlimited=unlimited, max_discovery_seconds=max_discovery_seconds, probe_common_paths=probe_common_paths,
    )
    if out_root.exists():
        raise FileExistsError("out_root already exists")
    out_root.mkdir(parents=True, exist_ok=False)
    discovery_result = _attach_progress(_attach_stop(discovery_factory(discovery_config), stop), on_progress).run(url)
    _write_new(out_root / "discovery_results.json", discovery_result)
    if stop is not None:
        stop.clear()
    collection_result = _attach_progress(
        _attach_store(_attach_stop(collector_factory(collection_config), stop), store), on_progress
    ).run(out_root / "discovery_results.json", out_root / "collection_results.json")
    _update_store(store, collection_result, out_root)
    return {
        "out_root": str(out_root),
        "robots": discovery_result.get("robots"),
        "discovery": discovery_result.get("summary"),
        "collection": collection_result.get("summary"),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Discovery + Collection thận trọng trên một website thật.")
    parser.add_argument("--url", required=True)
    parser.add_argument("--out-root", required=True)
    parser.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES)
    parser.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH)
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY)
    parser.add_argument("--max-downloads", type=int, default=DEFAULT_MAX_DOWNLOADS)
    parser.add_argument(
        "--unlimited",
        action="store_true",
        help="Bỏ giới hạn trang/độ sâu/tệp (còn trần an toàn lớn). Chỉ dùng cho trang của bạn hoặc có văn bản cho phép.",
    )
    args = parser.parse_args(argv)
    try:
        summary = run_scan(
            args.url,
            Path(args.out_root),
            max_pages=args.max_pages,
            max_depth=args.max_depth,
            delay=args.delay,
            max_downloads=args.max_downloads,
            unlimited=args.unlimited,
        )
    except FileExistsError:
        print("LỖI: thư mục đầu ra đã tồn tại; chọn thư mục mới.", file=sys.stderr)
        return 2
    except ScanInputError as exc:
        print(f"LỖI tham số: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("CẢNH BÁO: thư mục này chứa dữ liệu thu thập từ website thật; không chia sẻ.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
