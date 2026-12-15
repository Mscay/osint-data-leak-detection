"""P35 – Điều phối một lần chạy đầy đủ: Quét (Discovery + Collection) → Phát hiện → Báo cáo.

Không phụ thuộc giao diện; dùng cho GUI (``osint.gui``) và dòng lệnh. Mọi thư mục đầu ra là MỚI (create-only):

    <work_root>/<host>_<UTC>/discovery_results.json, collection_results.json, collected/, detection/, report/

Không in và không trả về giá trị bằng chứng; thông điệp tiến trình chỉ có số đếm. Thư mục kết quả chứa dữ liệu nhạy cảm.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import traceback
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from .detection.detection_result import redact_url
from .detection.detection_runner import RunReport, run_detection
from .report.findings import scan_blockers
from .report.html_report import BLOCKER_GLOSS
from .report.report_runner import ReportResult, generate_report
from .progress import ProgressCallback, emitter_for
from .store import UrlStore
from .site_scan import (
    UNLIMITED_MAX_DEPTH,
    UNLIMITED_MAX_DOWNLOADS,
    UNLIMITED_MAX_PAGES,
    UNLIMITED_MAX_REQUESTS,
    UNLIMITED_MAX_URLS,
    UNLIMITED_TOTAL_BYTES,
    DEFAULT_DELAY,
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_DOWNLOADS,
    DEFAULT_MAX_PAGES,
    ScanInputError,
    parse_site,
    run_collection,
    run_discovery,
    run_preview,
    run_scan,
)

Decide = Callable[[dict[str, Any]], "dict[str, Any] | None"]
Progress = Callable[[str], None]
Scan = Callable[..., dict[str, Any]]
Detect = Callable[..., RunReport]
Report = Callable[..., ReportResult]
Clock = Callable[[], datetime]


class PipelineCancelled(Exception):
    """Người dùng huỷ sau bước xem trước; kết quả Khám phá và bản xem trước vẫn nằm trong thư mục công việc."""


class PipelineError(Exception):
    """Lỗi có thông điệp an toàn để hiện cho người dùng (không chứa giá trị bằng chứng)."""


ERROR_LOG_NAME = "error.log"
LOW_DISK_BYTES = 2_500_000_000  # trần tải tối đa 2 GB cộng dữ liệu xử lý


def _write_error_log(log_dir: Path | None, label: str, exc: BaseException) -> Path | None:
    """P56: ghi traceback vào ``error.log`` của thư mục lần chạy (không bao giờ làm hỏng luồng chính).

    Với ``OSError`` ghi cả thông điệp (chỉ có đường dẫn, mã lỗi); với lỗi khác chỉ ghi các khung gọi và tên lớp lỗi, vì
    thông điệp có thể chứa giá trị từ dữ liệu."""
    if log_dir is None:
        return None
    try:
        directory = Path(log_dir)
        directory.mkdir(parents=True, exist_ok=True)
        if isinstance(exc, OSError):
            body = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        else:
            body = "Traceback (khung gọi):\n" + "".join(traceback.format_tb(exc.__traceback__)) + type(exc).__name__ + "\n"
        path = directory / ERROR_LOG_NAME
        with open(path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(f"[{datetime.now(timezone.utc).isoformat()}] {label}\n{body}\n")
        return path
    except OSError:
        return None


def _failure_message(label: str, exc: BaseException, log_dir: Path | None) -> str:
    """Thông điệp thất bại cho người dùng: tên lớp lỗi; với ``OSError`` thêm lý do hệ điều hành và tên tệp (không có đường dẫn đầy đủ)."""
    detail = type(exc).__name__
    if isinstance(exc, OSError):
        reason = str(exc.strerror or "").strip()
        name = re.split(r"[\\/]", str(exc.filename))[-1] if exc.filename else ""
        if reason:
            detail += f": {reason[:120]}"
        if name:
            detail += f" ({name[:80]})"
    log = _write_error_log(log_dir, label, exc)
    return f"{label} ({detail})." + (f" Chi tiết: {log.name} trong thư mục kết quả." if log is not None else "")


def storage_warnings(path: Path) -> list[str]:
    """P56: cảnh báo sớm về nơi lưu kết quả (OneDrive đồng bộ có thể khoá tệp lớn; ổ gần đầy). Không bao giờ ném lỗi."""
    warnings: list[str] = []
    try:
        if "onedrive" in str(path).lower():
            warnings.append(
                "Cảnh báo: thư mục kết quả nằm trong OneDrive. Quét lớn tạo hàng nghìn tệp; nên tạm dừng đồng bộ OneDrive "
                "hoặc đặt thư mục kết quả ngoài OneDrive để tránh lỗi ghi tệp."
            )
        probe = Path(path)
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        free = shutil.disk_usage(probe).free
        if free < LOW_DISK_BYTES:
            warnings.append(f"Cảnh báo: ổ đĩa chỉ còn trống khoảng {free / 1_000_000_000:.1f} GB; quét lớn có thể cần vài GB.")
    except OSError:
        pass
    return warnings


@dataclass(frozen=True)
class PipelineResult:
    job_dir: Path
    run_dir: Path
    report_dir: Path
    report_html: Path
    findings_json: Path
    stats: dict[str, Any]
    run_fully_scanned: bool
    blockers: tuple[str, ...]
    scan: dict[str, Any]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _is_ip_host(url: str) -> bool:
    """Trang chạy bằng địa chỉ IP dùng chế độ nội bộ (Detection chỉ nhận tên miền cho ``target``)."""
    host = parse_site(url)[1]
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def job_name(url: str, clock: Clock = _now) -> str:
    """Tên thư mục: host an toàn + thời điểm UTC."""
    _scheme, host, _port = parse_site(url)
    safe = re.sub(r"[^A-Za-z0-9.-]", "_", host)[:80]
    return f"{safe}_{clock().strftime('%Y%m%dT%H%M%SZ')}"


def robots_note(status: Any) -> str | None:
    """Câu thông báo khi robots.txt không có hoặc không đọc được (P49); None khi đọc được bình thường."""
    if status in (None, "success"):
        return None
    if status == "missing":
        return "Trang không có robots.txt (404): không có quy tắc hạn chế, quét bình thường với giới hạn thận trọng."
    return (
        "Không đọc được robots.txt (đã thử lại một lần): quét tiếp bình thường với giới hạn thận trọng; "
        "báo cáo sẽ ghi rõ điều này."
    )


def _scan_with_preview(
    url: str,
    job_dir: Path,
    kwargs: dict[str, Any],
    decide: Decide,
    say: Progress,
    discover: Callable[..., dict[str, Any]],
    preview: Callable[..., dict[str, Any]],
    collect: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """Khám phá → xem trước (không tải nội dung) → người dùng chọn phạm vi → tải theo phạm vi đã chọn."""
    discovery_result = discover(url, job_dir, **kwargs)
    robots = discovery_result.get("robots") or {}
    note = robots_note(robots.get("status"))
    if note:
        say(note)
    summary = discovery_result.get("summary") or {}
    stop = kwargs.get("stop")
    if summary.get("stopped_by_user"):
        say("Đã dừng khám phá theo yêu cầu; tiếp tục với phần đã khám phá được.")
    probe = summary.get("common_path_probe")
    if isinstance(probe, dict) and probe.get("skipped"):
        say("Dò đường dẫn nhạy cảm phổ biến: BỎ QUA vì khám phá đã bị dừng hoặc hết thời gian.")
    elif isinstance(probe, dict):
        say(
            f"Dò đường dẫn nhạy cảm phổ biến: thử {probe.get('paths_tried', 0)} đường dẫn, "
            f"{probe.get('hits', 0)} đường dẫn truy cập được ngoài các liên kết."
        )
    if summary.get("time_limit_reached"):
        say("Đã hết thời gian khám phá tối đa; tiếp tục với phần đã khám phá được (báo cáo ghi là chưa khám phá hết).")
    if stop is not None:
        stop.clear()  # dừng khám phá không được dừng luôn bước ước lượng/tải
    say(f"Đã khám phá {summary.get('urls_discovered', '?')} URL ({summary.get('internal_urls', '?')} trong phạm vi).")
    if summary.get("disallowed_but_accessible"):
        say(f"Thông tin: {summary['disallowed_but_accessible']} URL bị robots.txt cấm nhưng vẫn truy cập được (bình thường, chỉ ghi nhận; không tải về).")
    say("Đang ước lượng dung lượng (chỉ đọc phần đầu phản hồi, không tải nội dung)…")
    preview_data = preview(url, job_dir, **kwargs)
    if stop is not None:
        stop.clear()
    decision = decide(preview_data)
    if decision is None:
        raise PipelineCancelled(f"Đã huỷ sau bước xem trước. Kết quả khám phá nằm trong: {job_dir}")
    say(f"Đang tải {len(decision.get('only_urls', ()))} tài nguyên theo phạm vi đã chọn…")
    collection_result = collect(url, job_dir, decision=decision, **kwargs)
    return {
        "robots": robots,
        "discovery": discovery_result.get("summary"),
        "collection": collection_result.get("summary"),
        "preview": {"stopped_by_user": bool(preview_data.get("stopped_by_user"))},
        "decision": {
            "files": len(decision.get("only_urls", ())),
            "max_total_bytes": decision.get("max_total_bytes"),
        },
    }


MAX_ROBOTS_INFO_URLS = 100
STORE_DIR_NAME = "_store"


def robots_accessible_urls(job_dir: Path) -> list[str]:
    """URL bị robots.txt cấm nhưng truy cập được (chỉ là thông tin tham khảo), đọc từ discovery_results.json."""
    try:
        data = json.loads((job_dir / "discovery_results.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    items = data.get("discovered_urls") if isinstance(data, dict) else None
    urls = [
        redact_url(str(item.get("url")))
        for item in items or []
        if isinstance(item, dict) and item.get("robots_disallowed") and item.get("http_accessible") and item.get("url")
    ]
    return [u for u in urls if u][:MAX_ROBOTS_INFO_URLS]


def probe_hit_urls(job_dir: Path) -> list[str]:
    """P60: URL tìm thấy nhờ dò đường dẫn phổ biến (không trang nào liên kết tới), đã che; đọc từ ``discovery_results.json``."""
    try:
        data = json.loads((job_dir / "discovery_results.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    items = data.get("discovered_urls") if isinstance(data, dict) else None
    urls = [
        redact_url(str(item.get("url")))
        for item in items or []
        if isinstance(item, dict) and item.get("discovery_method") == "common_path_probe" and item.get("url")
    ]
    return [u for u in urls if u][:MAX_ROBOTS_INFO_URLS]


def build_scan_info(
    url: str,
    scan_summary: dict[str, Any],
    *,
    unlimited: bool,
    max_pages: int,
    max_depth: int,
    delay: float,
    max_downloads: int,
    robots_accessible_urls: Sequence[str] | None = None,
    store_mode: str | None = None,
    refresh: bool = False,
    probe_common_paths: bool = False,
    probe_hit_urls: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Cấu hình quét và kết quả quét (chỉ số đếm, không có nội dung) để đưa vào báo cáo."""
    discovery = scan_summary.get("discovery") or {}
    collection = scan_summary.get("collection") or {}
    decision = scan_summary.get("decision") or {}
    config: dict[str, Any] = {
        "url": url,
        "unlimited": bool(unlimited),
        "delay_seconds": delay,
        "robots_obeyed": True,
    }
    robots_status = (scan_summary.get("robots") or {}).get("status")
    if robots_status not in (None, "success"):
        config["robots_status"] = "missing" if robots_status == "missing" else "unreadable"
    if unlimited:
        config.update(
            max_pages=UNLIMITED_MAX_PAGES,
            max_depth=UNLIMITED_MAX_DEPTH,
            max_downloads=UNLIMITED_MAX_DOWNLOADS,
            max_urls=UNLIMITED_MAX_URLS,
            max_requests=UNLIMITED_MAX_REQUESTS,
            max_total_bytes=UNLIMITED_TOTAL_BYTES,
        )
        if scan_summary.get("discovery", {}) and (scan_summary["discovery"] or {}).get("max_seconds") is not None:
            config["max_discovery_seconds"] = scan_summary["discovery"]["max_seconds"]
    else:
        config.update(max_pages=max_pages, max_depth=max_depth, max_downloads=max_downloads)
    if store_mode is not None:
        config["store_mode"] = store_mode
        config["refresh"] = bool(refresh)
    if probe_common_paths:
        config["probe_common_paths"] = True
    result = {
        "reused_from_store": collection.get("reused_from_store"),
        "skipped_in_store": collection.get("skipped_in_store"),
        "urls_discovered": discovery.get("urls_discovered"),
        "internal_urls": discovery.get("internal_urls"),
        "pages_fetched": discovery.get("pages_fetched"),
        "robots_disallowed_urls": discovery.get("robots_disallowed_urls"),
        "disallowed_but_accessible": discovery.get("disallowed_but_accessible"),
        "robots_accessible_urls": list(robots_accessible_urls or [])[:MAX_ROBOTS_INFO_URLS],
        "request_budget_exhausted": bool(discovery.get("request_budget_exhausted")),
        "url_budget_exhausted": bool(discovery.get("url_budget_exhausted")),
        "requests_sent": discovery.get("requests_sent"),
        "discovery_seconds": discovery.get("elapsed_seconds"),
        "max_depth_reached": discovery.get("max_depth_reached"),
        "downloads_attempted": collection.get("downloads_attempted"),
        "succeeded": collection.get("succeeded"),
        "stopped_discovery": bool(discovery.get("stopped_by_user")),
        "discovery_time_limit_reached": bool(discovery.get("time_limit_reached")),
        "discovery_error_kinds": discovery.get("error_kinds") or {},
        "stopped_preview": bool((scan_summary.get("preview") or {}).get("stopped_by_user")),
        "stopped_collection": bool(collection.get("stopped_by_user")),
        "size_limit_reached": bool(collection.get("size_limit_reached")),
        "selected_files": decision.get("files"),
        "selected_max_total_bytes": decision.get("max_total_bytes"),
    }
    probe = discovery.get("common_path_probe")
    if probe_common_paths and isinstance(probe, dict):
        result["common_path_probe"] = {
            key: probe.get(key)
            for key in ("paths_in_list", "paths_tried", "hits", "skipped_robots", "soft_404_groups", "requests", "aborted", "skipped")
        }
        result["common_path_probe"]["hit_urls"] = list(probe_hit_urls or [])[:MAX_ROBOTS_INFO_URLS]
    return {"config": config, "result": result}


def format_elapsed(seconds: float) -> str:
    """Thời gian đã chạy dạng ``mm:ss`` hoặc ``h:mm:ss``."""
    total = max(0, int(seconds))
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    return f"{hours}:{minutes:02d}:{secs:02d}" if hours else f"{minutes:02d}:{secs:02d}"


def run_pipeline(
    url: str,
    work_root: Path,
    *,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    delay: float = DEFAULT_DELAY,
    max_downloads: int = DEFAULT_MAX_DOWNLOADS,
    unlimited: bool = False,
    max_discovery_seconds: float | None = None,
    probe_common_paths: bool = False,
    store_mode: str | None = None,
    refresh: bool = False,
    decide: Decide | None = None,
    stop: Any = None,
    progress: Progress | None = None,
    on_progress: ProgressCallback | None = None,
    clock: Clock = _now,
    scan: Scan = run_scan,
    discover: Callable[..., dict[str, Any]] = run_discovery,
    preview: Callable[..., dict[str, Any]] = run_preview,
    collect: Callable[..., dict[str, Any]] = run_collection,
    detect: Detect = run_detection,
    report: Report = generate_report,
) -> PipelineResult:
    """Chạy ba bước; mỗi bước tạo thư mục mới. Ném ``PipelineError`` với thông điệp an toàn khi thất bại."""
    say: Progress = progress if progress is not None else (lambda _message: None)
    emit = emitter_for(on_progress)  # P55: tiến độ có cấu trúc cho giao diện (tuỳ chọn)
    try:
        parse_site(url)
    except ScanInputError as exc:
        raise PipelineError(f"URL không hợp lệ: {exc}") from exc
    job_dir = (Path(work_root) / job_name(url, clock)).resolve()
    for warning in storage_warnings(job_dir):
        say(warning)

    say(
        "Bước 1/3: quét trang (tuân thủ robots.txt, "
        + ("KHÔNG GIỚI HẠN số trang/tệp, chỉ còn trần an toàn lớn" if unlimited else "giới hạn thận trọng")
        + ")…"
    )
    scan_kwargs: dict[str, Any] = dict(max_pages=max_pages, max_depth=max_depth, delay=delay, max_downloads=max_downloads)
    if unlimited:
        scan_kwargs["unlimited"] = True
        if max_discovery_seconds is not None:
            scan_kwargs["max_discovery_seconds"] = max_discovery_seconds
    if probe_common_paths:
        scan_kwargs["probe_common_paths"] = True
    if stop is not None:
        scan_kwargs["stop"] = stop
    if on_progress is not None:
        scan_kwargs["on_progress"] = on_progress
        if decide is None and emit is not None:
            emit.emit("preview", state="skipped", force=True)
    if store_mode is not None:
        try:
            scan_kwargs["store"] = UrlStore(Path(work_root) / STORE_DIR_NAME, url, mode=store_mode, refresh=refresh)
        except ValueError as exc:
            raise PipelineError(f"Chế độ kho dữ liệu không hợp lệ: {exc}") from exc
        say(
            "Kho dữ liệu: "
            + ("làm mới (tải lại cả URL đã có)" if refresh else "URL đã tải trước đó không bị tải lại")
            + ("; chỉ phân tích phần mới tải." if store_mode == "new" else "; phân tích cả dữ liệu đã có.")
        )
    try:
        if decide is not None:
            scan_summary = _scan_with_preview(url, job_dir, scan_kwargs, decide, say, discover, preview, collect)
        else:
            scan_summary = scan(url, job_dir, **scan_kwargs)
    except PipelineCancelled:
        raise
    except FileExistsError as exc:
        raise PipelineError("Thư mục kết quả đã tồn tại; thử lại sau ít giây.") from exc
    except ScanInputError as exc:
        raise PipelineError(f"Tham số không hợp lệ: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - hiển thị loại lỗi, không rò chi tiết
        raise PipelineError(_failure_message("Quét thất bại", exc, job_dir)) from exc
    robots = scan_summary.get("robots") or {}
    if decide is None and robots_note(robots.get("status")):
        say(robots_note(robots.get("status")))
    collected = (scan_summary.get("collection") or {}).get("succeeded", 0)
    if (scan_summary.get("collection") or {}).get("stopped_by_user"):
        say("Đã dừng tải theo yêu cầu; chỉ phân tích các tệp đã tải.")
    limit_skipped = (scan_summary.get("collection") or {}).get("limit_skipped") or 0
    if (scan_summary.get("collection") or {}).get("size_limit_reached"):
        say(
            f"Đã chạm trần dung lượng tải: dừng tải thêm; {limit_skipped} URL còn lại chỉ được quét theo URL/tên tệp "
            "(báo cáo ghi là chưa quét nội dung)."
        )
    say(f"Đã tải {collected} tài nguyên.")

    internal = _is_ip_host(url)
    say("Bước 2/3: phát hiện" + (" (trang dùng địa chỉ IP: chỉ Rule chung)…" if internal else "…"))
    try:
        run = detect(
            job_dir / "collection_results.json",
            base_dir=job_dir,
            storage_dir=job_dir / "collected",
            output_root=job_dir / "detection",
            **({"internal": True} if internal else {"target": url}),
            **({"on_progress": on_progress} if on_progress is not None else {}),
        )
    except Exception as exc:  # noqa: BLE001
        raise PipelineError(_failure_message("Phát hiện thất bại", exc, job_dir)) from exc
    say("Bước 3/3: tạo báo cáo…")
    if emit is not None:
        emit.emit("report", state="start", force=True)
    try:
        scan_info = build_scan_info(
            url,
            scan_summary,
            unlimited=unlimited,
            max_pages=max_pages,
            max_depth=max_depth,
            delay=delay,
            max_downloads=max_downloads,
            robots_accessible_urls=robots_accessible_urls(job_dir),
            store_mode=store_mode,
            refresh=refresh,
            probe_common_paths=probe_common_paths,
            probe_hit_urls=probe_hit_urls(job_dir) if probe_common_paths else None,
        )
        result = report(run.run_dir, job_dir / "report", scan_info=scan_info)
    except Exception as exc:  # noqa: BLE001
        raise PipelineError(_failure_message("Tạo báo cáo thất bại", exc, job_dir)) from exc
    if emit is not None:
        emit.emit("report", state="end", finished=True, force=True)
    blockers = _all_blockers(run.summary.get("run_blockers", ()), scan_info)
    say(f"Xong: {result.stats.get('findings', 0)} phát hiện (chưa xác minh).")
    return PipelineResult(
        job_dir=job_dir,
        run_dir=run.run_dir,
        report_dir=result.out_dir,
        report_html=result.out_dir / "report.html",
        findings_json=result.out_dir / "findings.json",
        stats=dict(result.stats),
        run_fully_scanned=bool(result.run_fully_scanned),
        blockers=blockers,
        scan=scan_summary,
    )


SECOND_PASS_PREFIX = "pass2_"
MAX_FOCUS_LINES = 20


def list_jobs(work_root: Path) -> list[Path]:
    """Các lần quét đã có dữ liệu thu thập (có ``collection_results.json`` và thư mục ``collected``), mới nhất trước."""
    root = Path(work_root)
    if not root.is_dir():
        return []
    jobs = [
        item
        for item in root.iterdir()
        if item.is_dir() and (item / "collection_results.json").is_file() and (item / "collected").is_dir()
    ]
    return sorted(jobs, key=lambda item: item.name, reverse=True)


def parse_focus_lines(text: str) -> list[str]:
    """Tách ô nhập yêu cầu riêng thành các dòng ``loại: giá trị`` (bỏ dòng trống)."""
    return [line.strip() for line in str(text or "").splitlines() if line.strip()]


def _job_target(job_dir: Path) -> str | None:
    """URL đã quét của một lần quét: ưu tiên ``discovery_results.json``, dự phòng báo cáo lần 1."""
    try:
        data = json.loads((job_dir / "discovery_results.json").read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("target_url"), str) and data["target_url"]:
            return str(data["target_url"])
    except (OSError, ValueError):
        pass
    try:
        data = json.loads((job_dir / "report" / "findings.json").read_text(encoding="utf-8"))
        url = ((data.get("scan") or {}).get("config") or {}).get("url")
        return str(url) if isinstance(url, str) and url else None
    except (OSError, ValueError, AttributeError):
        return None


def _all_blockers(engine_blockers: Any, scan_info: dict[str, Any]) -> tuple[str, ...]:
    """P58: mã chặn của engine cộng mã chặn do quét bị cắt giữa chừng (dừng, hết giờ, chạm trần), không trùng lặp."""
    merged = [str(item) for item in engine_blockers or ()]
    for code in scan_blockers(scan_info.get("result")):
        if code not in merged:
            merged.append(code)
    return tuple(merged)


def _previous_scan_info(job_dir: Path, target: str) -> dict[str, Any]:
    try:
        data = json.loads((job_dir / "report" / "findings.json").read_text(encoding="utf-8"))
        scan = data.get("scan")
        if isinstance(scan, dict) and isinstance(scan.get("config"), dict):
            return {"config": dict(scan["config"]), "result": dict(scan.get("result") or {})}
    except (OSError, ValueError, AttributeError):
        pass
    return {"config": {"url": target, "robots_obeyed": True}, "result": {}}


def run_second_pass(
    job_dir: Path,
    focus_lines: Sequence[str],
    *,
    progress: Progress | None = None,
    on_progress: ProgressCallback | None = None,
    clock: Clock = _now,
    use_store: bool = False,
    store_root: Path | None = None,
    detect: Detect = run_detection,
    report: Report = generate_report,
) -> PipelineResult:
    """Lượt 2: tìm thêm theo yêu cầu riêng trên dữ liệu ĐÃ thu thập ở một lần quét cũ, không gửi yêu cầu mạng nào.

    Kết quả nằm trong thư mục mới ``<job_dir>/pass2_<UTC>/`` (``detection/`` và ``report/``); lần quét cũ không bị sửa.
    ``use_store=True`` (P44): dùng bản mới nhất của MỌI URL đã lưu trong kho của trang (từ mọi lần quét), không chỉ lần quét này.
    """
    say: Progress = progress if progress is not None else (lambda _message: None)
    emit = emitter_for(on_progress)
    if emit is not None:
        for stage_name in ("discovery", "preview", "download"):
            emit.emit(stage_name, state="skipped", force=True)
    job = Path(job_dir).resolve()
    lines = [str(line).strip() for line in focus_lines if str(line).strip()]
    if not lines:
        raise PipelineError("Chưa nhập yêu cầu riêng (ví dụ: name: Nguyễn Văn An hoặc extension: .bak).")
    if len(lines) > MAX_FOCUS_LINES:
        raise PipelineError(f"Quá nhiều dòng yêu cầu riêng (tối đa {MAX_FOCUS_LINES}).")
    if not (job / "collection_results.json").is_file() or not (job / "collected").is_dir():
        raise PipelineError("Thư mục đã chọn không có dữ liệu thu thập (cần collection_results.json và collected).")
    target = _job_target(job)
    if not target:
        raise PipelineError("Không xác định được trang đã quét của thư mục này.")
    if _is_ip_host(target):
        raise PipelineError("Trang dùng địa chỉ IP chỉ hỗ trợ Rule chung; không dùng được yêu cầu riêng.")
    stamp = clock().astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    pass_dir = job / f"{SECOND_PASS_PREFIX}{stamp}"
    say(f"Lượt 2: tìm {len(lines)} yêu cầu riêng trên dữ liệu đã thu thập (không tải lại từ web)…")
    try:
        pass_dir.mkdir(parents=True)
    except FileExistsError as exc:
        raise PipelineError("Thư mục lượt 2 đã tồn tại; thử lại sau ít giây.") from exc
    data_dir = job
    if use_store:
        store = UrlStore(Path(store_root) if store_root is not None else job.parent / STORE_DIR_NAME, target, mode="all")
        data_dir = pass_dir / "store_data"
        try:
            count = store.export_job(data_dir)
        except OSError as exc:
            raise PipelineError(f"Không đọc được kho dữ liệu ({type(exc).__name__}).") from exc
        if count == 0:
            raise PipelineError("Kho dữ liệu của trang này chưa có tệp nào.")
        say(f"Dùng toàn bộ kho dữ liệu của trang: {count} URL.")
    try:
        run = detect(
            data_dir / "collection_results.json",
            base_dir=data_dir,
            storage_dir=data_dir / "collected",
            output_root=pass_dir / "detection",
            target=target,
            focus_lines=lines,
            **({"on_progress": on_progress} if on_progress is not None else {}),
        )
    except ValueError as exc:
        raise PipelineError(f"Yêu cầu riêng không hợp lệ: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise PipelineError(_failure_message("Phát hiện thất bại", exc, pass_dir)) from exc
    say("Tạo báo cáo lượt 2…")
    if emit is not None:
        emit.emit("report", state="start", force=True)
    try:
        scan_info = _previous_scan_info(job, target)
        scan_info["second_pass"] = {"focus_lines": lines, "source_job": job.name, "from_store": bool(use_store)}
        result = report(run.run_dir, pass_dir / "report", scan_info=scan_info)
    except Exception as exc:  # noqa: BLE001
        raise PipelineError(_failure_message("Tạo báo cáo thất bại", exc, pass_dir)) from exc
    if emit is not None:
        emit.emit("report", state="end", finished=True, force=True)
    blockers = _all_blockers(run.summary.get("run_blockers", ()), scan_info)
    say(f"Xong lượt 2: {result.stats.get('findings', 0)} phát hiện (chưa xác minh).")
    return PipelineResult(
        job_dir=pass_dir,
        run_dir=run.run_dir,
        report_dir=result.out_dir,
        report_html=result.out_dir / "report.html",
        findings_json=result.out_dir / "findings.json",
        stats=dict(result.stats),
        run_fully_scanned=bool(result.run_fully_scanned),
        blockers=blockers,
        scan=scan_info,
    )


def summarize(result: PipelineResult) -> str:
    """Tóm tắt nhiều dòng, chỉ số đếm (không có giá trị bằng chứng)."""
    stats = result.stats
    tier = stats.get("by_tier")
    if isinstance(tier, dict) and isinstance(stats.get("exposure_by_severity"), dict):
        sev = stats["exposure_by_severity"]
        conf = stats.get("exposure_by_confidence", {})
        head = [
            f"Phát hiện: {stats.get('findings', 0)} (nghi lộ lọt {tier.get('exposure', 0)}, "
            f"thông tin công khai {tier.get('public_info', 0)})",
            f"Nghi lộ lọt theo mức nghiêm trọng: cao {sev.get('high', 0)}, "
            f"trung bình {sev.get('medium', 0)}, thấp {sev.get('low', 0)}",
            f"Nghi lộ lọt theo độ chắc chắn của mẫu: cao {conf.get('high', 0)}, "
            f"trung bình {conf.get('medium', 0)}, thấp {conf.get('low', 0)}",
        ]
    else:
        conf = stats.get("by_confidence", {})
        head = [
            f"Phát hiện: {stats.get('findings', 0)} (cao {conf.get('high', 0)}, "
            f"trung bình {conf.get('medium', 0)}, thấp {conf.get('low', 0)})"
        ]
    lines = [
        *head,
        f"Tài nguyên có phát hiện: {stats.get('resources_with_findings', 0)}",
        "Quét đầy đủ: " + ("có" if result.run_fully_scanned else "KHÔNG (xem lý do bên dưới)"),
    ]
    lines.extend(f"  - {BLOCKER_GLOSS[item] if item.startswith('scan:') and item in BLOCKER_GLOSS else item}" for item in result.blockers)
    lines.append("Mọi phát hiện đều là dấu hiệu tự động, chưa được xác minh; công cụ không xác minh tính nhạy cảm hay xác thực.")
    return "\n".join(lines)
