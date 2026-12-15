"""P55 – Tiến độ theo từng bước.

Các bước (Khám phá, Ước lượng, Tải, Xử lý, Phát hiện, Báo cáo) gửi *sự kiện tiến độ* có cấu trúc (từ điển nhỏ, chỉ có số
đếm và một URL công khai; không có giá trị bằng chứng). ``StageTracker`` gộp các sự kiện đó thành trạng thái hiển thị
(thanh tiến độ, số đếm, thời gian, ước tính còn lại, thời gian im lặng) cho giao diện; không phụ thuộc Tkinter nên kiểm thử được.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Optional

ProgressCallback = Callable[[dict[str, Any]], None]

STAGES = ("discovery", "preview", "download", "process", "detect", "report")
STAGE_LABELS = {
    "discovery": "1. Khám phá URL",
    "preview": "2. Ước lượng dung lượng",
    "download": "3. Tải về",
    "process": "4. Trích xuất nội dung",
    "detect": "5. Phát hiện",
    "report": "6. Tạo báo cáo",
}
# Bước nào không biết trước tổng số thì thanh chạy không xác định (chỉ có số đếm đang tăng).
INDETERMINATE_STAGES = frozenset({"discovery", "report"})

IDLE_WARNING_SECONDS = 30.0
MIN_ETA_ITEMS = 5
MIN_ETA_SECONDS = 5.0
EMIT_INTERVAL = 0.25


class ProgressEmitter:
    """Gửi sự kiện tới ``callback``, giới hạn tần suất theo từng bước (trừ khi ``force``); lỗi của giao diện không làm hỏng quét."""

    def __init__(
        self,
        callback: ProgressCallback,
        *,
        min_interval: float = EMIT_INTERVAL,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.callback = callback
        self.min_interval = min_interval
        self.clock = clock
        self._last: dict[str, float] = {}

    def emit(self, stage: str, *, force: bool = False, **fields: Any) -> None:
        now = self.clock()
        last = self._last.get(stage)
        if not force and last is not None and now - last < self.min_interval:
            return
        self._last[stage] = now
        try:
            self.callback({"stage": stage, "time": now, **fields})
        except Exception:  # noqa: BLE001 - giao diện lỗi không được làm dừng quét
            pass


def emitter_for(callback: Optional[ProgressCallback]) -> Optional[ProgressEmitter]:
    return ProgressEmitter(callback) if callback is not None else None


def format_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    return f"{hours}:{minutes:02d}:{secs:02d}" if hours else f"{minutes:02d}:{secs:02d}"


def _mb(value: Any) -> str:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return "0 B"
    if number < 1_000:
        return f"{number} B"
    if number < 1_000_000:
        return f"{number / 1_000:.1f} KB"
    return f"{number / 1_000_000:.1f} MB"


def _error_kinds_text(kinds: Any, last: Any) -> str:
    """P57: tóm tắt loại lỗi (tối đa 3 nhóm nhiều nhất) và lỗi gần nhất, ví dụ `(2× HTTP 404, 1× hết thời gian chờ)`."""
    if not isinstance(kinds, dict) or not kinds:
        return ""
    ranked = sorted(((str(k), v) for k, v in kinds.items() if isinstance(v, int) and v > 0), key=lambda kv: -kv[1])[:3]
    if not ranked:
        return ""
    text = " (" + ", ".join(f"{n}× {k}" for k, n in ranked) + ")"
    if isinstance(last, str) and last:
        text += f" · gần nhất: {last}"
    return text


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


@dataclass(frozen=True)
class StageView:
    stage: str
    label: str
    state: str  # waiting | running | done | skipped
    fraction: Optional[float]  # None = không xác định
    detail: str
    elapsed: str
    eta: str
    idle_seconds: float
    warning: str


@dataclass
class _Stage:
    state: str = "waiting"
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    last_event_at: Optional[float] = None
    fields: dict[str, Any] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        self.fields = {}


class StageTracker:
    """Gộp sự kiện tiến độ thành trạng thái từng bước."""

    def __init__(self) -> None:
        self.stages: dict[str, _Stage] = {name: _Stage() for name in STAGES}

    def reset(self) -> None:
        self.stages = {name: _Stage() for name in STAGES}

    def update(self, event: dict[str, Any]) -> None:
        name = event.get("stage")
        stage = self.stages.get(name) if isinstance(name, str) else None
        if stage is None:
            return
        now = event.get("time") if isinstance(event.get("time"), (int, float)) else time.monotonic()
        state = event.get("state")
        if state == "skipped":
            stage.state = "skipped"
            return
        if stage.started_at is None:
            stage.started_at = now
        stage.last_event_at = now
        stage.fields.update({k: v for k, v in event.items() if k not in {"stage", "time", "state"}})
        if state == "end":
            stage.state = "done"
            stage.finished_at = now
        elif stage.state != "done":
            stage.state = "running"

    def close(self) -> None:
        """Kết thúc phiên (xong, lỗi hoặc huỷ): bước còn đang chạy chuyển thành ``stopped`` để thanh không chạy mãi."""
        for stage in self.stages.values():
            if stage.state == "running":
                stage.state = "stopped"
                stage.finished_at = stage.last_event_at

    def active_stage(self) -> Optional[str]:
        for name in STAGES:
            if self.stages[name].state == "running":
                return name
        return None

    def view(self, name: str, now: Optional[float] = None) -> StageView:
        now = time.monotonic() if now is None else now
        stage = self.stages[name]
        fields = stage.fields
        label = STAGE_LABELS[name]
        if stage.state == "waiting":
            return StageView(name, label, "waiting", 0.0, "chờ", "", "", 0.0, "")
        if stage.state == "skipped":
            return StageView(name, label, "skipped", 0.0, "bỏ qua ở chế độ này", "", "", 0.0, "")
        end = stage.finished_at if stage.state in {"done", "stopped"} and stage.finished_at is not None else now
        elapsed_seconds = max(0.0, end - (stage.started_at if stage.started_at is not None else end))
        done, total = _int(fields.get("done")), _int(fields.get("total"))
        errors = _int(fields.get("errors"))
        detail = self._detail(name, fields, done, total, errors)
        if stage.state == "done":
            return StageView(name, label, "done", 1.0, detail, format_duration(elapsed_seconds), "", 0.0, "")
        if stage.state == "stopped":
            partial = min(1.0, done / total) if name not in INDETERMINATE_STAGES and total > 0 else 0.0
            return StageView(name, label, "stopped", partial, detail + " (đã dừng)", format_duration(elapsed_seconds), "", 0.0, "")
        fraction: Optional[float] = None
        if name not in INDETERMINATE_STAGES and total > 0:
            fraction = min(1.0, done / total)
        eta = ""
        if fraction is not None and done >= MIN_ETA_ITEMS and elapsed_seconds >= MIN_ETA_SECONDS and done < total:
            eta = "còn khoảng " + format_duration(elapsed_seconds / done * (total - done))
        idle = max(0.0, now - stage.last_event_at) if stage.last_event_at is not None else 0.0
        warning = ""
        if idle >= IDLE_WARNING_SECONDS:
            warning = f"Không có hoạt động {int(idle)} giây: máy chủ phản hồi chậm hoặc mất kết nối."
        return StageView(name, label, "running", fraction, detail, format_duration(elapsed_seconds), eta, idle, warning)

    @staticmethod
    def _detail(name: str, fields: dict[str, Any], done: int, total: int, errors: int) -> str:
        err = f" · {errors} lỗi" if errors else ""
        if name == "discovery":
            queued = _int(fields.get("queued"))
            return (
                f"{_int(fields.get('pages'))} trang đã đọc · {_int(fields.get('found'))} URL tìm thấy"
                + (f" · {queued} đang chờ" if queued else "")
                + err
                + _error_kinds_text(fields.get("error_kinds"), fields.get("last_error"))
            )
        if name == "preview":
            probes = _int(fields.get("probes"))
            return f"{done}/{total} URL · {probes} yêu cầu thăm dò{err}" + _error_kinds_text(fields.get("error_kinds"), None)
        if name == "download":
            reused = _int(fields.get("reused"))
            return (
                f"{done}/{total} tệp · {_mb(fields.get('bytes'))}"
                + (f" · {reused} lấy từ kho" if reused else "")
                + (" · đã chạm trần dung lượng" if fields.get("limit_reached") else "")
                + err
            )
        if name in {"process", "detect"}:
            return f"{done}/{total} tài nguyên{err}"
        return "đang tạo báo cáo" if not fields.get("finished") else "xong"
