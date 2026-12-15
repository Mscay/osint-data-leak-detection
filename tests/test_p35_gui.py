"""P35 – osint.gui: kiểm tra cú pháp luôn chạy; cửa sổ thật chỉ khi máy có Tkinter và màn hình."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest

GUI = Path(__file__).resolve().parents[1] / "osint" / "gui.py"


@pytest.fixture(scope="module")
def tk_root() -> Any:
    """Một cửa sổ Tk dùng chung cho cả module: tạo/huỷ nhiều cửa sổ Tk trong một tiến trình không ổn định trên Windows."""
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    root.withdraw()
    yield root
    root.destroy()


def test_gui_source_parses_and_has_entry_point() -> None:
    tree = ast.parse(GUI.read_text(encoding="utf-8"))
    names = {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    assert {"App", "main"} <= names


class _FakeThread:
    started: list[Any] = []

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        _FakeThread.started.append(kwargs.get("args"))

    def start(self) -> None:
        pass


def _make_app(gui: Any, root: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    _FakeThread.started = []
    monkeypatch.setattr(gui.threading, "Thread", _FakeThread)
    app = gui.App(root, tmp_path)
    app.url.set("https://www.example.gov.vn/vi")
    return app


def test_gui_starts_without_confirmation_checkboxes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tk_root: Any) -> None:
    from osint import gui

    root = tk_root
    try:
        app = _make_app(gui, root, tmp_path, monkeypatch)
        assert not hasattr(app, "consent") and not hasattr(app, "unlimited_own")
        app.on_start()
        assert app.busy and len(_FakeThread.started) == 1
        args = _FakeThread.started[0][1]
        assert args["stop"] is app.stop_event and "unlimited" not in args and "decide" not in args
        assert str(app.start.cget("state")) == "disabled" and str(app.stop.cget("state")) == "normal"
    finally:
        for child in root.winfo_children():
            child.destroy()


def test_gui_unlimited_mode_asks_for_confirmation_dialog(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tk_root: Any) -> None:
    from osint import gui

    root = tk_root
    answers = [False, True]
    asked: list[Any] = []
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *a, **k: (asked.append(a), answers.pop(0))[1])
    try:
        app = _make_app(gui, root, tmp_path, monkeypatch)
        app.unlimited.set(True)
        app.on_unlimited_toggle()
        assert str(app.spinboxes[0].cget("state")) == "disabled" and str(app.spinboxes[2].cget("state")) == "normal"
        app.on_start()  # người dùng chọn Không
        assert asked and not _FakeThread.started and not app.busy
        assert "Dừng quét" in asked[0][1]
        app.on_start()  # người dùng chọn Có
        assert app.busy and _FakeThread.started[0][1]["unlimited"] is True
        assert _FakeThread.started[0][1]["decide"] == app.ask_scope and _FakeThread.started[0][1]["stop"] is app.stop_event
        app.busy = False
        app.unlimited.set(False)
        app.on_unlimited_toggle()
        assert str(app.spinboxes[0].cget("state")) == "normal"
    finally:
        for child in root.winfo_children():
            child.destroy()


def test_gui_stop_button_and_elapsed_timer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tk_root: Any) -> None:
    from osint import gui

    root = tk_root
    try:
        app = _make_app(gui, root, tmp_path, monkeypatch)
        assert str(app.stop.cget("state")) == "disabled"
        app.on_stop()  # chưa chạy: không làm gì
        assert not app.stop_event.is_set()
        app.on_start()
        assert not app.stop_event.is_set() and app.elapsed.get() == "Thời gian: 00:00"
        app.started_at -= 75  # giả lập đã chạy 75 giây
        app.tick()
        assert app.elapsed.get() == "Thời gian: 01:15"
        app.on_stop()
        assert app.stop_event.is_set() and str(app.stop.cget("state")) == "disabled"
        app.messages.put(("log", "Bước 2/3: phát hiện…"))
        app.finish()
        assert not app.busy and str(app.stop.cget("state")) == "disabled" and str(app.start.cget("state")) == "normal"
        app.on_start()  # lần chạy mới: cờ dừng được xoá
        assert not app.stop_event.is_set() and str(app.stop.cget("state")) == "normal"
        # P50: sau khi dừng khám phá, nút Dừng phải mở lại ở bước ước lượng để dừng được bước này
        app.on_stop()
        assert str(app.stop.cget("state")) == "disabled"
        app.stop_event.clear()  # pipeline xoá cờ sau khám phá
        app.messages.put(("log", "Đang ước lượng dung lượng (chỉ đọc phần đầu phản hồi, không tải nội dung)…"))
        app.poll()
        assert str(app.stop.cget("state")) == "normal"
        app.on_stop()
        assert app.stop_event.is_set()
    finally:
        for child in root.winfo_children():
            child.destroy()


def test_gui_scope_decision_handshake() -> None:
    pytest.importorskip("tkinter")
    import queue
    import threading

    from osint import gui

    app = gui.App.__new__(gui.App)  # chỉ cần hàng đợi và sự kiện; không dựng cửa sổ Tk
    app.messages = queue.Queue()
    app.decision = None
    app.decision_event = threading.Event()
    out: list[Any] = []
    worker = threading.Thread(target=lambda: out.append(app.ask_scope({"items": []})))
    worker.start()
    kind, payload = app.messages.get(timeout=5)
    assert kind == "preview" and payload == {"items": []}
    app.decision = {"only_urls": ["u"], "max_downloads": 1, "max_total_bytes": 1}
    app.decision_event.set()
    worker.join(timeout=5)
    assert out == [{"only_urls": ["u"], "max_downloads": 1, "max_total_bytes": 1}]
    # huỷ: quyết định None
    worker = threading.Thread(target=lambda: out.append(app.ask_scope({"items": []})))
    worker.start()
    app.messages.get(timeout=5)
    app.decision_event.set()
    worker.join(timeout=5)
    assert out[-1] is None


def test_gui_second_pass_lists_jobs_and_validates_input(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tk_root: Any) -> None:
    from osint import gui

    root = tk_root
    errors: list[Any] = []
    monkeypatch.setattr(gui.messagebox, "showerror", lambda *a, **k: errors.append(a))
    job = tmp_path / "site_20261120T000000Z"
    (job / "collected").mkdir(parents=True)
    (job / "collection_results.json").write_text("{}", encoding="utf-8")
    try:
        app = _make_app(gui, root, tmp_path / "none", monkeypatch)
        app.on_second_pass()  # chưa có lần quét cũ
        assert errors and not app.busy
        app.work_root = tmp_path
        app.refresh_jobs()
        assert app.job_choice.get() == job.name and list(app.job_box.cget("values")) == [job.name]
        errors.clear()
        app.on_second_pass()  # chưa nhập yêu cầu riêng
        assert errors and not app.busy and not _FakeThread.started
        app.focus_text.insert("1.0", "name: Nguyễn Văn An\n\nextension: .bak\n")
        app.on_second_pass()
        assert app.busy and _FakeThread.started[0] == (job, ["name: Nguyễn Văn An", "extension: .bak"], False)
        assert str(app.start.cget("state")) == "disabled" and str(app.second_start.cget("state")) == "disabled"
        app.finish()
        assert str(app.start.cget("state")) == "normal" and str(app.second_start.cget("state")) == "normal"
    finally:
        for child in root.winfo_children():
            child.destroy()


def test_gui_store_options_are_passed_to_pipeline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tk_root: Any) -> None:
    from osint import gui

    root = tk_root
    try:
        app = _make_app(gui, root, tmp_path, monkeypatch)
        assert app.use_store.get() and app.store_mode.get() == "all" and not app.refresh.get()
        app.on_start()
        args = _FakeThread.started[0][1]
        assert args["store_mode"] == "all" and args["refresh"] is False
        app.busy = False
        app.store_mode.set("new")
        app.refresh.set(True)
        app.on_start()
        assert _FakeThread.started[1][1]["store_mode"] == "new" and _FakeThread.started[1][1]["refresh"] is True
        app.busy = False
        app.use_store.set(False)
        app.on_store_toggle()
        assert all(str(w.cget("state")) == "disabled" for w in app.store_widgets)
        app.on_start()
        assert "store_mode" not in _FakeThread.started[2][1] and "refresh" not in _FakeThread.started[2][1]
        app.busy = False
        app.second_store.set(True)
    finally:
        for child in root.winfo_children():
            child.destroy()


def test_gui_renders_progress_panel_and_closes_animation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tk_root: Any) -> None:
    """P55: bảng tiến độ nhận sự kiện qua hàng đợi, hiện số đếm, và dừng thanh chạy khi kết thúc/lỗi."""
    import time

    from osint import gui

    root = tk_root
    try:
        app = _make_app(gui, root, tmp_path, monkeypatch)
        now = time.monotonic()
        app.messages.put(("progress", {"stage": "discovery", "time": now, "state": "start", "pages": 3, "found": 40}))
        app.messages.put(("progress", {"stage": "preview", "time": now, "state": "start", "done": 5, "total": 10, "probes": 5}))
        app.busy = True
        app.poll()
        assert "3 trang đã đọc" in app.stage_text["discovery"].get() and "40 URL" in app.stage_text["discovery"].get()
        assert "discovery" in app.animating  # khám phá chưa biết tổng: thanh không xác định
        assert "5/10" in app.stage_text["preview"].get() and float(app.stage_bars["preview"]["value"]) == 50.0
        assert app.activity.get().startswith("Hoạt động gần nhất")
        app.finish()  # lỗi hoặc huỷ: thanh ngừng chạy, bước dang dở được đánh dấu
        app.render_progress()
        assert "discovery" not in app.animating and "đã dừng" in app.stage_text["discovery"].get()
    finally:
        for child in root.winfo_children():
            child.destroy()
