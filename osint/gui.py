"""P35 – Giao diện Tkinter cục bộ: Quét → Phát hiện → Báo cáo.

    python -m osint.gui

Chạy trên máy người dùng; không mở cổng mạng. Chỉ hiện số đếm và nhận xét chung; giá trị bằng chứng nằm trong báo cáo
đã che một phần (``report.html``) và thư mục kết quả được coi là NHẠY CẢM.
"""

from __future__ import annotations

import queue
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any

from . import site_scan
from .progress import STAGE_LABELS, STAGES, StageTracker
from .pipeline import (
    PipelineCancelled,
    PipelineError,
    PipelineResult,
    format_elapsed,
    list_jobs,
    parse_focus_lines,
    STORE_DIR_NAME,
    run_pipeline,
    run_second_pass,
    summarize,
)

DEFAULT_WORK_ROOT = Path("output") / "gui_runs"
POLL_MS = 150
UNLIMITED_TEXT = "Không giới hạn số trang, độ sâu, số tệp tải (vẫn có trần an toàn lớn; vẫn tuân thủ robots.txt)"
PROBE_TEXT = (
    "Dò thêm đường dẫn nhạy cảm phổ biến không có liên kết (.env, .git, backup…): DÒ CHỦ ĐỘNG, mỗi đường dẫn một yêu cầu; "
    "chỉ bật khi bạn được phép"
)
STORE_TEXT = "Dùng kho dữ liệu: URL đã tải ở các lần quét trước của trang này không bị tải lại"
NOTICE_TEXT = "Chỉ quét trang của bạn hoặc trang bạn được phép quét. Kết quả là dấu hiệu tự động, chưa được xác minh."


class App:
    def __init__(self, root: tk.Tk, work_root: Path = DEFAULT_WORK_ROOT) -> None:
        self.root = root
        self.work_root = work_root
        self.messages: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.result: PipelineResult | None = None
        self.busy = False
        self.stop_event = threading.Event()
        self.started_at: float | None = None
        root.title("OSINT – Phát hiện lộ lọt dữ liệu")
        root.geometry("980x900")
        frame = ttk.Frame(root, padding=12)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="URL trang cần kiểm tra:").grid(row=0, column=0, sticky="w")
        self.url = tk.StringVar()
        ttk.Entry(frame, textvariable=self.url, width=70).grid(row=1, column=0, columnspan=4, sticky="we")

        options = ttk.LabelFrame(frame, text="Giới hạn (thận trọng, tuân thủ robots.txt)", padding=6)
        options.grid(row=2, column=0, columnspan=4, sticky="we", pady=8)
        self.pages = tk.IntVar(value=site_scan.DEFAULT_MAX_PAGES)
        self.depth = tk.IntVar(value=site_scan.DEFAULT_MAX_DEPTH)
        self.delay = tk.DoubleVar(value=site_scan.DEFAULT_DELAY)
        self.downloads = tk.IntVar(value=site_scan.DEFAULT_MAX_DOWNLOADS)
        for column, (label, var, low, high, step) in enumerate(
            (
                ("Số trang", self.pages, 1, 200, 1),
                ("Độ sâu", self.depth, 0, 5, 1),
                ("Giây/yêu cầu", self.delay, 0.5, 10, 0.5),
                ("Số tệp tải", self.downloads, 1, 200, 1),
            )
        ):
            ttk.Label(options, text=label).grid(row=0, column=column, padx=6)
            ttk.Spinbox(options, textvariable=var, from_=low, to=high, increment=step, width=7).grid(
                row=1, column=column, padx=6
            )

        self.spinboxes = [w for w in options.winfo_children() if isinstance(w, ttk.Spinbox)]
        # P57: giới hạn thời gian khám phá (phút) chỉ dùng ở chế độ không giới hạn; 0 = không giới hạn.
        self.discovery_minutes = tk.IntVar(value=0)
        ttk.Label(options, text="Khám phá tối đa (phút, 0 = không giới hạn)").grid(row=0, column=4, padx=6)
        self.minutes_spin = ttk.Spinbox(options, textvariable=self.discovery_minutes, from_=0, to=1440, increment=5, width=7, state="disabled")
        self.minutes_spin.grid(row=1, column=4, padx=6)
        self.unlimited = tk.BooleanVar(value=False)
        self.unlimited_box = ttk.Checkbutton(
            options, text=UNLIMITED_TEXT, variable=self.unlimited, command=self.on_unlimited_toggle
        )
        self.unlimited_box.grid(row=2, column=0, columnspan=4, sticky="w", pady=(6, 0))
        self.probe_paths = tk.BooleanVar(value=False)
        self.probe_box = ttk.Checkbutton(options, text=PROBE_TEXT, variable=self.probe_paths)
        self.probe_box.grid(row=3, column=0, columnspan=4, sticky="w", pady=(2, 0))
        self.use_store = tk.BooleanVar(value=True)
        self.store_mode = tk.StringVar(value="all")
        self.refresh = tk.BooleanVar(value=False)
        self.store_box = ttk.Checkbutton(options, text=STORE_TEXT, variable=self.use_store, command=self.on_store_toggle)
        self.store_box.grid(row=4, column=0, columnspan=4, sticky="w", pady=(6, 0))
        self.store_widgets = [
            ttk.Radiobutton(options, text="Phân tích cả dữ liệu đã có", value="all", variable=self.store_mode),
            ttk.Radiobutton(options, text="Chỉ phân tích phần mới tải", value="new", variable=self.store_mode),
            ttk.Checkbutton(options, text="Làm mới: tải lại cả URL đã có", variable=self.refresh),
        ]
        for column, widget in enumerate(self.store_widgets):
            widget.grid(row=5, column=column, columnspan=2 if column == 2 else 1, sticky="w", padx=(18 if column == 0 else 6, 0))

        ttk.Label(frame, text=NOTICE_TEXT).grid(row=3, column=0, columnspan=4, sticky="w")
        buttons = ttk.Frame(frame)
        buttons.grid(row=4, column=0, columnspan=4, sticky="we", pady=8)

        self.second = ttk.LabelFrame(frame, text="Lượt 2: tìm thêm trên dữ liệu đã thu thập (không tải lại từ web)", padding=6)
        self.second.grid(row=5, column=0, columnspan=4, sticky="we", pady=(0, 8))
        ttk.Label(self.second, text="Lần quét cũ:").grid(row=0, column=0, sticky="w")
        self.job_choice = tk.StringVar()
        self.job_box = ttk.Combobox(self.second, textvariable=self.job_choice, state="readonly", width=58)
        self.job_box.grid(row=0, column=1, sticky="we", padx=6)
        ttk.Button(self.second, text="Làm mới", command=self.refresh_jobs).grid(row=0, column=2)
        ttk.Label(self.second, text="Yêu cầu riêng (mỗi dòng một yêu cầu, ví dụ  name: Nguyễn Văn An  hoặc  extension: .bak):").grid(
            row=1, column=0, columnspan=3, sticky="w", pady=(6, 0)
        )
        self.focus_text = tk.Text(self.second, height=3, width=70)
        self.focus_text.grid(row=2, column=0, columnspan=3, sticky="we")
        self.second_store = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self.second, text="Dùng toàn bộ kho dữ liệu của trang (mọi lần quét), không chỉ lần quét đã chọn", variable=self.second_store
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(6, 0))
        self.second_start = ttk.Button(self.second, text="Tìm thêm (lượt 2)", command=self.on_second_pass)
        self.second_start.grid(row=4, column=0, sticky="w", pady=(6, 0))
        self.second.columnconfigure(1, weight=1)
        self.jobs: list[Path] = []
        self.refresh_jobs()
        self.start = ttk.Button(buttons, text="Quét và phân tích", command=self.on_start)
        self.start.pack(side="left")
        self.stop = ttk.Button(buttons, text="Dừng quét", command=self.on_stop, state="disabled")
        self.stop.pack(side="left", padx=6)
        self.open_report = ttk.Button(buttons, text="Mở báo cáo", command=self.on_open_report, state="disabled")
        self.open_report.pack(side="left")
        self.open_folder = ttk.Button(buttons, text="Mở thư mục kết quả", command=self.on_open_folder, state="disabled")
        self.open_folder.pack(side="left", padx=6)
        self.elapsed = tk.StringVar(value="Thời gian: 00:00")
        ttk.Label(buttons, textvariable=self.elapsed).pack(side="right")

        self.tracker = StageTracker()
        self.build_progress_panel(frame)

        self.log = tk.Text(frame, height=10, state="disabled", wrap="word")
        self.log.grid(row=7, column=0, columnspan=4, sticky="nsew")
        frame.rowconfigure(7, weight=1)
        frame.columnconfigure(3, weight=1)
        root.after(POLL_MS, self.poll)

    def build_progress_panel(self, frame: ttk.Frame) -> None:
        """P55: bảng tiến độ theo từng bước (thanh, số đếm, thời gian, ước tính còn lại)."""
        box = ttk.LabelFrame(frame, text="Tiến độ", padding=6)
        box.grid(row=6, column=0, columnspan=4, sticky="we", pady=(0, 8))
        self.stage_bars: dict[str, ttk.Progressbar] = {}
        self.stage_text: dict[str, tk.StringVar] = {}
        self.stage_time: dict[str, tk.StringVar] = {}
        self.animating: set[str] = set()
        for row, name in enumerate(STAGES):
            ttk.Label(box, text=STAGE_LABELS[name], width=24, anchor="w").grid(row=row, column=0, sticky="w")
            bar = ttk.Progressbar(box, mode="determinate", length=130, maximum=100)
            bar.grid(row=row, column=1, padx=6, pady=1)
            self.stage_bars[name] = bar
            self.stage_text[name] = tk.StringVar(value="chờ")
            ttk.Label(box, textvariable=self.stage_text[name], anchor="w").grid(row=row, column=2, sticky="we")
            self.stage_time[name] = tk.StringVar(value="")
            ttk.Label(box, textvariable=self.stage_time[name], width=22, anchor="e").grid(row=row, column=3, sticky="e")
        self.activity = tk.StringVar(value="")
        self.activity_label = ttk.Label(box, textvariable=self.activity, anchor="w")
        self.activity_label.grid(row=len(STAGES), column=0, columnspan=4, sticky="we", pady=(4, 0))
        box.columnconfigure(2, weight=1)

    def render_progress(self) -> None:
        """Cập nhật bảng tiến độ từ ``self.tracker`` (gọi trên luồng giao diện)."""
        now = time.monotonic()
        for name in STAGES:
            view = self.tracker.view(name, now)
            bar = self.stage_bars[name]
            if view.state == "running" and view.fraction is None:
                if name not in self.animating:
                    bar.configure(mode="indeterminate")
                    bar.start(40)
                    self.animating.add(name)
            else:
                if name in self.animating:
                    bar.stop()
                    self.animating.discard(name)
                bar.configure(mode="determinate")
                bar["value"] = (view.fraction or 0.0) * 100
            self.stage_text[name].set(view.detail)
            self.stage_time[name].set(view.elapsed + (f" · {view.eta}" if view.eta else ""))
        active = self.tracker.active_stage()
        if active is None:
            self.activity.set("")
            return
        view = self.tracker.view(active, now)
        url = self.tracker.stages[active].fields.get("url")
        line = f"Hoạt động gần nhất: {int(view.idle_seconds)} giây trước"
        if isinstance(url, str) and url:
            line += " · " + (url if len(url) <= 70 else url[:67] + "…")
        self.activity.set(view.warning or line)

    def reset_progress(self) -> None:
        self.tracker.reset()
        self.render_progress()

    def write(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def on_unlimited_toggle(self) -> None:
        """Bật/tắt chế độ không giới hạn: khoá các ô giới hạn (trừ giây/yêu cầu)."""
        on = bool(self.unlimited.get())
        for index, spin in enumerate(self.spinboxes):
            spin.configure(state="disabled" if on and index != 2 else "normal")
        self.minutes_spin.configure(state="normal" if on else "disabled")

    def on_store_toggle(self) -> None:
        """Bật/tắt các lựa chọn của kho dữ liệu."""
        state = "normal" if self.use_store.get() else "disabled"
        for widget in self.store_widgets:
            widget.configure(state=state)

    def on_start(self) -> None:
        if self.busy:
            return
        unlimited = bool(self.unlimited.get())
        try:
            url = self.url.get().strip()
            site_scan.parse_site(url)
            args: dict[str, Any] = dict(
                max_pages=int(self.pages.get()),
                max_depth=int(self.depth.get()),
                delay=float(self.delay.get()),
                max_downloads=int(self.downloads.get()),
            )
            if unlimited:
                args["unlimited"] = True
                minutes = int(self.discovery_minutes.get())
                if minutes < 0:
                    raise ValueError("Thời gian khám phá tối đa không được âm")
                if minutes > 0:
                    args["max_discovery_seconds"] = float(minutes * 60)
            if self.probe_paths.get():
                args["probe_common_paths"] = True
            if self.use_store.get():
                args["store_mode"] = self.store_mode.get()
                args["refresh"] = bool(self.refresh.get())
        except (site_scan.ScanInputError, tk.TclError, ValueError) as exc:
            messagebox.showerror("Tham số không hợp lệ", str(exc))
            return
        if unlimited and not messagebox.askyesno(
            "Quét không giới hạn",
            "Bước khám phá có thể gửi rất nhiều yêu cầu và chạy lâu; bấm “Dừng quét” bất cứ lúc nào để dừng và chỉ dùng phần đã khám phá. "
            "Sau khám phá, công cụ sẽ DỪNG và hiện số URL, số tệp, dung lượng ước tính để bạn chọn phạm vi tải. "
            "Chỉ tiếp tục nếu đây là trang của bạn hoặc bạn được phép quét. Tiếp tục?",
        ):
            return
        if args.get("probe_common_paths") and not messagebox.askyesno(
            "Dò đường dẫn phổ biến",
            "Công cụ sẽ gửi thêm khoảng 80–100 yêu cầu tới các đường dẫn cố định (như /.env, /.git/config, /backup.zip) "
            "KHÔNG được trang nào nhắc tới. Đây là dò chủ động, không còn là chỉ đọc các URL công khai được liên kết; "
            "máy chủ có thể coi là dò quét và chặn địa chỉ IP của bạn. Công cụ tự dừng nếu gặp mã 429 hoặc nhiều lần từ chối liên tiếp. "
            "Chỉ tiếp tục nếu đây là trang của bạn hoặc bạn được phép kiểm tra. Tiếp tục?",
        ):
            return
        self.decision: dict[str, Any] | None = None
        self.decision_event = threading.Event()
        self.stop_event.clear()
        args["stop"] = self.stop_event
        if unlimited:
            args["decide"] = self.ask_scope
        self.busy = True
        self.result = None
        self.started_at = time.monotonic()
        self.elapsed.set("Thời gian: 00:00")
        self.start.configure(state="disabled")
        self.second_start.configure(state="disabled")
        self.stop.configure(state="normal")
        self.open_report.configure(state="disabled")
        self.open_folder.configure(state="disabled")
        self.write(f"Bắt đầu: {url}")
        self.reset_progress()
        threading.Thread(target=self.work, args=(url, args), daemon=True).start()

    def refresh_jobs(self) -> None:
        """Nạp danh sách lần quét cũ (có dữ liệu thu thập) vào ô chọn."""
        self.jobs = list_jobs(self.work_root)
        self.job_box.configure(values=[job.name for job in self.jobs])
        if self.jobs and self.job_choice.get() not in [job.name for job in self.jobs]:
            self.job_choice.set(self.jobs[0].name)
        elif not self.jobs:
            self.job_choice.set("")

    def on_second_pass(self) -> None:
        if self.busy:
            return
        name = self.job_choice.get()
        job = next((item for item in self.jobs if item.name == name), None)
        if job is None:
            messagebox.showerror("Lượt 2", "Chưa có lần quét cũ nào để tìm thêm. Hãy quét một trang trước.")
            return
        lines = parse_focus_lines(self.focus_text.get("1.0", "end"))
        if not lines:
            messagebox.showerror("Lượt 2", "Nhập ít nhất một yêu cầu riêng, ví dụ: name: Nguyễn Văn An hoặc extension: .bak")
            return
        self.busy = True
        self.result = None
        self.started_at = time.monotonic()
        self.elapsed.set("Thời gian: 00:00")
        self.start.configure(state="disabled")
        self.second_start.configure(state="disabled")
        self.stop.configure(state="disabled")
        self.open_report.configure(state="disabled")
        self.open_folder.configure(state="disabled")
        self.write(f"Lượt 2 trên: {job.name}")
        self.reset_progress()
        threading.Thread(target=self.work_second, args=(job, lines, bool(self.second_store.get())), daemon=True).start()

    def work_second(self, job: Path, lines: list[str], use_store: bool = False) -> None:
        try:
            result = run_second_pass(
                job,
                lines,
                progress=lambda m: self.messages.put(("log", m)),
                on_progress=lambda e: self.messages.put(("progress", e)),
                use_store=use_store,
                store_root=self.work_root / STORE_DIR_NAME,
            )
        except PipelineError as exc:
            self.messages.put(("error", str(exc)))
        except Exception as exc:  # noqa: BLE001
            self.messages.put(("error", f"Lỗi không mong đợi ({type(exc).__name__})."))
        else:
            self.messages.put(("done", result))

    def on_stop(self) -> None:
        """Dừng bước đang chạy (khám phá, ước lượng hoặc tải) và chuyển sang bước tiếp với phần đã có."""
        if not self.busy:
            return
        self.stop_event.set()
        self.stop.configure(state="disabled")
        self.write("Đã yêu cầu dừng; công cụ xong yêu cầu đang chạy rồi chuyển sang bước tiếp với phần đã có…")

    def tick(self) -> None:
        if self.busy and self.started_at is not None:
            self.elapsed.set("Thời gian: " + format_elapsed(time.monotonic() - self.started_at))

    def ask_scope(self, preview: dict[str, Any]) -> dict[str, Any] | None:
        """Chạy trong luồng làm việc: gửi bản xem trước lên giao diện rồi chờ người dùng chọn phạm vi (None = huỷ)."""
        self.decision = None
        self.decision_event.clear()
        self.messages.put(("preview", preview))
        self.decision_event.wait()
        return self.decision

    def show_preview(self, preview: dict[str, Any]) -> None:
        """Hộp thoại chọn phạm vi tải sau bước khám phá (chạy trên luồng giao diện)."""
        top = tk.Toplevel(self.root)
        top.title("Chọn phạm vi tải")
        top.transient(self.root)
        body = ttk.Frame(top, padding=12)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text=site_scan.format_preview(preview), justify="left", wraplength=700).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(body, text="Loại cần tải:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        kinds = sorted((preview.get("by_type") or {}).keys())
        type_vars = {kind: tk.BooleanVar(value=True) for kind in kinds}
        for index, kind in enumerate(kinds):
            ttk.Checkbutton(body, text=kind, variable=type_vars[kind]).grid(row=2 + index // 4, column=index % 4, sticky="w")
        row = 3 + len(kinds) // 4
        max_files = tk.IntVar(value=0)
        # P61: dung lượng chưa ước lượng được thì đề xuất sẵn trần 1.000 MB (người dùng đặt 0 để bỏ giới hạn).
        max_mb = tk.DoubleVar(value=1000.0 if preview.get("unknown_size") else 0.0)
        ttk.Label(body, text="Số tệp tối đa (0 = không giới hạn):").grid(row=row, column=0, sticky="w", pady=(8, 0))
        ttk.Spinbox(body, textvariable=max_files, from_=0, to=site_scan.UNLIMITED_MAX_DOWNLOADS, width=8).grid(row=row, column=1)
        ttk.Label(body, text="Tổng dung lượng tối đa, MB (0 = không giới hạn):").grid(row=row + 1, column=0, sticky="w")
        ttk.Spinbox(body, textvariable=max_mb, from_=0, to=2000, increment=10, width=8).grid(row=row + 1, column=1)
        if preview.get("unknown_size"):
            ttk.Label(body, text="Dung lượng chưa ước lượng được nên đề xuất sẵn trần 1.000 MB; đặt 0 để bỏ giới hạn.", wraplength=700).grid(
                row=row + 2, column=0, columnspan=3, sticky="w", pady=(2, 0)
            )
            row += 1

        def finish(decision: dict[str, Any] | None) -> None:
            self.decision = decision
            if decision is not None and self.busy:
                self.stop.configure(state="normal")  # cho phép dừng khi đang tải
            self.decision_event.set()
            top.destroy()

        def on_ok() -> None:
            try:
                chosen = [kind for kind, var in type_vars.items() if var.get()]
                decision = site_scan.make_decision(
                    preview, types=chosen, max_files=int(max_files.get()) or None, max_mb=float(max_mb.get()) or None
                )
            except (ValueError, tk.TclError) as exc:
                messagebox.showerror("Phạm vi không hợp lệ", str(exc), parent=top)
                return
            finish(decision)

        buttons = ttk.Frame(body)
        buttons.grid(row=row + 2, column=0, columnspan=3, sticky="e", pady=(10, 0))
        ttk.Button(buttons, text="Tải theo lựa chọn", command=on_ok).pack(side="left", padx=4)
        ttk.Button(buttons, text="Huỷ", command=lambda: finish(None)).pack(side="left")
        top.protocol("WM_DELETE_WINDOW", lambda: finish(None))

    def work(self, url: str, args: dict[str, Any]) -> None:
        try:
            result = run_pipeline(
                url,
                self.work_root,
                progress=lambda m: self.messages.put(("log", m)),
                on_progress=lambda e: self.messages.put(("progress", e)),
                **args,
            )
        except PipelineCancelled as exc:
            self.messages.put(("cancelled", str(exc)))
        except PipelineError as exc:
            self.messages.put(("error", str(exc)))
        except Exception as exc:  # noqa: BLE001
            self.messages.put(("error", f"Lỗi không mong đợi ({type(exc).__name__})."))
        else:
            self.messages.put(("done", result))

    def poll(self) -> None:
        try:
            while True:
                kind, payload = self.messages.get_nowait()
                if kind == "progress":
                    self.tracker.update(payload)
                elif kind == "log":
                    self.write(payload)
                    if str(payload).startswith("Bước 2/3"):
                        self.stop.configure(state="disabled")  # đã qua bước quét
                    elif self.busy and str(payload).startswith("Đang ước lượng"):
                        self.stop.configure(state="normal")  # cho dừng ước lượng, kể cả khi đã dừng khám phá trước đó
                elif kind == "preview":
                    self.stop.configure(state="disabled")
                    self.show_preview(payload)
                elif kind == "cancelled":
                    self.write(payload)
                    self.finish()
                elif kind == "error":
                    self.write("LỖI: " + payload)
                    self.finish()
                elif kind == "done":
                    self.result = payload
                    self.write(summarize(payload))
                    self.finish()
                    self.open_report.configure(state="normal")
                    self.open_folder.configure(state="normal")
        except queue.Empty:
            pass
        self.tick()
        self.render_progress()
        self.root.after(POLL_MS, self.poll)

    def finish(self) -> None:
        self.tracker.close()
        self.tick()
        self.busy = False
        self.stop.configure(state="disabled")
        self.start.configure(state="normal")
        self.second_start.configure(state="normal")
        self.refresh_jobs()

    def on_open_report(self) -> None:
        if self.result is not None:
            webbrowser.open(self.result.report_html.as_uri())

    def on_open_folder(self) -> None:
        if self.result is not None:
            webbrowser.open(self.result.job_dir.as_uri())


def main() -> int:
    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
