"""P30b – Detection Runner: nối dữ liệu đã tải → Processing → Detection Engine (P30) → file kết quả.

Một lần chạy tạo thư mục mới ``<output_root>/detection/<run_id>/`` (create-only, không ghi đè):

    run.json               thông tin lần chạy (chế độ, target, Rule + phiên bản, SHA file đầu vào, giờ)
    summary.json           tổng hợp của Engine + phần của runner (đếm bản ghi Collection, xử lý, ghi file)
    outcomes/NNNNN_<resource_id>.json   ``ResourceOutcome.to_dict()`` của từng tài nguyên
    processing/            kết quả ``process_batch`` (``resources/``, ``runs/``) của riêng lần chạy này

Tệp Collection đã bỏ qua (``skipped``) vẫn được quét theo URL/tên tệp (P30c, ``url_only.py``), đánh dấu ``scan_kind=url_only``.

Hai chế độ chọn Rule:
- ``target``: ``DetectionEngine.from_target`` (Rule chung + Rule sinh theo domain, có thể kèm ``focus_lines``).
- ``internal``: chỉ Rule chung đang bật (cho web nội bộ chạy bằng địa chỉ IP, vì P22 từ chối IP).

Mọi file kết quả coi là NHẠY CẢM (bằng chứng chỉ che một phần); ``processing/resources`` chứa toàn văn.
Runner không in giá trị khớp. Không dùng mạng. Không sửa Collection/Processing/P25–P30.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence, cast

from ..processing.models import ProcessedResource
from ..progress import emitter_for
from .detection_engine import ResourceOutcome
from .detection_result import redact_url
from .rule_loader import load_rule_sets
from .builtin_validators import default_registry
from .url_only import UrlOnlyEngine, build_url_only_input, is_url_only_candidate

SCHEMA_VERSION = "1.0"
MODE_TARGET = "target"
MODE_INTERNAL = "internal"
_COMMON_ORIGIN = "common"
_PROCESSING_SUCCESS = "success"
_SAFE_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")

Clock = Callable[[], datetime]
IdFactory = Callable[[], str]


@dataclass(frozen=True)
class RunReport:
    """Kết quả một lần chạy: nơi lưu và nội dung ``summary.json``."""

    run_id: str
    run_dir: Path
    summary: dict[str, Any]

    @property
    def run_fully_scanned(self) -> bool:
        return bool(self.summary["run_fully_scanned"])


# ------------------------------------------------------------------ ghi file create-only


def write_new_json(path: Path, payload: Any) -> None:
    """Ghi JSON, không bao giờ ghi đè. Ưu tiên file tạm + hard link; không hard link được thì tạo độc quyền."""
    text = json.dumps(payload, ensure_ascii=False, allow_nan=False, indent=2)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent, prefix=".detection-", suffix=".tmp", delete=False
        ) as handle:
            temporary = handle.name
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            raise
        except OSError:
            # Hệ thống tệp không hỗ trợ hard link (ví dụ một số ổ đồng bộ): tạo độc quyền, vẫn không ghi đè.
            with open(path, "x", encoding="utf-8", newline="\n") as target:
                target.write(text)
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


# ------------------------------------------------------------------ mặc định gắn với Processing thật


def _default_load(storage_dir: Path, base_dir: Path, collection_path: Path) -> Any:
    from ..input_adapter import CollectionInputAdapter

    return CollectionInputAdapter(storage_dir, base_dir).load(collection_path)


def _default_make_input(adapted_resource: Any, discovery_input: str | None) -> Any:
    from ..processing.models import CollectionInput

    return CollectionInput.from_adapter_resource(adapted_resource, discovery_input=discovery_input)


def _default_process(
    inputs: list[Any], *, storage_dir: Path, output_dir: Path, base_dir: Path,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
) -> Any:
    from ..processing.orchestrator import process_batch

    return process_batch(inputs, storage_dir=storage_dir, output_dir=output_dir, base_dir=base_dir, on_progress=on_progress)


def _default_clock() -> datetime:
    return datetime.now(timezone.utc)


def _default_id() -> str:
    return str(uuid.uuid4())


# ------------------------------------------------------------------ chọn Rule


def select_common_rules(root: str | Path | None = None) -> tuple[list[Any], int]:
    """Rule chung đang bật và số Rule chung đang tắt (không phụ thuộc target)."""
    loaded = load_rule_sets(root)
    rules: list[Any] = []
    disabled = 0
    for rule_set in loaded.rule_sets:
        for rule in rule_set.rules:
            if rule.origin != _COMMON_ORIGIN:
                continue
            if rule.enabled:
                rules.append(rule)
            else:
                disabled += 1
    if not rules:
        raise ValueError("no common rules are enabled")
    return rules, disabled


def _normalize_focus(focus_lines: str | Sequence[str] | None) -> list[str]:
    if focus_lines is None:
        return []
    if isinstance(focus_lines, str):
        return [line for line in focus_lines.splitlines() if line.strip()]
    return [str(line) for line in focus_lines if str(line).strip()]


# ------------------------------------------------------------------ chạy


def _status_counts(outcome: ResourceOutcome) -> dict[str, int]:
    counts: dict[str, int] = {}
    for result in outcome.results:
        counts[result.status] = counts.get(result.status, 0) + 1
    return dict(sorted(counts.items()))


def run_detection(
    collection_results_path: str | Path,
    *,
    base_dir: str | Path,
    storage_dir: str | Path,
    output_root: str | Path,
    target: str | None = None,
    internal: bool = False,
    focus_lines: str | Sequence[str] | None = None,
    root: str | Path | None = None,
    url_only: bool = True,
    validators: bool = True,
    clock: Clock = _default_clock,
    id_factory: IdFactory = _default_id,
    load_adapted: Callable[[Path, Path, Path], Any] = _default_load,
    make_input: Callable[[Any, str | None], Any] = _default_make_input,
    process: Callable[..., Any] = _default_process,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
) -> RunReport:
    """Chạy một lần phát hiện trên dữ liệu Collection đã có. Xem docstring module."""
    if internal == (target is not None):
        raise ValueError("choose exactly one of target or internal")
    focus = _normalize_focus(focus_lines)
    if internal and focus:
        raise ValueError("focus_lines need a domain target; they are not supported in internal mode")
    base = Path(base_dir)
    if not base.is_absolute():
        raise ValueError("base_dir must be an absolute path")
    base = base.resolve()
    storage = Path(storage_dir)
    storage = (storage if storage.is_absolute() else base / storage).resolve()
    collection_path = Path(collection_results_path)
    collection_path = (collection_path if collection_path.is_absolute() else base / collection_path).resolve()
    out_root = Path(output_root)
    out_root = (out_root if out_root.is_absolute() else base / out_root).resolve()

    raw_bytes = collection_path.read_bytes()
    input_sha = hashlib.sha256(raw_bytes).hexdigest()
    document = json.loads(raw_bytes.decode("utf-8"))
    discovery_input = document.get("discovery_input") if isinstance(document, dict) else None
    if not isinstance(discovery_input, str):
        discovery_input = None

    started = clock()
    run_id = f"{started.astimezone(timezone.utc):%Y%m%dT%H%M%SZ}-{id_factory().replace('-', '')[:8]}"
    run_dir = out_root / "detection" / run_id

    # Rule và Engine (lỗi cấu hình dừng sớm, trước khi tạo thư mục kết quả).
    registry = default_registry() if validators else None
    if internal:
        rules, disabled = select_common_rules(root)
        engine = UrlOnlyEngine(
            rules, clock=clock, id_factory=id_factory, selection_skipped=disabled, registry=registry
        )
    else:
        assert target is not None
        engine = cast(
            UrlOnlyEngine,
            UrlOnlyEngine.from_target(
                target, focus or None, root=root, clock=clock, id_factory=id_factory, registry=registry
            ),
        )

    adapted = load_adapted(storage, base, collection_path)
    records = list(adapted.resources)
    structure_errors = list(getattr(adapted, "structure_errors", []))
    eligible = [r for r in records if r.eligible_for_processing]
    url_only_records = [
        (index, r)
        for index, r in enumerate(records)
        if url_only and not r.eligible_for_processing and is_url_only_candidate(getattr(r, "data", None))
    ]
    url_only_indexes = {index for index, _ in url_only_records}
    not_attempted = [
        {
            "index": index,
            "source_url": redact_url(r.data.get("source_url")) if isinstance(r.data, dict) else None,
            "reasons": list(r.ineligibility_reasons),
        }
        for index, r in enumerate(records)
        if not r.eligible_for_processing and index not in url_only_indexes
    ]

    run_dir.mkdir(parents=True)  # FileExistsError nếu run_id đã dùng: không bao giờ dùng lại thư mục
    processing_dir = run_dir / "processing"
    batch_resources: list[ProcessedResource] = []
    batch_error_codes: list[str] = []
    emit = emitter_for(on_progress)  # P55
    if eligible:
        inputs = [make_input(r, discovery_input) for r in eligible]
        if emit is not None:
            emit.emit("process", state="start", done=0, total=len(inputs), errors=0, force=True)
        batch = process(
            inputs, storage_dir=storage, output_dir=processing_dir, base_dir=base,
            **({"on_progress": on_progress} if on_progress is not None else {}),
        )
        if emit is not None:
            emit.emit("process", state="end", done=len(inputs), total=len(inputs), force=True)
        batch_resources = list(batch.resources)
        batch_error_codes = sorted({getattr(e, "error_code", "unknown") for e in getattr(batch, "errors", [])})
    elif emit is not None:
        emit.emit("process", state="end", done=0, total=0, force=True)

    non_success = [
        {
            "resource_id": res.resource_id,
            "processing": res.status.processing,
            "extraction": res.status.extraction,
            "error_codes": sorted({e.error_code for e in res.errors}),
        }
        for res in batch_resources
        if res.status.processing != _PROCESSING_SUCCESS
    ]
    missing_from_batch = max(0, len(eligible) - len(batch_resources))

    index_rows: list[dict[str, Any]] = []
    write_failed = 0
    outcomes_dir = run_dir / "outcomes"
    detect_total = len(batch_resources) + len(url_only_records)
    if emit is not None:
        emit.emit("detect", state="start", done=0, total=detect_total, errors=0, force=True)
    for number, outcome in enumerate(engine.scan(batch_resources), start=1):
        if emit is not None:
            emit.emit("detect", done=number, total=detect_total, errors=write_failed)
        safe_id = outcome.resource_id if _SAFE_ID_RE.fullmatch(outcome.resource_id) else "resource"
        name = f"{number:05d}_{safe_id}.json"
        row: dict[str, Any] = {
            "file": name,
            "resource_id": outcome.resource_id,
            "coverage": outcome.coverage,
            "status_counts": _status_counts(outcome),
            "error_type": outcome.error_type,
        }
        try:
            write_new_json(outcomes_dir / name, outcome.to_dict())
        except OSError:
            write_failed += 1
            row["written"] = False
        else:
            row["written"] = True
        index_rows.append(row)

    url_only_rows: list[dict[str, Any]] = []
    for index, record in url_only_records:
        detection_input = build_url_only_input(record.data, f"urlonly-{index:05d}")
        outcome = engine.scan_url_only(detection_input)
        if emit is not None:
            emit.emit("detect", done=len(index_rows) + 1, total=detect_total, errors=write_failed)
        name = f"{len(index_rows) + 1:05d}_{outcome.resource_id}.json"
        row = {
            "file": name,
            "resource_id": outcome.resource_id,
            "scan_kind": "url_only",
            "collection_index": index,
            "source_url": redact_url(detection_input.base_url),
            "coverage": outcome.coverage,
            "status_counts": _status_counts(outcome),
            "error_type": outcome.error_type,
        }
        try:
            write_new_json(outcomes_dir / name, outcome.to_dict())
        except OSError:
            write_failed += 1
            row["written"] = False
        else:
            row["written"] = True
        index_rows.append(row)
        url_only_rows.append(row)

    if emit is not None:
        emit.emit("detect", state="end", done=detect_total, total=detect_total, errors=write_failed, force=True)
    engine_summary = engine.summary().to_dict()
    blockers: list[str] = []
    if structure_errors:
        blockers.append(f"collection_structure_errors:{len(structure_errors)}")
    if not_attempted:
        blockers.append(f"collection_not_attempted:{len(not_attempted)}")
    if url_only_rows:
        blockers.append(f"content_not_collected:{len(url_only_rows)}")
    if non_success:
        blockers.append(f"processing_not_success:{len(non_success)}")
    if missing_from_batch:
        blockers.append(f"processing_missing:{missing_from_batch}")
    if batch_error_codes:
        blockers.append(f"processing_batch_errors:{len(batch_error_codes)}")
    if write_failed:
        blockers.append(f"outcomes_write_failed:{write_failed}")
    blockers.extend(f"engine:{item}" for item in engine_summary["fully_scanned_blockers"])

    finished = clock()
    summary: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "collection": {
            "records": len(records),
            "eligible": len(eligible),
            "not_attempted": not_attempted,
            "url_only": len(url_only_rows),
            "structure_errors": len(structure_errors),
        },
        "processing": {
            "processed": len(batch_resources),
            "non_success": non_success,
            "missing_from_batch": missing_from_batch,
            "batch_error_codes": batch_error_codes,
        },
        "outcomes": {"written": len(index_rows) - write_failed, "write_failed": write_failed, "index": index_rows},
        "engine": engine_summary,
        "run_fully_scanned": not blockers,
        "run_blockers": blockers,
    }
    run_info: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "started_at": started.astimezone(timezone.utc).isoformat(),
        "finished_at": finished.astimezone(timezone.utc).isoformat(),
        "mode": MODE_INTERNAL if internal else MODE_TARGET,
        "target": target,
        "focus_lines": focus,
        "url_only": url_only,
        "rules": [
            {"rule_id": rule.rule_id, "rule_version": rule.rule_version, "origin": rule.origin}
            for rule in engine.rules
        ],
        "input": {"path": str(collection_path), "sha256": input_sha, "bytes": len(raw_bytes)},
        "storage_dir": str(storage),
        "sensitive": True,
    }
    write_new_json(run_dir / "run.json", run_info)
    write_new_json(run_dir / "summary.json", summary)
    return RunReport(run_id=run_id, run_dir=run_dir, summary=summary)


# ------------------------------------------------------------------ dòng lệnh


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Chạy phát hiện trên dữ liệu Collection đã tải (P30b).")
    parser.add_argument("--collection-results", default="output/collection_results.json")
    parser.add_argument("--storage-dir", default="output/collected")
    parser.add_argument("--base-dir", default=None, help="Thư mục làm việc khi Collection chạy (mặc định: thư mục hiện hành)")
    parser.add_argument("--output-root", default="output")
    parser.add_argument("--target", default=None, help="Domain hoặc URL (chế độ target)")
    parser.add_argument(
        "--no-url-only",
        action="store_true",
        help="Không quét theo URL/tên tệp cho tệp Collection đã bỏ qua (mặc định có quét)",
    )
    parser.add_argument(
        "--no-validators",
        action="store_true",
        help="Không dùng validator dựng sẵn (loại mồi nhử/mặt nạ); chỉ để so sánh, mặc định có dùng",
    )
    parser.add_argument("--internal", action="store_true", help="Chỉ dùng Rule chung (web nội bộ chạy bằng IP)")
    parser.add_argument("--focus", action="append", default=[], help="Dòng yêu cầu riêng, ví dụ 'extension: .bak'")
    args = parser.parse_args(argv)
    if args.internal == (args.target is not None):
        parser.error("choose exactly one of --target or --internal")
    base_dir = Path(args.base_dir) if args.base_dir else Path.cwd()
    try:
        report = run_detection(
            args.collection_results,
            base_dir=base_dir.resolve(),
            storage_dir=args.storage_dir,
            output_root=args.output_root,
            target=args.target,
            internal=args.internal,
            focus_lines=args.focus,
            url_only=not args.no_url_only,
            validators=not args.no_validators,
        )
    except (ValueError, OSError) as exc:
        print(f"ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    summary = report.summary
    engine = summary["engine"]
    print(f"run_id: {report.run_id}")
    print(f"run_dir: {report.run_dir}")
    print("CẢNH BÁO: thư mục này chứa bằng chứng nhạy cảm (che một phần) và văn bản gốc; không chia sẻ.")
    print(f"collection: {summary['collection']['records']} bản ghi, {summary['collection']['eligible']} đủ điều kiện")
    print(f"processing: {summary['processing']['processed']} tài nguyên")
    print(f"url_only: {summary['collection']['url_only']} tệp quét theo URL/tên (không có nội dung)")
    print(f"status_counts: {json.dumps(engine['status_counts'], ensure_ascii=False)}")
    print(f"coverage_counts: {json.dumps(engine['coverage_counts'], ensure_ascii=False)}")
    print(f"run_fully_scanned: {report.run_fully_scanned}")
    for item in summary["run_blockers"]:
        print(f"  blocker: {item}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
