"""P30b – kiểm thử Detection Runner (nối dữ liệu đã tải → Processing → Engine → file kết quả)."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from osint.detection import detection_runner as runner
from osint.detection.detection_runner import RunReport, run_detection, select_common_rules, write_new_json
from osint.processing.models import (
    ContentUnit,
    ParserInfo,
    ProcessedResource,
    RawExtraction,
    RawExtractionDocument,
    RawExtractionSource,
)

RESOURCE_ID = "123e4567-e89b-42d3-a456-426614174000"


# ------------------------------------------------------------------ dữ liệu thử


def text_unit(content_id: str, text: str | None, **overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "content_id": content_id,
        "kind": "text",
        "text": text,
        "data": None,
        "locator": {"page": 1},
        "source_document_id": "page-1",
    }
    values.update(overrides)
    return ContentUnit(**values).to_dict()


def raw_extraction(resource_id: str) -> RawExtraction:
    document = RawExtractionDocument(
        document_id="page-1",
        kind="page",
        ordinal=1,
        locator={"page": 1},
        text="x",
        blocks=[{"block_id": "b1", "kind": "paragraph", "start": 0, "end": 1}],
        tables=[],
        links=[],
        structured_data=[],
    )
    return RawExtraction(
        source=RawExtractionSource(resource_id=resource_id, file_type="pdf", mime_type="application/pdf"),
        parser=ParserInfo(name="pdf", version="1.0"),
        extraction_status="success",
        documents=[document],
        metadata={"title": "Example"},
        errors=[],
    )


def make_resource(text: str | None = "không có gì", *, resource_id: str = RESOURCE_ID, **overrides: Any) -> ProcessedResource:
    values: dict[str, Any] = {
        "schema_version": "1.0",
        "resource_id": resource_id,
        "source": {
            "source_url": "https://example.test/report.pdf",
            "final_url": "https://example.test/report.pdf",
            "discovery_input": "output/discovery_results.json",
            "discovered_from": "https://example.test/",
            "discovery_method": "html_link",
            "collection_run_id": None,
            "collected_at": "2026-10-31T10:37:01+00:00",
        },
        "file": {
            "file_name": "report.pdf",
            "file_path": "output/collected/documents/report.pdf",
            "file_type": "pdf",
            "mime_type": "application/pdf",
            "file_size": 1234,
            "http_status": 200,
        },
        "hash": {"algorithm": "sha256", "value": "a" * 64},
        "deduplication": {"status": "skipped", "is_duplicate": None, "duplicate_of": None},
        "processing_provenance": {"extraction_reused": False, "reused_from_resource_id": None},
        "metadata": {"http": {}, "document": {}, "normalized": {}},
        "raw_extraction": raw_extraction(resource_id).to_dict(),
        "content": {"units": [text_unit(f"{resource_id}:page-1:text", text)]},
        "status": {
            "processing": "success",
            "extraction": "success",
            "started_at": "2026-10-31T10:37:01+00:00",
            "completed_at": "2026-10-31T10:37:02+00:00",
        },
        "errors": [],
    }
    values.update(overrides)
    return ProcessedResource.from_dict(values)


def partial_resource(text: str = "không có gì") -> ProcessedResource:
    return make_resource(
        text,
        status={
            "processing": "failed",
            "extraction": "failed",
            "started_at": "2026-10-31T10:37:01+00:00",
            "completed_at": "2026-10-31T10:37:02+00:00",
        },
    )


SECRET_EMAIL = "a.nguyen" + chr(64) + "congty.vn"
SECRET_KEY = "AKIAIOSFODNN7ABCDEFG"
TEXT_WITH_SECRETS = f"Liên hệ {SECRET_EMAIL}, khóa {SECRET_KEY}, server 10.0.0.5"
RID = ["00000000-0000-4000-8000-00000000000%d" % i for i in range(1, 6)]


def counter_ids() -> Any:
    state = {"n": 0}

    def make() -> str:
        state["n"] += 1
        return f"{state['n']:08d}-aaaa"

    return make


class Fake:
    """Giả lập các bước Processing: ghi lại lời gọi để kiểm tra."""

    def __init__(self, records: list[dict[str, Any]], resources: list[ProcessedResource] | None = None, **batch: Any) -> None:
        self.records = records
        self.resources = resources if resources is not None else []
        self.batch_errors = batch.get("errors", [])
        self.structure_errors = batch.get("structure_errors", [])
        self.made: list[tuple[Any, Any]] = []
        self.process_calls: list[dict[str, Any]] = []
        self.process_inputs: list[Any] = []

    def load(self, storage: Path, base: Path, path: Path) -> Any:
        adapted = [
            SimpleNamespace(
                data=rec.get("data", {"source_url": "https://example.test/a.pdf"}),
                eligible_for_processing=rec.get("eligible", True),
                ineligibility_reasons=rec.get("reasons", []),
            )
            for rec in self.records
        ]
        return SimpleNamespace(resources=adapted, structure_errors=self.structure_errors)

    def make_input(self, resource: Any, discovery_input: str | None) -> Any:
        self.made.append((resource, discovery_input))
        return ("input", len(self.made))

    def process(self, inputs: list[Any], **kwargs: Any) -> Any:
        self.process_inputs = list(inputs)
        self.process_calls.append(kwargs)
        return SimpleNamespace(resources=self.resources, errors=self.batch_errors)


def collection_file(tmp_path: Path, **extra: Any) -> Path:
    document: dict[str, Any] = {"discovery_input": "output/discovery_results.json", "resources": []}
    document.update(extra)
    path = tmp_path / "collection_results.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def run(tmp_path: Path, fake: Fake, **kwargs: Any) -> RunReport:
    options: dict[str, Any] = {
        "base_dir": tmp_path,
        "storage_dir": tmp_path / "collected",
        "output_root": tmp_path / "out",
        "internal": True,
        "clock": lambda: datetime(2026, 11, 15, 10, 0, 0, tzinfo=timezone.utc),
        "id_factory": counter_ids(),
        "load_adapted": fake.load,
        "make_input": fake.make_input,
        "process": fake.process,
    }
    options.update(kwargs)
    return run_detection(collection_file(tmp_path), **options)


def resources(n: int, text: str = "không có gì") -> list[ProcessedResource]:
    return [make_resource(text, resource_id=RID[i]) for i in range(n)]


# ------------------------------------------------------------------ đối số


def test_mode_must_be_exactly_one(tmp_path: Path) -> None:
    fake = Fake([])
    with pytest.raises(ValueError):
        run(tmp_path, fake, internal=False)
    with pytest.raises(ValueError):
        run(tmp_path, fake, internal=True, target="example.org")


def test_focus_is_rejected_in_internal_mode(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="focus"):
        run(tmp_path, Fake([]), focus_lines="extension: .bak")


def test_base_dir_must_be_absolute(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="absolute"):
        run(tmp_path, Fake([]), base_dir="relative/dir")


def test_nothing_is_created_when_rule_setup_fails(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        run(tmp_path, Fake([{}]), internal=False, target="127.0.0.1:8000")
    assert not (tmp_path / "out").exists()


# ------------------------------------------------------------------ chọn Rule


def test_common_rules_selection() -> None:
    rules, disabled = select_common_rules()
    assert all(rule.origin == "common" and rule.enabled for rule in rules)
    assert (len(rules), disabled) == (46, 1)


# ------------------------------------------------------------------ luồng chính


def test_internal_run_layout_and_calls(tmp_path: Path) -> None:
    fake = Fake([{}, {}, {}, {"eligible": False, "reasons": ["collection_status:failed"]}], resources(3, TEXT_WITH_SECRETS))
    report = run(tmp_path, fake)
    assert re.fullmatch(r"20261115T100000Z-[0-9a-f]{8}", report.run_id)
    assert report.run_dir == tmp_path / "out" / "detection" / report.run_id
    assert sorted(p.name for p in report.run_dir.iterdir() if p.is_file()) == ["run.json", "summary.json"]
    names = sorted(p.name for p in (report.run_dir / "outcomes").iterdir())
    assert names == [f"0000{i}_{RID[i - 1]}.json" for i in (1, 2, 3)]
    # chỉ bản ghi đủ điều kiện được đưa vào Processing, vào thư mục riêng của lần chạy
    assert len(fake.made) == 3 and fake.made[0][1] == "output/discovery_results.json"
    assert len(fake.process_inputs) == 3
    call = fake.process_calls[0]
    assert call["output_dir"] == report.run_dir / "processing"
    assert call["storage_dir"] == tmp_path / "collected" and call["base_dir"] == tmp_path
    summary = json.loads((report.run_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary == json.loads(json.dumps(report.summary))
    assert summary["collection"]["records"] == 4 and summary["collection"]["eligible"] == 3
    assert summary["collection"]["not_attempted"] == [
        {"index": 3, "source_url": "https://example.test/a.pdf", "reasons": ["collection_status:failed"]}
    ]
    assert summary["engine"]["resources_scanned"] == 3
    assert summary["engine"]["rules_total"] == 46
    assert summary["outcomes"]["written"] == 3
    assert summary["run_fully_scanned"] is False
    assert "collection_not_attempted:1" in summary["run_blockers"]


def test_run_json_contents(tmp_path: Path) -> None:
    report = run(tmp_path, Fake([{}], resources(1)))
    info = json.loads((report.run_dir / "run.json").read_text(encoding="utf-8"))
    assert info["mode"] == "internal" and info["target"] is None and info["sensitive"] is True
    assert info["started_at"] == "2026-11-15T10:00:00+00:00"
    assert len(info["rules"]) == 46
    assert {"rule_id", "rule_version", "origin"} == set(info["rules"][0])
    raw = (tmp_path / "collection_results.json").read_bytes()
    import hashlib

    assert info["input"]["sha256"] == hashlib.sha256(raw).hexdigest() and info["input"]["bytes"] == len(raw)


def test_clean_run_is_fully_scanned(tmp_path: Path) -> None:
    report = run(tmp_path, Fake([{}, {}], resources(2)))
    assert report.run_fully_scanned is True
    assert report.summary["run_blockers"] == []
    assert report.summary["engine"]["fully_scanned"] is True


def test_empty_collection_is_not_fully_scanned(tmp_path: Path) -> None:
    fake = Fake([])
    report = run(tmp_path, fake)
    assert fake.process_calls == []
    assert report.run_fully_scanned is False
    assert "engine:no_resources_scanned" in report.summary["run_blockers"]
    assert (report.run_dir / "summary.json").is_file()


def test_ineligible_url_is_redacted(tmp_path: Path) -> None:
    record = {"eligible": False, "reasons": ["x"], "data": {"source_url": "https://user:pw123@example.test/f?token=SECRETTOKEN9"}}
    report = run(tmp_path, Fake([record]))
    blob = (report.run_dir / "summary.json").read_text(encoding="utf-8")
    assert "pw123" not in blob and "SECRETTOKEN9" not in blob


def test_processing_non_success_is_reported(tmp_path: Path) -> None:
    fake = Fake([{}, {}], [make_resource("1", resource_id=RID[0]), partial_resource()])
    report = run(tmp_path, fake)
    (item,) = report.summary["processing"]["non_success"]
    assert item["processing"] == "failed" and item["extraction"] == "failed"
    assert "processing_not_success:1" in report.summary["run_blockers"]
    assert report.run_fully_scanned is False


def test_resources_missing_from_batch_are_reported(tmp_path: Path) -> None:
    report = run(tmp_path, Fake([{}, {}, {}], resources(1)))
    assert report.summary["processing"]["missing_from_batch"] == 2
    assert "processing_missing:2" in report.summary["run_blockers"]


def test_batch_error_codes_are_reported_without_messages(tmp_path: Path) -> None:
    errors = [SimpleNamespace(error_code="PERSISTENCE_RESOURCE_FAILED", message=f"leak {SECRET_KEY}")]
    report = run(tmp_path, Fake([{}], resources(1), errors=errors))
    assert report.summary["processing"]["batch_error_codes"] == ["PERSISTENCE_RESOURCE_FAILED"]
    assert SECRET_KEY not in (report.run_dir / "summary.json").read_text(encoding="utf-8")
    assert "processing_batch_errors:1" in report.summary["run_blockers"]


def test_structure_errors_block(tmp_path: Path) -> None:
    report = run(tmp_path, Fake([{}], resources(1), structure_errors=["bad envelope"]))
    assert "collection_structure_errors:1" in report.summary["run_blockers"]


def test_outcome_write_failure_does_not_stop_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = runner.write_new_json

    def flaky(path: Path, payload: Any) -> None:
        if path.parent.name == "outcomes" and path.name.startswith("00002"):
            raise OSError("disk full")
        real(path, payload)

    monkeypatch.setattr(runner, "write_new_json", flaky)
    report = run(tmp_path, Fake([{}, {}, {}], resources(3)))
    assert report.summary["outcomes"]["written"] == 2 and report.summary["outcomes"]["write_failed"] == 1
    rows = report.summary["outcomes"]["index"]
    assert [row["written"] for row in rows] == [True, False, True]
    assert "outcomes_write_failed:1" in report.summary["run_blockers"]
    assert (report.run_dir / "summary.json").is_file()


def test_outputs_contain_no_secret_values(tmp_path: Path) -> None:
    report = run(tmp_path, Fake([{}], resources(1, TEXT_WITH_SECRETS)))
    assert any(r["status_counts"].get("matched") for r in report.summary["outcomes"]["index"])
    for path in report.run_dir.rglob("*.json"):
        text = path.read_text(encoding="utf-8")
        assert SECRET_KEY not in text, path.name  # P41: chỉ khoá/mật khẩu bị che; email hiện nguyên văn


def test_each_run_has_its_own_directory(tmp_path: Path) -> None:
    ids = counter_ids()
    first = run(tmp_path, Fake([{}], resources(1)), id_factory=ids)
    second = run(tmp_path, Fake([{}], resources(1)), id_factory=ids)
    assert first.run_dir != second.run_dir and first.run_dir.is_dir() and second.run_dir.is_dir()


def test_existing_run_directory_is_never_reused(tmp_path: Path) -> None:
    run(tmp_path, Fake([{}], resources(1)))
    again = Fake([{}], resources(1))
    with pytest.raises(FileExistsError):
        run(tmp_path, again)  # cùng clock + cùng id_factory khởi đầu → cùng run_id
    assert again.process_calls == []  # dừng trước khi xử lý


def test_unsafe_resource_id_never_reaches_a_file_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import dataclasses

    from osint.detection.detection_engine import DetectionEngine

    original = DetectionEngine.scan_resource

    def evil(self: DetectionEngine, resource: ProcessedResource) -> Any:
        return dataclasses.replace(original(self, resource), resource_id="../../evil")

    monkeypatch.setattr(DetectionEngine, "scan_resource", evil)
    report = run(tmp_path, Fake([{}], resources(1)))
    assert [p.name for p in (report.run_dir / "outcomes").iterdir()] == ["00001_resource.json"]
    assert not (tmp_path / "evil.json").exists()


def test_same_inputs_give_same_summary(tmp_path: Path) -> None:
    def once(name: str) -> dict[str, Any]:
        sub = tmp_path / name
        sub.mkdir()
        summary = run(sub, Fake([{}, {}], resources(2, TEXT_WITH_SECRETS))).summary
        summary["engine"].pop("elapsed_seconds")
        return summary

    assert once("a") == once("b")


def test_target_mode_uses_domain_rules(tmp_path: Path) -> None:
    report = run(tmp_path, Fake([{}], resources(1)), internal=False, target="example.org", focus_lines="extension: .bak")
    info = json.loads((report.run_dir / "run.json").read_text(encoding="utf-8"))
    assert info["mode"] == "target" and info["target"] == "example.org"
    assert info["focus_lines"] == ["extension: .bak"]
    assert len(info["rules"]) > 38


def test_discovery_input_must_be_a_string(tmp_path: Path) -> None:
    fake = Fake([{}], resources(1))
    run_detection(
        collection_file(tmp_path, discovery_input=5),
        base_dir=tmp_path, storage_dir=tmp_path, output_root=tmp_path / "out", internal=True,
        load_adapted=fake.load, make_input=fake.make_input, process=fake.process,
    )
    assert fake.made[0][1] is None


# ------------------------------------------------------------------ ghi create-only


def test_write_new_json_never_overwrites(tmp_path: Path) -> None:
    path = tmp_path / "a" / "x.json"
    write_new_json(path, {"k": "v"})
    assert json.loads(path.read_text(encoding="utf-8")) == {"k": "v"}
    with pytest.raises(FileExistsError):
        write_new_json(path, {"k": "other"})
    assert json.loads(path.read_text(encoding="utf-8")) == {"k": "v"}
    assert [p.name for p in path.parent.iterdir()] == ["x.json"]


def test_write_new_json_falls_back_when_hard_links_fail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_link(src: Any, dst: Any) -> None:
        raise OSError(1, "not permitted")

    monkeypatch.setattr(os, "link", no_link)
    path = tmp_path / "x.json"
    write_new_json(path, {"tiếng": "Việt"})
    assert json.loads(path.read_text(encoding="utf-8")) == {"tiếng": "Việt"}
    with pytest.raises(FileExistsError):
        write_new_json(path, {})
    assert [p.name for p in tmp_path.iterdir()] == ["x.json"]


def test_write_new_json_rejects_nan(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        write_new_json(tmp_path / "x.json", {"v": float("nan")})
    assert list(tmp_path.iterdir()) == []


# ------------------------------------------------------------------ dòng lệnh


def test_main_requires_one_mode() -> None:
    with pytest.raises(SystemExit) as info:
        runner.main([])
    assert info.value.code == 2
    with pytest.raises(SystemExit):
        runner.main(["--internal", "--target", "example.org"])


def test_main_prints_counts_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    fake = Fake([{}], resources(1, TEXT_WITH_SECRETS))
    original = run_detection

    def patched(path: Any, **kwargs: Any) -> RunReport:
        kwargs.update(load_adapted=fake.load, make_input=fake.make_input, process=fake.process)
        return original(path, **kwargs)

    monkeypatch.setattr(runner, "run_detection", patched)
    collection_file(tmp_path)
    code = runner.main(
        ["--internal", "--collection-results", str(tmp_path / "collection_results.json"),
         "--storage-dir", str(tmp_path), "--base-dir", str(tmp_path), "--output-root", str(tmp_path / "out")]
    )
    out = capsys.readouterr().out
    assert code == 0 and "run_fully_scanned" in out and "nhạy cảm" in out
    assert SECRET_KEY not in out and SECRET_EMAIL not in out


def test_main_reports_errors_with_exit_code_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = runner.main(["--internal", "--collection-results", str(tmp_path / "missing.json"), "--base-dir", str(tmp_path)])
    assert code == 1 and "ERROR" in capsys.readouterr().err


# ------------------------------------------------------------------ tích hợp với Processing thật (bỏ qua nếu không có)


def test_real_processing_pipeline_on_text_file(tmp_path: Path) -> None:
    pytest.importorskip("osint.input_adapter")
    pytest.importorskip("osint.processing.orchestrator")
    collected = tmp_path / "collected" / "other"
    collected.mkdir(parents=True)
    note = collected / "note.txt"
    note.write_text(TEXT_WITH_SECRETS, encoding="utf-8")
    size = note.stat().st_size
    record = {
        "source_url": "http://127.0.0.1:8000/note.txt",
        "discovered_from": "http://127.0.0.1:8000/",
        "discovery_method": "html_link",
        "final_url": "http://127.0.0.1:8000/note.txt",
        "collected_at": "2026-11-15T03:00:00+00:00",
        "http_status": 200,
        "content_type": "text/plain",
        "content_length": size,
        "file_size": size,
        "resource_type": "txt",
        "file_name": "note.txt",
        "storage_path": "collected/other/note.txt",
        "robots_status": "allowed",
        "robots_disallowed": False,
        "scope_status": "internal",
        "crawl_status": "fetched",
        "depth": 1,
        "collection_status": "success",
        "error": None,
    }
    summary = {
        "candidates": 1, "downloads_attempted": 1, "requests_sent": 1, "bytes_collected": size,
        "succeeded": 1, "failed": 0, "skipped": 0, "too_large": 0, "redirect_rejected": 0,
    }
    path = collection_file(
        tmp_path, resources=[record], target_url="http://127.0.0.1:8000/", summary=summary,
        collected_at="2026-11-15T03:00:00+00:00",
    )
    report = run_detection(
        path, base_dir=tmp_path, storage_dir=tmp_path / "collected", output_root=tmp_path / "out", internal=True,
    )
    assert report.summary["collection"]["records"] == 1 and report.summary["processing"]["processed"] == 1
    assert report.summary["engine"]["resources_scanned"] == 1
    assert report.summary["engine"]["status_counts"]["matched"] >= 2
    assert (report.run_dir / "processing" / "resources").is_dir()
    for item in (report.run_dir / "outcomes").glob("*.json"):
        assert SECRET_KEY not in item.read_text(encoding="utf-8")
