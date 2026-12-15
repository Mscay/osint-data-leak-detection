"""P30c – kiểm thử quét theo URL/tên tệp cho tài nguyên Collection đã bỏ qua."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from osint.detection import detection_runner as runner
from osint.detection.detection_input import COVERAGE_NOT_SCANNED, DetectionInput
from osint.detection.detection_runner import run_detection, select_common_rules
from osint.detection.url_only import (
    REASON_CONTENT_NOT_COLLECTED,
    UrlOnlyEngine,
    build_url_only_input,
    is_url_only_candidate,
)

BASE = "http://127.0.0.1:8000"


def record(path: str, **extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "source_url": BASE + path,
        "final_url": BASE + path,
        "content_type": "application/octet-stream",
        "file_name": None,
        "collection_status": "skipped",
        "error": "unsupported content type: application/octet-stream",
    }
    data.update(extra)
    return data


def matched_rules(outcome: Any) -> set[str]:
    return {result.rule["rule_id"] if isinstance(result.rule, dict) else result.rule.rule_id for result in outcome.results if result.status == "matched"}


@pytest.fixture(scope="module")
def engine() -> UrlOnlyEngine:
    rules, _ = select_common_rules()
    return UrlOnlyEngine(rules)


def scan(engine: UrlOnlyEngine, path: str, **extra: Any) -> Any:
    return engine.scan_url_only(build_url_only_input(record(path, **extra), "urlonly-00001"))


# ------------------------------------------------------------------ chọn bản ghi


def test_candidate_requires_skipped_status_and_a_url() -> None:
    assert is_url_only_candidate(record("/a.env"))
    assert is_url_only_candidate(record("/a.env", final_url=None))
    assert not is_url_only_candidate(record("/a.env", collection_status="failed"))
    assert not is_url_only_candidate(record("/a.env", collection_status="success"))
    assert not is_url_only_candidate(record("/a.env", source_url=None, final_url=None))
    assert not is_url_only_candidate(record("/a.env", source_url="  ", final_url=""))
    for bad in (None, [], "x", 3):
        assert not is_url_only_candidate(bad)


# ------------------------------------------------------------------ dựng đầu vào


def test_build_input_has_no_content_and_names_come_from_url() -> None:
    data = record("/tc12/files/.env", content_type="Application/Octet-Stream; charset=x")
    snapshot = json.dumps(data, sort_keys=True)
    di = build_url_only_input(data, "urlonly-00007")
    assert isinstance(di, DetectionInput)
    assert (di.resource_id, di.units, di.content_hash, di.file_type) == ("urlonly-00007", (), None, None)
    assert di.coverage == COVERAGE_NOT_SCANNED and di.reasons == (REASON_CONTENT_NOT_COLLECTED,)
    assert di.local_file_name == ".env"
    assert di.mime_type == "application/octet-stream"
    assert di.source_url == di.final_url == di.base_url == BASE + "/tc12/files/.env"
    assert json.dumps(data, sort_keys=True) == snapshot  # không sửa dữ liệu vào


def test_build_input_prefers_file_name_and_decodes_percent() -> None:
    assert build_url_only_input(record("/a/b.bak", file_name="Bản sao.bak"), "r").local_file_name == "Bản sao.bak"
    assert build_url_only_input(record("/a/B%20c.bak"), "r").local_file_name == "B c.bak"
    assert build_url_only_input(record("/a/dir/"), "r").local_file_name is None


def test_build_input_falls_back_to_source_url() -> None:
    di = build_url_only_input(record("/x.bak", final_url=None), "r")
    assert di.final_url is None and di.base_url == BASE + "/x.bak"


def test_build_input_validates_arguments() -> None:
    with pytest.raises(TypeError):
        build_url_only_input([], "r")  # type: ignore[arg-type]
    for bad in ("", None, 3):
        with pytest.raises(ValueError):
            build_url_only_input(record("/a"), bad)  # type: ignore[arg-type]


# ------------------------------------------------------------------ Rule theo URL thật


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/tc12/files/db_backup_2024.sql", {"backup_file.name_keyword", "database_dump.suffix"}),
        ("/tc12/files/site_old.bak", {"backup_file.suffix", "backup_file.name_keyword"}),
        ("/tc12/files/.env", {"configuration_file.known_config_name"}),
        ("/tc12/files/app.log", {"log_file.suffix"}),
        ("/tc12/files/id_rsa", {"private_key_file.known_key_name"}),
        ("/tc12/files/server.key", {"private_key_file.known_key_name"}),
        ("/tc12/files/www_full_site.zip", {"archive_file.suffix", "archive_file.site_content_name"}),
        ("/tc12/.git/config", {"git_metadata.git_directory"}),
    ],
)
def test_url_scope_rules_fire_without_content(engine: UrlOnlyEngine, path: str, expected: set[str]) -> None:
    found = matched_rules(scan(engine, path)) - {"ip_address.ipv4"}  # IP 127.0.0.1 của host là nhiễu đã biết
    assert found == expected


def test_clean_name_matches_no_url_rule(engine: UrlOnlyEngine) -> None:
    assert matched_rules(scan(engine, "/tc12/files/backups-faq.html")) - {"ip_address.ipv4"} == set()


def test_outcome_says_content_was_not_scanned(engine: UrlOnlyEngine) -> None:
    outcome = scan(engine, "/tc12/files/.env")
    assert outcome.coverage == COVERAGE_NOT_SCANNED
    assert outcome.coverage_reasons == (REASON_CONTENT_NOT_COLLECTED,)
    assert outcome.error_type is None
    assert len(outcome.results) == 46
    statuses = {result.status for result in outcome.results}
    assert "incomplete" in statuses  # Rule theo nội dung không được coi là "sạch"
    assert not any(result.status == "error" for result in outcome.results)


def test_summary_is_not_fully_scanned_after_url_only_scan() -> None:
    rules, disabled = select_common_rules()
    eng = UrlOnlyEngine(rules, selection_skipped=disabled)
    eng.scan_url_only(build_url_only_input(record("/x.env"), "urlonly-00001"))
    summary = eng.summary()
    assert summary.resources_scanned == 1
    assert summary.coverage_counts["not_scanned"] == 1
    assert summary.fully_scanned is False
    assert "coverage_not_scanned:1" in summary.fully_scanned_blockers


def test_scan_url_only_rejects_other_types(engine: UrlOnlyEngine) -> None:
    with pytest.raises(TypeError, match="DetectionInput"):
        engine.scan_url_only(record("/x"))  # type: ignore[arg-type]


def test_errors_are_isolated_and_report_only_the_type(monkeypatch: pytest.MonkeyPatch) -> None:
    from osint.detection import url_only

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("giá trị nhạy cảm AKIA")

    monkeypatch.setattr(url_only, "plan_scan", boom)
    rules, _ = select_common_rules()
    eng = UrlOnlyEngine(rules)
    outcome = eng.scan_url_only(build_url_only_input(record("/x.env"), "urlonly-00001"))
    assert outcome.error_type == "RuntimeError"
    assert {result.status for result in outcome.results} == {"error"}
    assert "AKIA" not in json.dumps(outcome.to_dict(), ensure_ascii=False)
    assert eng.summary().resources_failed == 1


def test_url_credentials_are_not_leaked_in_results(engine: UrlOnlyEngine) -> None:
    di = build_url_only_input(record("/x.env", source_url="http://user:pw123@host/x.env?token=SECRETTOKEN9", final_url=None), "r")
    text = json.dumps(engine.scan_url_only(di).to_dict(), ensure_ascii=False)
    assert "pw123" not in text and "SECRETTOKEN9" not in text


# ------------------------------------------------------------------ tích hợp với runner


class Fake:
    def __init__(self, records: list[dict[str, Any]]) -> None:
        self.records = records
        self.process_calls: list[Any] = []

    def load(self, storage: Path, base: Path, path: Path) -> Any:
        adapted = [
            SimpleNamespace(data=r["data"], eligible_for_processing=r.get("eligible", False), ineligibility_reasons=r.get("reasons", ["collection_status:skipped"]))
            for r in self.records
        ]
        return SimpleNamespace(resources=adapted, structure_errors=[])

    def make_input(self, resource: Any, discovery_input: str | None) -> Any:
        return ("input", resource)

    def process(self, inputs: list[Any], **kwargs: Any) -> Any:
        self.process_calls.append(inputs)
        return SimpleNamespace(resources=[], errors=[])


def run(tmp_path: Path, fake: Fake, **kwargs: Any) -> Any:
    (tmp_path / "collection_results.json").write_text(json.dumps({"discovery_input": "d.json", "resources": []}), encoding="utf-8")
    state = {"n": 0}

    def ids() -> str:
        state["n"] += 1
        return f"{state['n']:08d}-aaaa"

    options: dict[str, Any] = {
        "base_dir": tmp_path,
        "storage_dir": tmp_path / "collected",
        "output_root": tmp_path / "out",
        "internal": True,
        "clock": lambda: datetime(2026, 11, 15, 10, 0, 0, tzinfo=timezone.utc),
        "id_factory": ids,
        "load_adapted": fake.load,
        "make_input": fake.make_input,
        "process": fake.process,
    }
    options.update(kwargs)
    return run_detection(tmp_path / "collection_results.json", **options)


def records() -> list[dict[str, Any]]:
    return [
        {"data": record("/tc12/files/.env")},
        {"data": record("/tc12/files/id_rsa")},
        {"data": record("/documents/missing.pdf", collection_status="failed", content_type="text/html"), "reasons": ["collection_status:failed"]},
    ]


def test_runner_scans_skipped_records_by_url(tmp_path: Path) -> None:
    fake = Fake(records())
    report = run(tmp_path, fake)
    summary = json.loads((report.run_dir / "summary.json").read_text(encoding="utf-8"))
    assert fake.process_calls == []  # không có bản ghi đủ điều kiện để xử lý nội dung
    assert summary["collection"]["url_only"] == 2
    assert [item["index"] for item in summary["collection"]["not_attempted"]] == [2]  # chỉ bản ghi failed
    assert summary["engine"]["resources_scanned"] == 2
    assert summary["engine"]["coverage_counts"]["not_scanned"] == 2
    rows = summary["outcomes"]["index"]
    assert [row["scan_kind"] for row in rows] == ["url_only", "url_only"]
    assert [row["collection_index"] for row in rows] == [0, 1]
    assert [row["file"] for row in rows] == ["00001_urlonly-00000.json", "00002_urlonly-00001.json"]
    assert all(row["written"] for row in rows)
    assert summary["run_fully_scanned"] is False
    assert "content_not_collected:2" in summary["run_blockers"]
    assert "collection_not_attempted:1" in summary["run_blockers"]
    outcome = json.loads((report.run_dir / "outcomes" / rows[0]["file"]).read_text(encoding="utf-8"))
    assert outcome["resource_id"] == "urlonly-00000" and outcome["coverage"] == "not_scanned"
    run_info = json.loads((report.run_dir / "run.json").read_text(encoding="utf-8"))
    assert run_info["url_only"] is True


def test_runner_can_disable_url_only(tmp_path: Path) -> None:
    report = run(tmp_path, Fake(records()), url_only=False)
    summary = report.summary
    assert summary["collection"]["url_only"] == 0
    assert len(summary["collection"]["not_attempted"]) == 3
    assert summary["engine"]["resources_scanned"] == 0
    assert not (report.run_dir / "outcomes").exists()
    assert json.loads((report.run_dir / "run.json").read_text(encoding="utf-8"))["url_only"] is False


def test_url_only_records_never_reach_processing(tmp_path: Path) -> None:
    mixed = records() + [{"data": record("/a.txt", collection_status="success", content_type="text/plain"), "eligible": True, "reasons": []}]
    fake = Fake(mixed)
    run(tmp_path, fake)
    assert len(fake.process_calls) == 1 and len(fake.process_calls[0]) == 1


def test_url_only_works_in_target_mode(tmp_path: Path) -> None:
    fake = Fake([{"data": record("/files/backup.bak").copy() | {"source_url": "https://example.org/files/backup.bak", "final_url": "https://example.org/files/backup.bak"}}])
    report = run(tmp_path, fake, internal=False, target="example.org")
    summary = report.summary
    assert summary["collection"]["url_only"] == 1
    assert summary["engine"]["rules_total"] >= 46
    assert json.loads((report.run_dir / "run.json").read_text(encoding="utf-8"))["mode"] == "target"


def test_cli_flag_defaults_and_disables(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: dict[str, Any] = {}

    def fake_run(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        raise ValueError("stop")

    monkeypatch.setattr(runner, "run_detection", fake_run)
    assert runner.main(["--internal", "--base-dir", str(tmp_path)]) == 1
    assert seen["url_only"] is True
    assert runner.main(["--internal", "--no-url-only", "--base-dir", str(tmp_path)]) == 1
    assert seen["url_only"] is False


def test_runner_redacts_credentials_in_index_rows(tmp_path: Path) -> None:
    secret = record("/x.env", source_url="http://user:pw123@127.0.0.1:8000/x.env?token=SECRETTOKEN9", final_url=None)
    report = run(tmp_path, Fake([{"data": secret}]))
    text = json.dumps(report.summary, ensure_ascii=False)
    assert "pw123" not in text and "SECRETTOKEN9" not in text
    assert "pw123" not in (report.run_dir / "run.json").read_text(encoding="utf-8")
