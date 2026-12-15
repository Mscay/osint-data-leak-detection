"""P49 – robots.txt không có hoặc không đọc được: thử lại một lần, rồi quét tiếp (không còn dừng hẳn)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
import requests

from osint import pipeline as pl
from osint.discovery import DiscoveryConfig, WebDiscovery
from osint.report import html_report as hr

ORIGIN = "http://127.0.0.1:8000"


class Fake(WebDiscovery):
    def __init__(self, replies: list[Any]) -> None:
        super().__init__(DiscoveryConfig(default_url=f"{ORIGIN}/", allowed_hosts=["127.0.0.1"], allowed_ports=[8000], allowed_schemes=["http"], request_delay_seconds=0.0, allow_unknown_robots=True))
        self.replies = list(replies)
        self.calls = 0

    def _get_with_scope_redirects(self, url: str, request_kind: str, **kwargs: Any) -> Any:
        self.calls += 1
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def resp(code: int, text: str = "", ctype: str = "text/plain") -> Any:
    return SimpleNamespace(url=f"{ORIGIN}/robots.txt", status_code=code, headers={"Content-Type": ctype}, text=text)


def test_server_error_is_retried_once_then_succeeds() -> None:
    d = Fake([resp(503), resp(200, "User-agent: *\nDisallow: /x/\n")])
    d.read_robots(f"{ORIGIN}/")
    assert d.calls == 2 and d.robot_state == "success" and d.should_skip_for_robots(f"{ORIGIN}/x/a") is True


def test_server_error_twice_is_error_and_scan_not_blocked() -> None:
    d = Fake([resp(503), resp(503)])
    d.read_robots(f"{ORIGIN}/")
    assert d.calls == 2 and d.robot_state == "error"
    assert d.should_skip_for_robots(f"{ORIGIN}/anything") is False


def test_network_error_retried_once_then_failed() -> None:
    d = Fake([requests.ConnectionError("x"), requests.Timeout("y")])
    d.read_robots(f"{ORIGIN}/")
    assert d.calls == 2 and d.robot_state == "failed" and d.should_skip_for_robots(f"{ORIGIN}/a") is False


def test_network_error_then_success() -> None:
    d = Fake([requests.Timeout("y"), resp(200, "User-agent: *\nDisallow:\n")])
    d.read_robots(f"{ORIGIN}/")
    assert d.calls == 2 and d.robot_state == "success"


@pytest.mark.parametrize("code", [403, 404])
def test_client_errors_are_not_retried(code: int) -> None:
    d = Fake([resp(code)])
    d.read_robots(f"{ORIGIN}/")
    assert d.calls == 1 and d.robot_state in {"missing", "error"} and d.should_skip_for_robots(f"{ORIGIN}/a") is False


def test_robots_note_texts() -> None:
    assert pl.robots_note("success") is None and pl.robots_note(None) is None
    assert "404" in pl.robots_note("missing") and "thử lại" in pl.robots_note("failed")


def test_report_states_robots_status() -> None:
    def rows(status: str | None) -> dict[str, Any]:
        cfg = {"url": "http://s/", "unlimited": False, "robots_obeyed": True}
        if status:
            cfg["robots_status"] = status
        return dict(hr.scan_rows({"config": cfg, "result": {}}))

    assert rows(None)["Tuân thủ robots.txt"] == "Có"
    assert "không có quy tắc hạn chế" in rows("missing")["robots.txt"]
    assert "Không đọc được" in rows("unreadable")["robots.txt"] and "Tuân thủ robots.txt" not in rows("unreadable")
