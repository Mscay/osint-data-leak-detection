"""P32 – chế độ tuân thủ robots.txt tuyệt đối khi quét web thật (Discovery + Collection)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.robotparser import RobotFileParser

from osint.collection import CollectionConfig, DataCollector
from osint.discovery import DiscoveryConfig, WebDiscovery

ORIGIN = "http://127.0.0.1:8000"
SECRET = f"{ORIGIN}/secret/a.html"
OPEN = f"{ORIGIN}/ok.html"
ROBOTS = "User-agent: *\nDisallow: /secret/\n"


class CountingDiscovery(WebDiscovery):
    """Discovery không dùng mạng: ghi lại mọi URL bị yêu cầu trực tiếp."""

    def __init__(self, config: DiscoveryConfig) -> None:
        super().__init__(config)
        self.requested: list[str] = []

    def _get_with_scope_redirects(self, url: str, request_kind: str, **kwargs: Any) -> Any:
        self.request_count += 1
        self.requested.append(url)
        return SimpleNamespace(
            url=url, status_code=200, content=b"body", headers={"Content-Type": "text/html"}, text=""
        )

    def read_robots(self, target_url: str) -> None:
        self.robots_url = f"{ORIGIN}/robots.txt"
        self.robot_state = "success"
        self.robot_parser = RobotFileParser()
        self.robot_parser.parse(ROBOTS.splitlines())
        self.robot_rules = self.get_robots_rules_for_agent(ROBOTS)

    def fetch_url(self, url: str) -> dict[str, Any]:
        self.request_count += 1
        links = [SECRET, OPEN] if url == f"{ORIGIN}/" else []
        return {
            "requested_url": url,
            "final_url": url,
            "status_code": 200,
            "content_type": "text/html",
            "fetch_status": "fetched",
            "error": None,
            "links_found": links,
            "content_hash": None,
        }


def make_config(**overrides: Any) -> DiscoveryConfig:
    values: dict[str, Any] = {
        "max_depth": 2,
        "max_pages": 20,
        "max_requests": 100,
        "max_urls": 20,
        "request_delay_seconds": 0,
        "probe_disallowed_paths": [],
    }
    values.update(overrides)
    return DiscoveryConfig(**values)


class DiscoveryStrictTests(unittest.TestCase):
    def test_default_keeps_old_behaviour(self) -> None:
        self.assertTrue(DiscoveryConfig().verify_disallowed_access)

    def test_flag_must_be_boolean(self) -> None:
        for bad in (0, 1, "no", None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    DiscoveryConfig(verify_disallowed_access=bad)  # type: ignore[arg-type]

    def test_default_mode_requests_disallowed_url_directly(self) -> None:
        discovery = CountingDiscovery(make_config())
        result = discovery.discover(f"{ORIGIN}/")
        self.assertIn(SECRET, discovery.requested)
        record = next(item for item in result["discovered_urls"] if item["url"] == SECRET)
        self.assertTrue(record["robots_disallowed"] and record["http_accessible"])

    def test_strict_mode_never_requests_disallowed_url(self) -> None:
        discovery = CountingDiscovery(make_config(verify_disallowed_access=False))
        result = discovery.discover(f"{ORIGIN}/")
        self.assertNotIn(SECRET, discovery.requested)
        record = next(item for item in result["discovered_urls"] if item["url"] == SECRET)
        self.assertTrue(record["robots_disallowed"])
        self.assertFalse(record["http_accessible"])
        self.assertEqual(record["robots_status"], "blocked")
        self.assertNotIn(SECRET, [r.get("url") for r in result.get("pages", [])])

    def test_strict_mode_does_not_stop_crawling_allowed_urls(self) -> None:
        discovery = CountingDiscovery(make_config(verify_disallowed_access=False))
        result = discovery.discover(f"{ORIGIN}/")
        urls = {item["url"] for item in result["discovered_urls"]}
        self.assertIn(OPEN, urls)

    def test_strict_mode_skips_probe_requests(self) -> None:
        discovery = CountingDiscovery(
            make_config(verify_disallowed_access=False, probe_disallowed_paths=["/secret/a.html"])
        )
        discovery.discover(f"{ORIGIN}/")
        self.assertNotIn(SECRET, discovery.requested)

    def test_verify_direct_http_access_not_checked(self) -> None:
        discovery = CountingDiscovery(make_config(verify_disallowed_access=False))
        before = discovery.request_count
        check = discovery.verify_direct_http_access(SECRET)
        self.assertEqual(check["reason"], "not_checked")
        self.assertFalse(check["http_accessible"])
        self.assertEqual(discovery.request_count, before)
        self.assertEqual(discovery.requested, [])

    def test_out_of_scope_reason_is_unchanged(self) -> None:
        discovery = CountingDiscovery(make_config(verify_disallowed_access=False))
        self.assertEqual(discovery.verify_direct_http_access("http://evil.test/x")["reason"], "outside_origin")


class FakeResponse:
    def __init__(self, body: bytes = b"data") -> None:
        self.status_code = 200
        self.headers = {"Content-Type": "application/pdf"}
        self.reason = "OK"
        self._body = body

    def iter_content(self, *_a: Any, **_k: Any) -> Any:
        yield self._body

    def iter_lines(self, *_a: Any, **_k: Any) -> Any:
        yield self._body

    def close(self) -> None:
        return None


class FakeSession:
    def __init__(self) -> None:
        self.headers: dict[str, str] = {}
        self.calls: list[str] = []

    def get(self, url: str, **_kwargs: Any) -> FakeResponse:
        self.calls.append(url)
        return FakeResponse()


def discovery_dict(**flags: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "url": f"{ORIGIN}/secret/a.pdf",
        "source_url": f"{ORIGIN}/",
        "discovery_method": "html_link",
        "scope_status": "internal",
        "robots_status": "allowed",
        "robots_disallowed": False,
        "http_status_code": None,
        "http_final_url": f"{ORIGIN}/secret/a.pdf",
        "crawl_status": "discovered",
        "depth": 1,
    }
    item.update(flags)
    return {"target_url": f"{ORIGIN}/", "robots": {"status": "success"}, "pages": [], "discovered_urls": [item]}


class CollectionStrictTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def collector(self, **overrides: Any) -> tuple[DataCollector, FakeSession]:
        config = CollectionConfig(
            storage_dir=str(Path(self.tmp.name) / "c"),
            output_file=str(Path(self.tmp.name) / "r.json"),
            request_delay_seconds=0,
            max_retries=0,
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[8000],
            **overrides,
        )
        session = FakeSession()
        return DataCollector(config, session=session), session

    def test_default_is_false_and_boolean_only(self) -> None:
        self.assertFalse(CollectionConfig().skip_robots_disallowed)
        with self.assertRaises(ValueError):
            CollectionConfig(skip_robots_disallowed="yes")  # type: ignore[arg-type]

    def test_default_mode_still_downloads_blocked_url(self) -> None:
        collector, session = self.collector()
        record = collector.collect(discovery_dict(robots_status="blocked", robots_disallowed=True))["resources"][0]
        self.assertEqual(record["collection_status"], "success")
        self.assertEqual(len(session.calls), 1)

    def test_strict_mode_skips_blocked_and_disallowed_without_request(self) -> None:
        for flags in ({"robots_status": "blocked"}, {"robots_disallowed": True}, {"robots_status": "blocked", "robots_disallowed": True}):
            with self.subTest(flags=flags):
                collector, session = self.collector(skip_robots_disallowed=True)
                record = collector.collect(discovery_dict(**flags))["resources"][0]
                self.assertEqual(record["collection_status"], "skipped")
                self.assertIn("robots", record["error"])
                self.assertEqual(session.calls, [])
                self.assertTrue(record["source_url"].endswith("/secret/a.pdf"))

    def test_strict_mode_still_downloads_allowed_url(self) -> None:
        collector, session = self.collector(skip_robots_disallowed=True)
        record = collector.collect(discovery_dict())["resources"][0]
        self.assertEqual(record["collection_status"], "success")
        self.assertEqual(len(session.calls), 1)

    def test_load_inherits_strict_mode_from_discovery_config(self) -> None:
        missing = str(Path(self.tmp.name) / "none.json")
        strict = CollectionConfig.load(missing, DiscoveryConfig(verify_disallowed_access=False))
        loose = CollectionConfig.load(missing, DiscoveryConfig())
        self.assertTrue(strict.skip_robots_disallowed)
        self.assertFalse(loose.skip_robots_disallowed)

    def test_load_explicit_value_wins_over_discovery(self) -> None:
        path = Path(self.tmp.name) / "c.json"
        path.write_text('{"skip_robots_disallowed": false}', encoding="utf-8")
        config = CollectionConfig.load(path, DiscoveryConfig(verify_disallowed_access=False))
        self.assertFalse(config.skip_robots_disallowed)


if __name__ == "__main__":
    unittest.main()
