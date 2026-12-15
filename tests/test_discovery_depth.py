import unittest
from collections import deque
from types import SimpleNamespace
from urllib.robotparser import RobotFileParser

from osint.discovery import DiscoveryConfig, WebDiscovery


ORIGIN = "http://127.0.0.1:8000"
START_URL = f"{ORIGIN}/"
TARGET_URL = f"{ORIGIN}/target.html"


class StubDiscovery(WebDiscovery):
    def __init__(self, config, links=None):
        super().__init__(config)
        self.links = links or {}
        self.fetched_urls = []
        self.direct_checks = []

    def _get_with_scope_redirects(self, url, request_kind, **kwargs):
        self.request_count += 1
        return SimpleNamespace(text="")

    def read_robots(self, target_url):
        self.robots_url = f"{ORIGIN}/robots.txt"
        self.robot_state = "missing"

    def fetch_url(self, url):
        self.request_count += 1
        self.fetched_urls.append(url)
        return {
            "requested_url": url,
            "final_url": url,
            "status_code": 200,
            "content_type": "text/html",
            "fetch_status": "fetched",
            "error": None,
            "links_found": self.links.get(url, []),
            "content_hash": None,
        }

    def verify_direct_http_access(self, url, request_kind="direct_access_check"):
        self.request_count += 1
        self.direct_checks.append((url, request_kind))
        return {
            "http_accessible": True,
            "status_code": 200,
            "final_url": url,
            "content_type": "text/plain",
        }


class DiscoveryDepthTests(unittest.TestCase):
    def make_discovery(self, **config_overrides):
        config_values = {
            "max_depth": 1,
            "max_pages": 20,
            "max_requests": 100,
            "max_urls": 20,
            "request_delay_seconds": 0,
            "allow_unknown_robots": True,
            "probe_disallowed_paths": [],
        }
        config_values.update(config_overrides)
        config = DiscoveryConfig(**config_values)
        return StubDiscovery(config)

    def seed_discovered(self, discovery, url=TARGET_URL, depth=2):
        discovery.accepted_urls.add(url)
        discovery.discovered[url] = {
            "url": url,
            "source_url": f"{ORIGIN}/longer.html",
            "discovery_method": "html_link",
            "scope_status": "internal",
            "robots_status": "allowed",
            "crawl_status": "discovered",
            "depth": depth,
        }

    def update_candidate(self, discovery, method, depth):
        queue = deque()
        queued_urls = set()
        fetch_started_urls = set()
        source = f"{ORIGIN}/shorter.html" if method == "html_link" else f"{ORIGIN}/sitemap.xml"
        discovery._update_discovery_depth(
            TARGET_URL,
            source,
            method,
            depth,
            queue,
            queued_urls,
            fetch_started_urls,
        )
        return queue, queued_urls, fetch_started_urls

    def test_depth_decrease_enqueues_for_html_and_sitemap(self):
        for method in ("html_link", "sitemap"):
            with self.subTest(method=method):
                discovery = self.make_discovery()
                self.seed_discovered(discovery)

                queue, _, _ = self.update_candidate(discovery, method, 1)

                self.assertEqual(list(queue), [
                    (
                        TARGET_URL,
                        1,
                        f"{ORIGIN}/shorter.html" if method == "html_link" else f"{ORIGIN}/sitemap.xml",
                        method,
                    )
                ])
                self.assertEqual(discovery.discovered[TARGET_URL]["depth"], 1)
                self.assertEqual(discovery.discovered[TARGET_URL]["discovery_method"], method)

    def test_same_depth_repeated_does_not_enqueue_twice_or_consume_url_budget(self):
        discovery = self.make_discovery(max_urls=1)
        self.seed_discovered(discovery, depth=1)
        accepted_count = len(discovery.accepted_urls)
        queue = deque()
        queued_urls = set()
        fetch_started_urls = set()

        for _ in range(2):
            self.assertTrue(discovery._accept_internal_url(TARGET_URL))
            discovery._update_discovery_depth(
                TARGET_URL,
                f"{ORIGIN}/source.html",
                "html_link",
                1,
                queue,
                queued_urls,
                fetch_started_urls,
            )

        self.assertEqual(len(queue), 1)
        self.assertEqual(len(discovery.accepted_urls), accepted_count)

    def test_fetched_url_gets_shallower_depth_without_refetch(self):
        discovery = self.make_discovery()
        self.seed_discovered(discovery)
        discovery.pages.append({
            "requested_url": TARGET_URL,
            "final_url": TARGET_URL,
            "depth": 2,
        })
        queue = deque()
        fetch_started_urls = {TARGET_URL}
        discovery._update_discovery_depth(
            TARGET_URL,
            f"{ORIGIN}/sitemap.xml",
            "sitemap",
            1,
            queue,
            set(),
            fetch_started_urls,
        )

        self.assertEqual(discovery.discovered[TARGET_URL]["depth"], 1)
        self.assertEqual(discovery.pages[0]["depth"], 1)
        self.assertEqual(len(queue), 0)

    def test_robots_disallowed_candidate_is_not_queued(self):
        discovery = self.make_discovery()
        self.seed_discovered(discovery)
        parser = RobotFileParser()
        parser.parse(["User-agent: *", "Disallow: /target.html"])
        discovery.robot_parser = parser
        discovery.robot_state = "success"
        discovery.robot_rules = ["/target.html"]

        queue, _, _ = self.update_candidate(discovery, "html_link", 1)

        self.assertEqual(len(queue), 0)
        self.assertEqual(discovery.discovered[TARGET_URL]["depth"], 1)

    def test_max_pages_and_max_requests_remain_enforced(self):
        for overrides in (
            {"max_pages": 1, "max_requests": 20},
            {"max_pages": 20, "max_requests": 1},
        ):
            with self.subTest(overrides=overrides):
                discovery = self.make_discovery(**overrides)
                discovery.links[START_URL] = [TARGET_URL]

                discovery.discover(START_URL)

                self.assertEqual(len(discovery.pages), 1)
                self.assertEqual(discovery.fetched_urls, [START_URL])
                self.assertLessEqual(discovery.request_count, overrides["max_requests"])

    def test_robots_probe_keeps_separate_request_kind_and_is_not_crawled(self):
        discovery = self.make_discovery(probe_disallowed_paths=["/target.html"])

        def read_robots(target_url):
            discovery.robots_url = f"{ORIGIN}/robots.txt"
            discovery.robot_state = "success"
            parser = RobotFileParser()
            parser.parse(["User-agent: *", "Disallow: /target.html"])
            discovery.robot_parser = parser
            discovery.robot_rules = ["/target.html"]

        discovery.read_robots = read_robots
        discovery.links[START_URL] = [TARGET_URL]

        discovery.discover(START_URL)

        self.assertEqual(
            [kind for _, kind in discovery.direct_checks],
            ["robots_probe"],
        )
        self.assertEqual(discovery.fetched_urls, [START_URL])
        self.assertNotIn(TARGET_URL, discovery.fetched_urls)


if __name__ == "__main__":
    unittest.main()
