"""P47 – robots.txt và sitemap khai báo trong đó chỉ được tải MỘT lần cho cả lượt khám phá (trước đây tải lại sau mỗi trang)."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from typing import Any

from osint.discovery import DiscoveryConfig, WebDiscovery

ORIGIN = "http://127.0.0.1:8000"
ROBOTS = f"User-agent: *\nDisallow: /secret/\nSitemap: {ORIGIN}/sitemap.xml\n"
SITEMAP = (
    '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
    f"<url><loc>{ORIGIN}/from-sitemap.html</loc></url></urlset>"
)


class FakeDiscovery(WebDiscovery):
    def __init__(self, config: DiscoveryConfig) -> None:
        super().__init__(config)
        self.requested: list[str] = []

    def _get_with_scope_redirects(self, url: str, request_kind: str, **kwargs: Any) -> Any:
        self.request_count += 1
        self.requested.append(url)
        if url.endswith("/robots.txt"):
            return SimpleNamespace(url=url, status_code=200, headers={"Content-Type": "text/plain"}, text=ROBOTS)
        if url.endswith("/sitemap.xml"):
            return SimpleNamespace(url=url, status_code=200, headers={"Content-Type": "application/xml"}, text=SITEMAP)
        return SimpleNamespace(url=url, status_code=200, headers={"Content-Type": "text/html"}, text="")

    def fetch_url(self, url: str) -> dict[str, Any]:
        self.request_count += 1
        links = [f"{ORIGIN}/a.html", f"{ORIGIN}/b.html", f"{ORIGIN}/c.html"] if url == f"{ORIGIN}/" else []
        return {
            "requested_url": url, "final_url": url, "status_code": 200, "content_type": "text/html",
            "fetch_status": "fetched", "error": None, "links_found": links, "content_hash": None,
        }


class RobotsOnceTests(unittest.TestCase):
    def _run(self) -> FakeDiscovery:
        config = DiscoveryConfig(
            max_depth=2, max_pages=20, max_requests=100, max_urls=20, request_delay_seconds=0, probe_disallowed_paths=[]
        )
        discovery = FakeDiscovery(config)
        discovery.discover(f"{ORIGIN}/")
        return discovery

    def test_robots_and_sitemap_fetched_once(self) -> None:
        discovery = self._run()
        self.assertEqual(sum(1 for u in discovery.requested if u.endswith("/robots.txt")), 1)
        self.assertEqual(sum(1 for u in discovery.requested if u.endswith("/sitemap.xml")), 1)

    def test_sitemap_urls_still_discovered(self) -> None:
        discovery = self._run()
        self.assertIn(f"{ORIGIN}/from-sitemap.html", discovery.discovered)
        self.assertEqual(discovery.discovered[f"{ORIGIN}/from-sitemap.html"]["discovery_method"], "sitemap")

    def test_second_discover_call_rereads_robots_and_sitemap(self) -> None:
        discovery = self._run()
        discovery.requested.clear()
        discovery.discover(f"{ORIGIN}/")
        self.assertEqual(sum(1 for u in discovery.requested if u.endswith("/robots.txt")), 1)
        self.assertEqual(sum(1 for u in discovery.requested if u.endswith("/sitemap.xml")), 1)


if __name__ == "__main__":
    unittest.main()
