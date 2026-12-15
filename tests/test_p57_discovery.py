"""P57: URL rác, tài nguyên trong trang, sitemap lồng/dự phòng, giới hạn thời gian khám phá, thống kê loại lỗi."""
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from osint import pipeline as pl, site_scan as ss
from osint.discovery import DiscoveryConfig, WebDiscovery
from osint.progress import StageTracker
from osint.report.html_report import scan_limit_notes

ORIGIN = "http://127.0.0.1:8000"
START = f"{ORIGIN}/"


def cfg(**kw):
    values = dict(max_depth=3, max_pages=50, max_requests=200, max_urls=200, request_delay_seconds=0,
                  allow_unknown_robots=True, probe_disallowed_paths=[])
    values.update(kw)
    return DiscoveryConfig(**values)


def response(text, url=START, status=200, ctype="text/html; charset=utf-8"):
    return SimpleNamespace(text=text, content=text.encode(), status_code=status, url=url,
                           headers={"Content-Type": ctype}, close=lambda: None)


class PageDiscovery(WebDiscovery):
    """Trả HTML/XML cố định theo URL; không dùng mạng."""

    def __init__(self, config, pages=None, robots_state="missing"):
        super().__init__(config)
        self.pages_map = pages or {}
        self.state = robots_state
        self.requested = []

    def read_robots(self, target_url):
        self.robots_url = f"{ORIGIN}/robots.txt"
        self.robot_state = self.state
        self._robots_text = ""

    def _get_with_scope_redirects(self, url, request_kind, **kwargs):
        self.request_count += 1
        self.requested.append((url, request_kind))
        item = self.pages_map.get(url)
        if item is None:
            return response("", url, 404)
        if isinstance(item, SimpleNamespace):
            return item
        text, ctype = item if isinstance(item, tuple) else (item, "text/html")
        return response(text, url, 200, ctype)


HTML = """<html><head>
<link rel="stylesheet" href="/a.css"><link rel="icon" href="/f.ico"><link rel="alternate" href="/feed.xml">
<script src="/js/config.js"></script><script src="/js/${name}.js"></script>
</head><body>
<a href="/page2.html">p2</a><a href="/x/${id}">g</a><a href="/y/{{item}}">g2</a>
<a href="/sitemap.xml?p_l_id=1">sm</a><a href="/z/undefined">u</a><a href="mailto:a@b.c">m</a>
<iframe src="/frame.html"></iframe><embed src="/doc/a.pdf"><object data="/doc/b.docx"></object>
<video><source src="/media/v.mp4"></video><map><area href="/area.html"></map>
<img src="/img/a.png"><a href="http://other.example/x">ext</a>
<iframe src="https://other.example/embed"></iframe>
</body></html>"""


class GarbageUrlTests(unittest.TestCase):
    def test_garbage_detection(self):
        bad = ["/x/${id}", "/y/{{item}}", "/a/<%= x %>", "/p/%24%7Bid%7D", "/a/[object Object]",
               "/a/sitemap.xml?p_l_id=1", "/sitemap.xml?x=1", "/a/undefined", "/a/null/"]
        for url in bad:
            self.assertTrue(WebDiscovery.is_garbage_url(url), url)
        good = ["/sitemap.xml", "/a/b.html?id=3", "/tin-tuc/undefined-behaviour", "/x/y", ""]
        for url in good:
            self.assertFalse(WebDiscovery.is_garbage_url(url), url)

    def test_links_filtered_in_fetch(self):
        d = PageDiscovery(cfg(), {START: HTML})
        links = d.fetch_url(START)["links_found"]
        self.assertIn(f"{ORIGIN}/page2.html", links)
        for link in links:
            self.assertNotIn("${", link)
            self.assertNotIn("{{", link)
            self.assertNotIn("sitemap.xml", link)
            self.assertFalse(link.endswith("/undefined"))


class ResourceTests(unittest.TestCase):
    def test_off_by_default(self):
        d = PageDiscovery(cfg(), {START: HTML})
        self.assertNotIn("resources_found", d.fetch_url(START))

    def test_extracted_when_enabled(self):
        d = PageDiscovery(cfg(extract_resources=True), {START: HTML})
        res = d.fetch_url(START)["resources_found"]
        for expected in ("/js/config.js", "/feed.xml", "/frame.html", "/doc/a.pdf", "/doc/b.docx", "/media/v.mp4", "/area.html"):
            self.assertIn(ORIGIN + expected, res)
        self.assertIn("https://other.example/embed", res)
        for unwanted in ("/a.css", "/f.ico", "/img/a.png"):
            self.assertNotIn(ORIGIN + unwanted, res)
        self.assertFalse([r for r in res if "${" in r or r.startswith("mailto")])

    def test_resources_recorded_not_crawled(self):
        d = PageDiscovery(cfg(extract_resources=True), {START: HTML})
        result = d.discover(START)
        by_url = {i["url"]: i for i in result["discovered_urls"]}
        pdf = by_url[f"{ORIGIN}/doc/a.pdf"]
        self.assertEqual(pdf["discovery_method"], "html_resource")
        self.assertEqual(pdf["scope_status"], "internal")
        self.assertEqual(pdf["crawl_status"], "discovered")
        self.assertEqual(by_url["https://other.example/embed"]["scope_status"], "external")
        fetched = [u for u, kind in d.requested if kind == "page"]
        self.assertNotIn(f"{ORIGIN}/doc/a.pdf", fetched)
        self.assertNotIn(f"{ORIGIN}/frame.html", fetched)
        self.assertIn(f"{ORIGIN}/page2.html", fetched)  # liên kết <a> vẫn được duyệt

    def test_resources_respect_url_budget(self):
        d = PageDiscovery(cfg(extract_resources=True, max_urls=3), {START: HTML})
        result = d.discover(START)
        self.assertTrue(result["summary"]["url_budget_exhausted"])
        self.assertTrue(any(i["crawl_status"] == "url_limit" for i in result["discovered_urls"]))


SITEMAP_INDEX = ('<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                 f'<sitemap><loc>{ORIGIN}/sm1.xml</loc></sitemap><sitemap><loc>{ORIGIN}/sm2.xml</loc></sitemap></sitemapindex>')


def urlset(*paths):
    body = "".join(f"<url><loc>{ORIGIN}{p}</loc></url>" for p in paths)
    return f'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{body}</urlset>'


class SitemapTests(unittest.TestCase):
    def test_sitemap_index_is_recursive(self):
        pages = {
            f"{ORIGIN}/sitemap.xml": (SITEMAP_INDEX, "application/xml"),
            f"{ORIGIN}/sm1.xml": (urlset("/a.html", "/b.html"), "application/xml"),
            f"{ORIGIN}/sm2.xml": (urlset("/c.html", "/x/${id}"), "text/xml"),
        }
        d = PageDiscovery(cfg(), pages)
        urls = d.parse_sitemap(f"{ORIGIN}/sitemap.xml")
        self.assertEqual(sorted(urls), [f"{ORIGIN}/{n}.html" for n in "abc"])  # không có sitemap con, không có URL rác

    def test_max_sitemaps_limit(self):
        pages = {f"{ORIGIN}/sitemap.xml": (SITEMAP_INDEX, "application/xml"),
                 f"{ORIGIN}/sm1.xml": (urlset("/a.html"), "application/xml"),
                 f"{ORIGIN}/sm2.xml": (urlset("/b.html"), "application/xml")}
        d = PageDiscovery(cfg(max_sitemaps=2), pages)
        urls = d.parse_sitemap(f"{ORIGIN}/sitemap.xml")
        self.assertEqual(urls, [f"{ORIGIN}/a.html"])
        self.assertEqual(sum(1 for _, k in d.requested if k == "sitemap"), 2)

    def test_depth_limit_stops_cycles(self):
        loop = ('<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                f'<sitemap><loc>{ORIGIN}/sitemap.xml</loc></sitemap></sitemapindex>')
        d = PageDiscovery(cfg(max_sitemaps=50), {f"{ORIGIN}/sitemap.xml": (loop, "application/xml")})
        self.assertEqual(d.parse_sitemap(f"{ORIGIN}/sitemap.xml"), [])
        self.assertLessEqual(sum(1 for _, k in d.requested if k == "sitemap"), 3)

    def run_discover(self, fallback, state="missing"):
        pages = {START: "<html><body><a href='/p.html'>p</a></body></html>",
                 f"{ORIGIN}/p.html": "<html></html>",
                 f"{ORIGIN}/sitemap.xml": (urlset("/hidden.html"), "application/xml")}
        d = PageDiscovery(cfg(sitemap_fallback=fallback), pages, robots_state=state)
        result = d.discover(START)
        return d, {i["url"]: i for i in result["discovered_urls"]}

    def test_fallback_reads_default_sitemap(self):
        d, by_url = self.run_discover(True)
        self.assertIn((f"{ORIGIN}/sitemap.xml", "sitemap"), d.requested)
        self.assertEqual(by_url[f"{ORIGIN}/hidden.html"]["discovery_method"], "sitemap")

    def test_no_fallback_by_default(self):
        d, by_url = self.run_discover(False)
        self.assertNotIn((f"{ORIGIN}/sitemap.xml", "sitemap"), d.requested)
        self.assertNotIn(f"{ORIGIN}/hidden.html", by_url)

    def test_fallback_also_when_robots_unreadable(self):
        d, by_url = self.run_discover(True, state="error")
        self.assertIn(f"{ORIGIN}/hidden.html", by_url)


class TimeLimitAndErrorTests(unittest.TestCase):
    def make(self, **kw):
        class Slow(PageDiscovery):
            def fetch_url(inner, url):
                time.sleep(0.06)
                inner.requested.append((url, "page"))
                n = int(url.rsplit("/", 1)[-1].replace("p", "").replace(".html", "") or 0) if "p" in url.rsplit("/", 1)[-1] else 0
                nxt = [f"{ORIGIN}/p{n + 1}.html"]
                return {"requested_url": url, "final_url": url, "status_code": 200, "content_type": "text/html",
                        "fetch_status": "fetched", "error": None, "links_found": nxt, "content_hash": None}
        return Slow(cfg(**kw))

    def test_time_limit_stops_and_reports(self):
        d = self.make(max_seconds=0.15, max_pages=100)
        result = d.discover(START)
        s = result["summary"]
        self.assertTrue(s["time_limit_reached"])
        self.assertEqual(s["max_seconds"], 0.15)
        self.assertGreaterEqual(s["pages_fetched"], 1)
        self.assertLess(s["pages_fetched"], 20)
        self.assertGreater(s["elapsed_seconds"], 0)
        self.assertGreaterEqual(len(result["discovered_urls"]), s["pages_fetched"])

    def test_no_limit_by_default(self):
        d = self.make(max_pages=3)
        s = d.discover(START)["summary"]
        self.assertFalse(s["time_limit_reached"])
        self.assertIsNone(s["max_seconds"])
        self.assertEqual(s["pages_fetched"], 3)

    def test_invalid_time_limits(self):
        for bad in (0, -1, True, "5"):
            with self.assertRaises(ValueError):
                DiscoveryConfig(max_seconds=bad)
        with self.assertRaises(ValueError):
            DiscoveryConfig(max_sitemaps=0)

    def test_error_kinds_counted(self):
        errors = {f"{ORIGIN}/a.html": "HTTP_404", f"{ORIGIN}/b.html": "HTTP_404", f"{ORIGIN}/c.html": "timeout",
                  f"{ORIGIN}/d.html": "Max retries exceeded", f"{ORIGIN}/e.html": "redirect_loop"}

        class Failing(PageDiscovery):
            def fetch_url(inner, url):
                err = errors.get(url)
                return {"requested_url": url, "final_url": url, "status_code": None if err == "timeout" else 200,
                        "content_type": "text/html", "fetch_status": "failed" if err else "fetched", "error": err,
                        "links_found": list(errors) if url == START else [], "content_hash": None}
        events = []
        d = Failing(cfg())
        d.progress = SimpleNamespace(emit=lambda stage, **f: events.append(f))
        s = d.discover(START)["summary"]
        self.assertEqual(s["error_kinds"], {"HTTP 404": 2, "hết thời gian chờ": 1, "lỗi kết nối": 1, "chuyển hướng bị từ chối": 1})
        self.assertEqual(s["pages_failed"], 5)
        self.assertTrue(events and events[-1]["error_kinds"]["HTTP 404"] == 2)
        self.assertEqual(events[-1]["last_error"], d.last_error)

    def test_state_resets_between_runs(self):
        d = self.make(max_seconds=0.1, max_pages=100)
        d.discover(START)
        self.assertTrue(d.time_limit_reached)
        d.config.max_seconds = None
        d.config.max_pages = 2
        s = d.discover(START)["summary"]
        self.assertFalse(s["time_limit_reached"])
        self.assertEqual(s["pages_failed"], 0)


class PanelAndReportTests(unittest.TestCase):
    def test_panel_shows_error_kinds(self):
        tracker = StageTracker()
        tracker.update({"stage": "discovery", "time": 1.0, "pages": 10, "found": 40, "queued": 5, "errors": 4,
                        "error_kinds": {"HTTP 404": 3, "hết thời gian chờ": 1}, "last_error": "HTTP 404"})
        detail = tracker.view("discovery", 2.0).detail
        self.assertIn("4 lỗi", detail)
        self.assertIn("3× HTTP 404", detail)
        self.assertIn("1× hết thời gian chờ", detail)
        self.assertIn("gần nhất: HTTP 404", detail)

    def test_panel_without_kinds_unchanged(self):
        tracker = StageTracker()
        tracker.update({"stage": "discovery", "time": 1.0, "pages": 1, "found": 2, "queued": 0, "errors": 0})
        self.assertEqual(tracker.view("discovery", 2.0).detail, "1 trang đã đọc · 2 URL tìm thấy")

    def test_report_note(self):
        notes = scan_limit_notes({"result": {"discovery_time_limit_reached": True}})
        self.assertTrue(any("hết thời gian khám phá" in n for n in notes))
        self.assertEqual(scan_limit_notes({"result": {}}), [])


class ConfigPlumbingTests(unittest.TestCase):
    def test_build_configs_unlimited(self):
        d, _ = ss.build_configs(START, Path("x"), unlimited=True, max_discovery_seconds=600)
        self.assertTrue(d.extract_resources)
        self.assertTrue(d.sitemap_fallback)
        self.assertEqual(d.max_seconds, 600)

    def test_build_configs_limited_unchanged(self):
        d, _ = ss.build_configs(START, Path("x"), max_discovery_seconds=600)
        self.assertFalse(d.extract_resources)
        self.assertFalse(d.sitemap_fallback)
        self.assertIsNone(d.max_seconds)

    def test_build_configs_validates(self):
        for bad in (0, -5, True, "10"):
            with self.assertRaises(ss.ScanInputError):
                ss.build_configs(START, Path("x"), unlimited=True, max_discovery_seconds=bad)

    def run_pipe(self, tmp, **kw):
        seen = {}

        def scan(url, out_root, **kwargs):
            seen.update(kwargs)
            raise ss.ScanInputError("stop here")
        with self.assertRaises(pl.PipelineError):
            pl.run_pipeline("http://example.org/", Path(tmp), scan=scan, **kw)
        return seen

    def test_pipeline_forwards_only_when_unlimited(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_pipe(tmp, unlimited=True, max_discovery_seconds=900)["max_discovery_seconds"], 900)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertNotIn("max_discovery_seconds", self.run_pipe(tmp, unlimited=True))
        with tempfile.TemporaryDirectory() as tmp:
            self.assertNotIn("max_discovery_seconds", self.run_pipe(tmp, max_discovery_seconds=900))

    def test_scan_info_records_limit(self):
        summary = {"discovery": {"time_limit_reached": True, "max_seconds": 900, "error_kinds": {"HTTP 404": 2}}, "collection": {}}
        info = pl.build_scan_info(START, summary, unlimited=True, max_pages=1, max_depth=1, delay=1.0, max_downloads=1)
        self.assertEqual(info["config"]["max_discovery_seconds"], 900)
        self.assertTrue(info["result"]["discovery_time_limit_reached"])
        self.assertEqual(info["result"]["discovery_error_kinds"], {"HTTP 404": 2})


if __name__ == "__main__":
    unittest.main()
