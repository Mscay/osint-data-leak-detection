import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Iterator

import requests

from osint.collection import CollectionConfig, DataCollector


ORIGIN = "http://127.0.0.1:8000"


class FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        chunks: tuple[bytes, ...] | list[bytes] = (b"resource",),
        reason: str = "OK",
    ):
        self.status_code = status_code
        self.headers = headers or {"Content-Type": "application/pdf"}
        self.chunks = list(chunks)
        self.reason = reason
        self.closed = False

    def iter_content(self, *_args: Any, **_kwargs: Any) -> Iterator[bytes]:
        del _args, _kwargs
        yield from self.chunks

    def iter_lines(self, *_args: Any, **_kwargs: Any) -> Iterator[bytes | str]:
        del _args, _kwargs
        yield from self.chunks

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.headers = {}

    def get(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append((url, kwargs))
        if not self.responses:
            raise AssertionError(f"Unexpected request to {url}")
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


class CollectionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.config = CollectionConfig(
            storage_dir=str(Path(self.temp_dir.name) / "collected"),
            output_file=str(Path(self.temp_dir.name) / "collection_results.json"),
            request_delay_seconds=0,
            max_retries=0,
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[8000],
        )

    def make_collector(self, config=None, responses=()):
        return DataCollector(config or self.config, session=FakeSession(responses))

    @staticmethod
    def make_discovery(urls, pages=None):
        return {
            "target_url": f"{ORIGIN}/",
            "robots": {"status": "success"},
            "pages": pages or [],
            "discovered_urls": [
                {
                    "url": url,
                    "source_url": f"{ORIGIN}/documents.html",
                    "discovery_method": "html_link",
                    "scope_status": "internal",
                    "robots_status": "allowed",
                    "robots_disallowed": False,
                    "http_status_code": None,
                    "http_final_url": url,
                    "crawl_status": "discovered",
                    "depth": 1,
                }
                for url in urls
            ],
        }

    def response(
        self,
        mime: str,
        body: bytes = b"payload",
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> FakeResponse:
        response_headers = {"Content-Type": mime, **(headers or {})}
        return FakeResponse(status, response_headers, [body])

    def test_supported_resource_types_are_saved_and_traceable(self):
        examples = (
            ("report.html", "text/html", "html"),
            ("report.pdf", "application/pdf", "pdf"),
            (
                "report.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "docx",
            ),
            (
                "report.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "xlsx",
            ),
            ("report.csv", "text/csv", "csv"),
            ("report.json", "application/json", "json"),
            ("report.txt", "text/plain", "txt"),
        )
        for filename, mime, resource_type in examples:
            with self.subTest(resource_type=resource_type):
                url = f"{ORIGIN}/{filename}"
                discovery = self.make_discovery([url])
                collector = self.make_collector(
                    responses=[
                        self.response(
                            mime,
                            b"known-content",
                            headers={"Content-Length": "13"},
                        )
                    ]
                )

                result = collector.collect(discovery)
                record = result["resources"][0]

                self.assertEqual(record["collection_status"], "success")
                self.assertEqual(record["source_url"], url)
                self.assertEqual(record["discovered_from"], f"{ORIGIN}/documents.html")
                self.assertEqual(record["resource_type"], resource_type)
                self.assertEqual(record["content_type"], mime)
                self.assertEqual(record["file_size"], 13)
                self.assertEqual(Path(record["storage_path"]).read_bytes(), b"known-content")
                self.assertTrue(record["collected_at"].endswith("+00:00"))

    def test_http_errors_are_recorded_without_saving_response_body(self):
        for status in (403, 404, 500):
            with self.subTest(status=status):
                url = f"{ORIGIN}/missing.pdf"
                collector = self.make_collector(
                    responses=[self.response("text/html", b"error", status=status)]
                )

                record = collector.collect(self.make_discovery([url]))["resources"][0]

                self.assertEqual(record["collection_status"], "failed")
                self.assertEqual(record["http_status"], status)
                self.assertEqual(record["source_url"], url)
                self.assertIsNone(record["storage_path"])

    def test_timeout_and_connection_errors_are_recorded(self):
        for error in (
            requests.Timeout("slow response"),
            requests.ConnectionError("connection refused"),
        ):
            with self.subTest(error=type(error).__name__):
                collector = self.make_collector(responses=[error])

                record = collector.collect(
                    self.make_discovery([f"{ORIGIN}/report.pdf"])
                )["resources"][0]

                self.assertEqual(record["collection_status"], "failed")
                self.assertIsNone(record["http_status"])
                self.assertEqual(record["source_url"], f"{ORIGIN}/report.pdf")
                self.assertIsNotNone(record["collected_at"])

    def test_temporary_http_status_is_retried_within_request_budget(self):
        config = CollectionConfig(
            **{**self.config.__dict__, "max_retries": 1, "max_requests": 2}
        )
        collector = self.make_collector(config, [
            self.response("text/html", b"temporary failure", status=503),
            self.response("application/pdf", b"recovered"),
        ])

        record = collector.collect(
            self.make_discovery([f"{ORIGIN}/report.pdf"])
        )["resources"][0]

        self.assertEqual(record["collection_status"], "success")
        self.assertEqual(collector.request_count, 2)

    def test_same_scope_redirect_is_followed_after_robots_check(self):
        url = f"{ORIGIN}/old.pdf"
        collector = self.make_collector(responses=[
            FakeResponse(302, {"Location": "/new.pdf"}),
            FakeResponse(404, {}),
            self.response("application/pdf", b"redirected"),
        ])

        record = collector.collect(self.make_discovery([url]))["resources"][0]

        self.assertEqual(record["collection_status"], "success")
        self.assertEqual(record["final_url"], f"{ORIGIN}/new.pdf")
        self.assertEqual(collector.request_count, 3)

    def test_out_of_scope_redirect_and_redirect_loop_are_rejected(self):
        for response, expected in (
            (FakeResponse(302, {"Location": "https://outside.example/report.pdf"}), "outside"),
            (FakeResponse(302, {"Location": "/loop.pdf"}), "loop"),
        ):
            with self.subTest(expected=expected):
                collector = self.make_collector(responses=[response])

                if expected == "loop":
                    response.headers["Location"] = f"{ORIGIN}/report.pdf"
                    url = f"{ORIGIN}/report.pdf"
                else:
                    url = f"{ORIGIN}/report.pdf"
                record = collector.collect(self.make_discovery([url]))["resources"][0]

                self.assertEqual(record["collection_status"], "redirect_rejected")
                self.assertIsNotNone(record["http_status"])
                self.assertIsNone(record["storage_path"])

    def test_redirect_to_robots_disallowed_path_is_rejected(self):
        url = f"{ORIGIN}/redirect.pdf"
        collector = self.make_collector(responses=[
            FakeResponse(302, {"Location": "/private/report.pdf"}),
            FakeResponse(
                200,
                {"Content-Type": "text/plain"},
                [b"User-agent: *", b"Disallow: /private"],
            ),
        ])

        record = collector.collect(self.make_discovery([url]))["resources"][0]

        self.assertEqual(record["collection_status"], "redirect_rejected")
        self.assertIn("robots.txt", record["error"])
        self.assertEqual(collector.request_count, 2)

    def test_robots_disallowed_initial_url_is_attempted_and_preserved(self):
        url = f"{ORIGIN}/restricted/report.pdf"
        discovery = self.make_discovery([url])
        discovery["discovered_urls"][0]["robots_disallowed"] = True
        discovery["discovered_urls"][0]["robots_status"] = "blocked"
        collector = self.make_collector(
            responses=[self.response("application/pdf", b"public test resource")]
        )

        record = collector.collect(discovery)["resources"][0]

        self.assertEqual(record["collection_status"], "success")
        self.assertTrue(record["robots_disallowed"])
        self.assertEqual(record["robots_status"], "blocked")

    def test_robots_disallowed_http_error_is_still_recorded(self):
        url = f"{ORIGIN}/restricted/forbidden.pdf"
        discovery = self.make_discovery([url])
        discovery["discovered_urls"][0]["robots_disallowed"] = True
        discovery["discovered_urls"][0]["robots_status"] = "blocked"
        collector = self.make_collector(
            responses=[self.response("text/html", b"forbidden", status=403)]
        )

        record = collector.collect(discovery)["resources"][0]

        self.assertEqual(record["collection_status"], "failed")
        self.assertEqual(record["http_status"], 403)
        self.assertTrue(record["robots_disallowed"])

    def test_mime_takes_precedence_over_extension_and_extension_can_fill_missing_mime(self):
        mismatch_url = f"{ORIGIN}/not-a-pdf.pdf"
        no_extension_url = f"{ORIGIN}/download"
        collector = self.make_collector(responses=[
            self.response("text/html", b"<html>not a PDF</html>"),
            self.response("application/pdf", b"%PDF-1.0"),
        ])
        result = collector.collect(self.make_discovery([mismatch_url, no_extension_url]))

        self.assertEqual(result["resources"][0]["resource_type"], "html")
        self.assertEqual(Path(result["resources"][0]["storage_path"]).suffix, ".html")
        self.assertEqual(result["resources"][1]["resource_type"], "pdf")
        self.assertEqual(Path(result["resources"][1]["storage_path"]).suffix, ".pdf")

    def test_unknown_type_is_skipped(self):
        collector = self.make_collector(
            responses=[self.response("application/x-unknown", b"unknown")]
        )

        record = collector.collect(
            self.make_discovery([f"{ORIGIN}/blob.unknown"])
        )["resources"][0]

        self.assertEqual(record["collection_status"], "skipped")
        self.assertEqual(record["http_status"], 200)
        self.assertIsNone(record["storage_path"])

    def test_plain_text_csv_extension_is_classified_as_csv(self):
        collector = self.make_collector(
            responses=[self.response("text/plain", b"a,b\n1,2")]
        )

        record = collector.collect(
            self.make_discovery([f"{ORIGIN}/table.csv"])
        )["resources"][0]

        self.assertEqual(record["resource_type"], "csv")
        self.assertEqual(record["file_name"], "table.csv")

    def test_per_file_and_total_byte_limits_remove_partial_files(self):
        too_big_config = CollectionConfig(
            **{
                **self.config.__dict__,
                "max_file_size_bytes": 4,
                "max_total_size_bytes": 20,
            }
        )
        collector = self.make_collector(
            too_big_config,
            [self.response("application/pdf", b"12345")],
        )
        record = collector.collect(
            self.make_discovery([f"{ORIGIN}/large.pdf"])
        )["resources"][0]

        self.assertEqual(record["collection_status"], "too_large")
        self.assertEqual(record["file_size"], 5)
        self.assertEqual(list(Path(self.temp_dir.name).rglob("*.part")), [])
        self.assertEqual(list(Path(self.temp_dir.name).rglob("*.pdf")), [])

        total_config = CollectionConfig(
            **{
                **self.config.__dict__,
                "max_file_size_bytes": 20,
                "max_total_size_bytes": 3,
            }
        )
        total_collector = self.make_collector(
            total_config,
            [self.response("application/pdf", b"1234")],
        )
        total_record = total_collector.collect(
            self.make_discovery([f"{ORIGIN}/total.pdf"])
        )["resources"][0]
        self.assertEqual(total_record["collection_status"], "too_large")
        self.assertEqual(total_collector.total_size_bytes, 0)

    def test_total_limit_accounts_for_previously_saved_resources(self):
        config = CollectionConfig(
            **{
                **self.config.__dict__,
                "max_file_size_bytes": 10,
                "max_total_size_bytes": 3,
            }
        )
        collector = self.make_collector(config, [
            self.response("application/pdf", b"12"),
            self.response("application/pdf", b"34"),
        ])
        records = collector.collect(self.make_discovery([
            f"{ORIGIN}/first.pdf",
            f"{ORIGIN}/second.pdf",
        ]))["resources"]

        self.assertEqual(records[0]["collection_status"], "success")
        self.assertEqual(records[1]["collection_status"], "too_large")
        self.assertEqual(collector.total_size_bytes, 2)
        self.assertEqual(records[1]["file_size"], 2)

    def test_content_length_limit_is_checked_before_streaming(self):
        config = CollectionConfig(
            **{**self.config.__dict__, "max_file_size_bytes": 3}
        )
        collector = self.make_collector(
            config,
            [
                self.response(
                    "application/pdf",
                    b"123",
                    headers={"Content-Length": "4"},
                )
            ],
        )

        record = collector.collect(
            self.make_discovery([f"{ORIGIN}/large.pdf"])
        )["resources"][0]

        self.assertEqual(record["collection_status"], "too_large")
        self.assertEqual(record["content_length"], 4)
        self.assertEqual(record["file_size"], 0)

    def test_duplicate_file_names_are_not_overwritten(self):
        urls = [f"{ORIGIN}/first/report.pdf", f"{ORIGIN}/second/report.pdf"]
        collector = self.make_collector(responses=[
            self.response("application/pdf", b"first"),
            self.response("application/pdf", b"second"),
        ])

        records = collector.collect(self.make_discovery(urls))["resources"]

        self.assertEqual([record["collection_status"] for record in records], ["success", "success"])
        self.assertNotEqual(records[0]["storage_path"], records[1]["storage_path"])
        self.assertEqual(Path(records[0]["storage_path"]).read_bytes(), b"first")
        self.assertEqual(Path(records[1]["storage_path"]).read_bytes(), b"second")

    def test_file_name_is_sanitized_and_reserved_names_are_avoided(self):
        collector = self.make_collector(
            responses=[self.response("application/pdf", b"safe")]
        )

        record = collector.collect(
            self.make_discovery([f"{ORIGIN}/../../CON.pdf"])
        )["resources"][0]

        self.assertEqual(record["collection_status"], "success")
        self.assertEqual(record["file_name"], "_CON.pdf")
        self.assertEqual(Path(record["storage_path"]).parent.name, "documents")

    def test_discovery_pages_are_joined_and_non_internal_urls_are_excluded(self):
        url = f"{ORIGIN}/report.pdf"
        discovery = self.make_discovery([url, "https://outside.example/file.pdf"])
        discovery["discovered_urls"][1]["scope_status"] = "external"
        discovery["pages"] = [{
            "requested_url": url,
            "final_url": url,
            "status_code": 200,
            "content_type": "application/pdf",
            "http_headers": {"content-length": "7"},
            "fetch_status": "skipped",
        }]
        collector = self.make_collector(responses=[self.response("application/pdf")])

        candidates = collector.select_candidates(discovery)

        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["http_status"], 200)
        self.assertEqual(candidates[0]["content_type"], "application/pdf")

    def test_unknown_robots_policy_does_not_exclude_robots_probe_by_itself(self):
        unknown_url = f"{ORIGIN}/unknown.pdf"
        probe_url = f"{ORIGIN}/probe.pdf"
        discovery = self.make_discovery([unknown_url, probe_url])
        discovery["discovered_urls"][0]["robots_status"] = "unknown"
        discovery["discovered_urls"][1]["discovery_method"] = "robots_probe"
        discovery["discovered_urls"][1]["robots_status"] = "blocked"
        discovery["discovered_urls"][1]["robots_disallowed"] = True
        collector = self.make_collector(
            responses=[self.response("application/pdf", b"probe resource")]
        )

        records = collector.collect(discovery)["resources"]

        self.assertEqual([item["collection_status"] for item in records], ["skipped", "success"])
        self.assertTrue(records[1]["robots_disallowed"])
        self.assertEqual(records[1]["discovery_method"], "robots_probe")
        self.assertEqual(collector.request_count, 1)

    def test_missing_robots_file_is_not_treated_as_unknown(self):
        url = f"{ORIGIN}/report.pdf"
        discovery = self.make_discovery([url])
        discovery["robots"] = {"status": "missing"}
        discovery["discovered_urls"][0]["robots_status"] = "unknown"
        collector = self.make_collector(
            responses=[self.response("application/pdf", b"resource")]
        )

        record = collector.collect(discovery)["resources"][0]

        self.assertEqual(record["robots_status"], "missing")
        self.assertEqual(record["collection_status"], "success")
    def test_collection_request_budget_and_download_limit_are_enforced(self):
        urls = [f"{ORIGIN}/one.pdf", f"{ORIGIN}/two.pdf"]
        config = CollectionConfig(
            **{**self.config.__dict__, "max_requests": 1}
        )
        collector = self.make_collector(
            config,
            [self.response("application/pdf", b"one")],
        )

        records = collector.collect(self.make_discovery(urls))["resources"]

        self.assertLessEqual(collector.request_count, 1)
        self.assertEqual(records[0]["collection_status"], "success")
        self.assertEqual(records[1]["collection_status"], "failed")
        self.assertIn("budget", records[1]["error"])

        download_config = CollectionConfig(
            **{**self.config.__dict__, "max_downloads": 1}
        )
        download_collector = self.make_collector(
            download_config,
            [self.response("application/pdf", b"one")],
        )
        download_records = download_collector.collect(
            self.make_discovery(urls)
        )["resources"]
        self.assertEqual(download_records[1]["collection_status"], "skipped")
        self.assertEqual(download_collector.request_count, 1)

    def test_run_reads_discovery_json_and_writes_collection_json(self):
        source_url = f"{ORIGIN}/report.pdf"
        discovery_path = Path(self.temp_dir.name) / "discovery.json"
        discovery_path.write_text(
            json.dumps(self.make_discovery([source_url])),
            encoding="utf-8",
        )
        collector = self.make_collector(responses=[
            self.response("application/pdf", b"saved")
        ])
        output_path = Path(self.temp_dir.name) / "results.json"

        result = collector.run(discovery_path, output_path)

        self.assertTrue(output_path.exists())
        self.assertEqual(json.loads(output_path.read_text(encoding="utf-8")), result)
        self.assertEqual(result["resources"][0]["source_url"], source_url)

    def test_collection_config_validation(self):
        with self.assertRaises(ValueError):
            CollectionConfig(max_requests=0)
        with self.assertRaises(ValueError):
            CollectionConfig(max_retries=-1)
        with self.assertRaises(ValueError):
            CollectionConfig(allowed_ports=[70000])


if __name__ == "__main__":
    unittest.main()
