import contextlib
import gzip
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
import urllib3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import call, patch


ROOT = pathlib.Path(__file__).resolve().parents[1]
API_PATH = ROOT / "app" / "cortex_assessment.py"
XQL_PATH = ROOT / "app" / "xql.py"
sys.path.insert(0, str(ROOT / "app"))
import cortex_api

with tempfile.TemporaryDirectory() as temp_dir:
    env_file = pathlib.Path(temp_dir) / ".env"
    env_file.write_text(
        "CORTEX_API_KEY=test-key\n"
        "CORTEX_API_KEY_ID=10\n"
        "CORTEX_FQDN=https://tenant.example\n",
        encoding="utf-8",
    )
    with patch.dict(os.environ, {"CORTEX_ENV_FILE": str(env_file)}):
        spec = importlib.util.spec_from_file_location("cortex_assessment_retry_tests", API_PATH)
        cortex_assessment = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cortex_assessment)
        xql_spec = importlib.util.spec_from_file_location("xql_retry_tests", XQL_PATH)
        xql = importlib.util.module_from_spec(xql_spec)
        xql_spec.loader.exec_module(xql)


class FakeResponse:
    def __init__(self, reply, status=200, content_encoding=None, headers=None):
        self.payload = json.dumps({"reply": reply}).encode()
        self.status = status
        self.reason = "Test response"
        if content_encoding == "gzip":
            self.payload = gzip.compress(self.payload)
        self.headers = {"Content-Encoding": content_encoding} if content_encoding else {}
        self.headers.update(headers or {})

    def read(self, decode_content=False):
        return self.payload

    def release_conn(self):
        pass


class CortexApiRetryTests(unittest.TestCase):
    def test_api_uses_orjson_body_and_reuses_keep_alive_connection(self):
        class KeepAliveHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            client_ports = []
            request_bodies = []

            def do_POST(self):
                length = int(self.headers["Content-Length"])
                self.request_bodies.append(self.rfile.read(length))
                self.client_ports.append(self.client_address[1])
                payload = b'{"reply":{"ok":true}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), KeepAliveHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        try:
            results = [
                cortex_api.post_json(
                    f"http://127.0.0.1:{server.server_port}",
                    "test-id",
                    "test-key",
                    "/api",
                    {"page": page},
                    logger=lambda message: None,
                )
                for page in (1, 2)
            ]
        finally:
            server.shutdown()
            server.server_close()
            server_thread.join()
            cortex_api.HTTP_POOL.clear()

        self.assertEqual(results, [(200, {"reply": {"ok": True}})] * 2)
        self.assertEqual(
            KeepAliveHandler.request_bodies,
            [b'{"page":1}', b'{"page":2}'],
        )
        self.assertEqual(len(KeepAliveHandler.client_ports), 2)
        self.assertEqual(len(set(KeepAliveHandler.client_ports)), 1)

    def test_xql_start_network_failure_is_not_retried(self):
        with patch.object(cortex_api, "_headers", return_value={}), patch.object(
            cortex_api.HTTP_POOL,
            "request",
            side_effect=urllib3.exceptions.ProtocolError("connection reset"),
        ) as request, contextlib.redirect_stdout(io.StringIO()):
            status, response = xql._api(
                "/public_api/v1/xql/start_xql_query/",
                {"request_data": {"query": "dataset = xdr_data | limit 1"}},
                retry_network_errors=False,
                retry_server_errors=False,
            )

        self.assertEqual(status, 0)
        self.assertIn("failed after 1 attempt(s)", response)
        request.assert_called_once()

    def test_xql_query_start_is_not_replayed_after_ambiguous_network_failure(self):
        results = [
            (200, {"reply": "query-id"}),
            (200, {"reply": {"status": "SUCCESS", "results": {"data": []}}}),
        ]
        with patch.object(xql, "_api", side_effect=results) as api, patch.object(
            xql.time, "sleep"
        ):
            status, rows, error = xql.run_xql("dataset = xdr_data | limit 1")

        self.assertEqual((status, rows, error), ("SUCCESS", [], ""))
        self.assertEqual(
            api.call_args_list[0].kwargs,
            {"retry_network_errors": False, "retry_server_errors": False},
        )

    def test_api_requests_and_decodes_gzip_response(self):
        response = FakeResponse({"ok": True}, content_encoding="gzip")
        output = io.StringIO()
        with patch.object(cortex_api.HTTP_POOL, "request", return_value=response), contextlib.redirect_stdout(output):
            result = cortex_assessment.api("/public_api/v1/alerts/get_alerts/", {})

        self.assertEqual(result, {"ok": True})
        self.assertIn("POST /public_api/v1/alerts/get_alerts/", output.getvalue())
        self.assertIn("returned HTTP 200", output.getvalue())
        self.assertNotIn("test-key", output.getvalue())

    def test_http_error_logs_safe_cortex_error_fields(self):
        response = FakeResponse(
            {"err_code": "PERMISSION_DENIED", "err_msg": "XQL access denied"},
            status=403,
        )
        logs = []
        with patch.object(cortex_api.HTTP_POOL, "request", return_value=response):
            status, _ = cortex_api.post_json(
                "https://tenant.example",
                "10",
                "test-key",
                "/public_api/v1/xql/start_xql_query/",
                {"request_data": {"query": "dataset = xdr_data | limit 1"}},
                logger=logs.append,
            )

        self.assertEqual(status, 403)
        self.assertTrue(any("err_code=PERMISSION_DENIED" in line for line in logs))
        self.assertTrue(any("err_msg=XQL access denied" in line for line in logs))
        self.assertFalse(any("test-key" in line for line in logs))

    def test_truncated_gzip_response_is_retried(self):
        truncated = FakeResponse({"ok": False}, content_encoding="gzip")
        truncated.payload = truncated.payload[:-8]
        with patch.object(
            cortex_api.HTTP_POOL,
            "request",
            side_effect=[truncated, FakeResponse({"ok": True}, content_encoding="gzip")],
        ) as request, patch.object(cortex_api.time, "sleep"), contextlib.redirect_stdout(
            io.StringIO()
        ):
            result = cortex_assessment.api("/public_api/v1/alerts/get_alerts/", {})

        self.assertEqual(result, {"ok": True})
        self.assertEqual(request.call_count, 2)
        self.assertEqual(
            request.call_args_list[0].kwargs["headers"]["Accept-Encoding"],
            "gzip",
        )

    def test_incidents_are_fetched_in_one_request_when_api_returns_all(self):
        incidents = [{"incident_id": f"incident-{index}"} for index in range(250)]
        with patch.object(
            cortex_assessment,
            "api",
            return_value={"incidents": incidents, "total_count": len(incidents)},
        ) as api, contextlib.redirect_stdout(io.StringIO()):
            result = cortex_assessment.collect_incidents(cap=10000)

        self.assertEqual(result, incidents)
        api.assert_called_once_with(
            "/public_api/v1/incidents/get_incidents/",
            {
                "request_data": {
                    "sort": {"field": "creation_time", "keyword": "desc"}
                }
            },
        )

    def test_incidents_fall_back_to_pagination_when_initial_response_is_partial(self):
        with patch.object(
            cortex_assessment,
            "api",
            return_value={"incidents": [{"incident_id": "first"}], "total_count": 250},
        ), patch.object(
            cortex_assessment,
            "paged",
            return_value=[{"incident_id": f"incident-{index}"} for index in range(250)],
        ) as paged, contextlib.redirect_stdout(io.StringIO()):
            result = cortex_assessment.collect_incidents(cap=10000)

        self.assertEqual(len(result), 250)
        paged.assert_called_once_with(
            "/public_api/v1/incidents/get_incidents/",
            "incidents",
            cap=10000,
            size=1000,
            sort={"field": "creation_time", "keyword": "desc"},
        )

    def test_incident_collection_uses_larger_windows_when_supported(self):
        first_page = [{"incident_id": f"incident-{index}"} for index in range(100)]
        pages = [
            {"incidents": first_page, "total_count": 2500},
            {
                "incidents": [{"incident_id": f"incident-{index}"} for index in range(100, 1100)],
                "total_count": 2500,
            },
            {
                "incidents": [{"incident_id": f"incident-{index}"} for index in range(1100, 2100)],
                "total_count": 2500,
            },
            {
                "incidents": [{"incident_id": f"incident-{index}"} for index in range(2100, 2500)],
                "total_count": 2500,
            },
        ]
        with patch.object(
            cortex_assessment,
            "api",
            side_effect=pages,
        ) as api, patch.object(cortex_assessment.time, "sleep"), contextlib.redirect_stdout(
            io.StringIO()
        ):
            incidents = cortex_assessment.collect_incidents(cap=3000, size=1000)

        self.assertEqual(len(incidents), 2500)
        self.assertEqual(api.call_count, 4)
        self.assertEqual(
            api.call_args_list[1].args[1],
            {
                "request_data": {
                    "search_from": 100,
                    "search_to": 1100,
                    "sort": {"field": "creation_time", "keyword": "desc"},
                }
            },
        )
        self.assertEqual(
            api.call_args_list[2].args[1],
            {
                "request_data": {
                    "search_from": 1100,
                    "search_to": 2100,
                    "sort": {"field": "creation_time", "keyword": "desc"},
                }
            },
        )

    def test_incident_pagination_retries_smaller_window_when_large_range_is_rejected(self):
        first_page = [{"incident_id": f"incident-{index}"} for index in range(100)]
        second_page = [{"incident_id": f"incident-{index}"} for index in range(100, 600)]
        with patch.object(
            cortex_assessment,
            "api",
            side_effect=[
                {"incidents": first_page, "total_count": 600},
                RuntimeError("Cortex API request failed with HTTP 400"),
                {"incidents": second_page, "total_count": 600},
            ],
        ) as api, patch.object(cortex_assessment.time, "sleep"), contextlib.redirect_stdout(
            io.StringIO()
        ):
            incidents = cortex_assessment.collect_incidents(cap=1000, size=1000)

        self.assertEqual(len(incidents), 600)
        self.assertEqual(api.call_count, 3)
        self.assertEqual(
            api.call_args_list[1].args[1],
            {
                "request_data": {
                    "search_from": 100,
                    "search_to": 1000,
                    "sort": {"field": "creation_time", "keyword": "desc"},
                }
            },
        )
        self.assertEqual(
            api.call_args_list[2].args[1],
            {
                "request_data": {
                    "search_from": 100,
                    "search_to": 600,
                    "sort": {"field": "creation_time", "keyword": "desc"},
                }
            },
        )

    def test_incident_pagination_adapts_to_actual_response_size_without_skipping(self):
        first_page = [{"incident_id": f"incident-{index}"} for index in range(100)]
        second_page = [{"incident_id": f"incident-{index}"} for index in range(100, 200)]
        third_page = [{"incident_id": f"incident-{index}"} for index in range(200, 250)]
        with patch.object(
            cortex_assessment,
            "api",
            side_effect=[
                {"incidents": first_page, "total_count": 250},
                {"incidents": second_page, "total_count": 250},
                {"incidents": third_page, "total_count": 250},
            ],
        ) as api, patch.object(cortex_assessment.time, "sleep"), contextlib.redirect_stdout(
            io.StringIO()
        ):
            incidents = cortex_assessment.collect_incidents(cap=3000, size=1000)

        self.assertEqual(
            [incident["incident_id"] for incident in incidents],
            [f"incident-{index}" for index in range(250)],
        )
        self.assertEqual(api.call_count, 3)
        self.assertEqual(
            api.call_args_list[1].args[1],
            {
                "request_data": {
                    "search_from": 100,
                    "search_to": 1100,
                    "sort": {"field": "creation_time", "keyword": "desc"},
                }
            },
        )
        self.assertEqual(
            api.call_args_list[2].args[1],
            {
                "request_data": {
                    "search_from": 200,
                    "search_to": 300,
                    "sort": {"field": "creation_time", "keyword": "desc"},
                }
            },
        )

    def test_alert_collection_resumes_from_saved_page_after_failure(self):
        original_checkpoint = cortex_assessment.ALERTS_CHECKPOINT
        original_legacy_checkpoint = cortex_assessment.LEGACY_ALERTS_CHECKPOINT
        with tempfile.TemporaryDirectory() as temp_dir:
            checkpoint = pathlib.Path(temp_dir) / "alerts.json.gz"
            cortex_assessment.ALERTS_CHECKPOINT = str(checkpoint)
            cortex_assessment.LEGACY_ALERTS_CHECKPOINT = str(
                pathlib.Path(temp_dir) / "legacy-alerts.json.gz"
            )
            first_page = [{"alert_id": f"alert-{index}"} for index in range(100)]
            second_page = [{"alert_id": f"alert-{index}"} for index in range(100, 200)]
            final_page = [{"alert_id": f"alert-{index}"} for index in range(200, 250)]
            try:
                with patch.object(
                    cortex_assessment,
                    "api",
                    side_effect=[
                        {"alerts": first_page, "total_count": 250},
                        RuntimeError("temporary timeout"),
                    ],
                ) as api, patch.object(cortex_assessment.time, "sleep"), contextlib.redirect_stdout(
                    io.StringIO()
                ):
                    with self.assertRaisesRegex(RuntimeError, "search_from=100"):
                        cortex_assessment.collect_alerts(cap=300)

                self.assertTrue(checkpoint.is_file())
                self.assertEqual(api.call_args_list[0].kwargs, {"timeout": 120})
                self.assertEqual(api.call_args_list[1].args[1], {
                    "request_data": {
                        "search_from": 100,
                        "search_to": 200,
                        "sort": {"field": "creation_time", "keyword": "desc"},
                    }
                })

                with patch.object(
                    cortex_assessment,
                    "api",
                    side_effect=[
                        {"alerts": second_page, "total_count": 250},
                        {"alerts": final_page, "total_count": 250},
                    ],
                ) as resumed_api, patch.object(
                    cortex_assessment.time, "sleep"
                ), contextlib.redirect_stdout(io.StringIO()):
                    alerts = cortex_assessment.collect_alerts(cap=300)

                self.assertEqual(len(alerts), 250)
                self.assertEqual(
                    resumed_api.call_args_list[0].args[1],
                    {
                        "request_data": {
                            "search_from": 100,
                            "search_to": 200,
                            "sort": {"field": "creation_time", "keyword": "desc"},
                        }
                    },
                )
                self.assertEqual(resumed_api.call_args_list[0].kwargs, {"timeout": 120})
                cortex_assessment.clear_alert_checkpoint()
                self.assertFalse(checkpoint.exists())
            finally:
                cortex_assessment.ALERTS_CHECKPOINT = original_checkpoint
                cortex_assessment.LEGACY_ALERTS_CHECKPOINT = original_legacy_checkpoint

    def test_raw_data_cache_checks_tenant_cap_and_content_integrity(self):
        original_cache = cortex_assessment.RAW_DATA_CACHE
        original_metadata = cortex_assessment.RAW_DATA_CACHE_METADATA
        with tempfile.TemporaryDirectory() as temp_dir:
            cortex_assessment.RAW_DATA_CACHE = str(pathlib.Path(temp_dir) / "raw_data.json")
            cortex_assessment.RAW_DATA_CACHE_METADATA = str(
                pathlib.Path(temp_dir) / ".raw_data_cache.json"
            )
            try:
                data = {"alerts": [{"alert_id": "a1"}]}
                cortex_assessment.save_raw_data_cache(data, cap=1000)

                loaded = cortex_assessment.load_raw_data_cache(cap=1000)
                self.assertIsNotNone(loaded)
                self.assertEqual(loaded[0], data)
                self.assertIsNone(cortex_assessment.load_raw_data_cache(cap=10000))
                with patch.object(
                    cortex_assessment,
                    "collect",
                    side_effect=AssertionError("valid cache should skip collection"),
                ):
                    reused, _, was_reused = cortex_assessment.load_or_collect_raw_data(
                        cap=1000,
                        use_cache=True,
                    )
                self.assertEqual(reused, data)
                self.assertTrue(was_reused)

                with open(cortex_assessment.RAW_DATA_CACHE, "ab") as data_file:
                    data_file.write(b"corrupt")
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertIsNone(cortex_assessment.load_raw_data_cache(cap=1000))
            finally:
                cortex_assessment.RAW_DATA_CACHE = original_cache
                cortex_assessment.RAW_DATA_CACHE_METADATA = original_metadata

    def test_xql_source_discovery_marks_failed_probe_as_unverified(self):
        original_candidates = xql.CANDIDATE_DATASETS
        xql.CANDIDATE_DATASETS = {"Test category": ["restricted_dataset"]}
        try:
            with patch.object(
                xql,
                "run_xql",
                return_value=("FAIL", [], "HTTP 403: err_msg=access denied"),
            ), contextlib.redirect_stdout(io.StringIO()):
                result = xql.discover_sources()
        finally:
            xql.CANDIDATE_DATASETS = original_candidates

        self.assertIsNone(result["Test category"]["active"])
        self.assertEqual(result["Test category"]["status"], "unverified")
        self.assertIn("HTTP 403", result["Test category"]["error"])

    def test_xql_source_discovery_distinguishes_empty_from_failed_probe(self):
        original_candidates = xql.CANDIDATE_DATASETS
        xql.CANDIDATE_DATASETS = {"Test category": ["empty_dataset"]}
        try:
            with patch.object(
                xql,
                "run_xql",
                return_value=("SUCCESS", [], ""),
            ), contextlib.redirect_stdout(io.StringIO()):
                result = xql.discover_sources()
        finally:
            xql.CANDIDATE_DATASETS = original_candidates

        self.assertFalse(result["Test category"]["active"])
        self.assertEqual(result["Test category"]["status"], "no_data")

    def test_incident_pagination_reuses_first_page_and_logs_progress(self):
        first_page = [{"incident_id": f"incident-{index}"} for index in range(100)]
        second_page = [{"incident_id": f"incident-{index}"} for index in range(100, 200)]
        third_page = [{"incident_id": f"incident-{index}"} for index in range(200, 250)]
        output = io.StringIO()
        with patch.object(
            cortex_assessment,
            "api",
            side_effect=[
                {"incidents": first_page, "total_count": 250},
                {"incidents": second_page, "total_count": 250},
                {"incidents": third_page, "total_count": 250},
            ],
        ) as api, patch.object(cortex_assessment.time, "sleep"), contextlib.redirect_stdout(output):
            incidents = cortex_assessment.collect_incidents(cap=300, size=100)

        self.assertEqual(len(incidents), 250)
        self.assertEqual(api.call_count, 3)
        self.assertEqual(
            api.call_args_list[1].args[1],
            {
                "request_data": {
                    "search_from": 100,
                    "search_to": 200,
                    "sort": {"field": "creation_time", "keyword": "desc"},
                }
            },
        )
        self.assertEqual(
            api.call_args_list[2].args[1],
            {
                "request_data": {
                    "search_from": 200,
                    "search_to": 300,
                    "sort": {"field": "creation_time", "keyword": "desc"},
                }
            },
        )
        self.assertIn("fetching incidents batch 1 (search_from=100", output.getvalue())
        self.assertIn("collected 200/250", output.getvalue())

    def test_incident_pagination_reports_when_collection_cap_truncates_results(self):
        first_page = [{"incident_id": f"incident-{index}"} for index in range(100)]
        second_page = [{"incident_id": f"incident-{index}"} for index in range(100, 200)]
        output = io.StringIO()
        with patch.object(
            cortex_assessment,
            "api",
            side_effect=[
                {"incidents": first_page, "total_count": 250},
                {"incidents": second_page, "total_count": 250},
            ],
        ), patch.object(cortex_assessment.time, "sleep"), contextlib.redirect_stdout(output):
            incidents = cortex_assessment.collect_incidents(cap=200, size=100)

        self.assertEqual(len(incidents), 200)
        self.assertIn("Reached the 200-record incidents cap", output.getvalue())
        self.assertIn("50 of 250 records were not fetched", output.getvalue())

    def test_collection_uses_documented_unpaged_scripts_request(self):
        with patch.object(cortex_assessment, "paged", side_effect=[[], []]), patch.object(
            cortex_assessment,
            "collect_incidents",
            return_value=[],
        ), patch.object(
            cortex_assessment,
            "api",
            side_effect=[{}, {"total_count": 3}, {"total_count": 0}],
        ) as api, contextlib.redirect_stdout(io.StringIO()):
            cortex_assessment.collect()

        self.assertIn(
            call(
                "/public_api/v1/scripts/get_scripts/",
                {"request_data": {"filters": []}},
            ),
            api.call_args_list,
        )

    def test_incident_page_retries_network_error_with_fresh_signed_headers(self):
        response = FakeResponse({
            "incidents": [{"incident_id": "incident-1"}],
            "total_count": 1,
        })
        headers = [
            {"x-xdr-nonce": "nonce-1"},
            {"x-xdr-nonce": "nonce-2"},
        ]
        output = io.StringIO()
        with patch.object(cortex_api, "_headers", side_effect=headers), patch.object(
            cortex_api.HTTP_POOL,
            "request",
            side_effect=[
                urllib3.exceptions.ReadTimeoutError(None, "/api", "network error"),
                response,
            ],
        ) as request, patch.object(cortex_api.time, "sleep") as sleep, contextlib.redirect_stdout(output):
            incidents = cortex_assessment.paged(
                "/public_api/v1/incidents/get_incidents/",
                "incidents",
                cap=100,
                size=100,
            )

        self.assertEqual(incidents, [{"incident_id": "incident-1"}])
        self.assertEqual(request.call_count, 2)
        request_nonces = [
            request_call.kwargs["headers"]["x-xdr-nonce"]
            for request_call in request.call_args_list
        ]
        self.assertEqual(request_nonces, ["nonce-1", "nonce-2"])
        sleep.assert_called_once_with(1)
        self.assertIn("Retrying Cortex API request", output.getvalue())
        self.assertIn("attempt 2/3", output.getvalue())

    def test_rate_limit_retries_after_server_delay(self):
        with patch.object(cortex_api, "_headers", return_value={}), patch.object(
            cortex_api.HTTP_POOL,
            "request",
            side_effect=[
                FakeResponse({"error": "rate limited"}, status=429, headers={"Retry-After": "4"}),
                FakeResponse({"ok": True}),
            ],
        ), patch.object(cortex_api.time, "sleep") as sleep, contextlib.redirect_stdout(
            io.StringIO()
        ):
            result = cortex_assessment.api("/public_api/v1/incidents/get_incidents/", {})

        self.assertEqual(result, {"ok": True})
        sleep.assert_called_once_with(4.0)

    def test_retry_after_delay_is_capped(self):
        with patch.object(cortex_api, "_headers", return_value={}), patch.object(
            cortex_api.HTTP_POOL,
            "request",
            side_effect=[
                FakeResponse({"error": "unavailable"}, status=503, headers={"Retry-After": "60"}),
                FakeResponse({"ok": True}),
            ],
        ), patch.object(cortex_api.time, "sleep") as sleep, contextlib.redirect_stdout(
            io.StringIO()
        ):
            result = cortex_assessment.api("/public_api/v1/incidents/get_incidents/", {})

        self.assertEqual(result, {"ok": True})
        sleep.assert_called_once_with(cortex_api.MAX_RETRY_DELAY)

    def test_permission_error_is_not_retried(self):
        with patch.object(cortex_api, "_headers", return_value={}), patch.object(
            cortex_api.HTTP_POOL,
            "request",
            return_value=FakeResponse({"error": "Forbidden"}, status=403),
        ) as request, contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "failed with HTTP 403"):
                cortex_assessment.api("/public_api/v1/incidents/get_incidents/", {})

        request.assert_called_once()

    def test_exhausted_network_retries_raise_actionable_error(self):
        output = io.StringIO()
        with patch.object(cortex_api, "_headers", return_value={}), patch.object(
            cortex_api.HTTP_POOL,
            "request",
            side_effect=urllib3.exceptions.ReadTimeoutError(None, "/api", "network error"),
        ) as request, patch.object(cortex_api.time, "sleep") as sleep, contextlib.redirect_stdout(
            output
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "Failed fetching incidents page at search_from=0, search_to=100: "
                "Cortex API request to /public_api/v1/incidents/get_incidents/ "
                "failed after 3 attempt\\(s\\): .*network error",
            ):
                cortex_assessment.paged(
                    "/public_api/v1/incidents/get_incidents/",
                    "incidents",
                    cap=100,
                    size=100,
                )

        self.assertEqual(request.call_count, 3)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 2])
        self.assertEqual(output.getvalue().count("Retrying Cortex API request"), 2)


if __name__ == "__main__":
    unittest.main()
