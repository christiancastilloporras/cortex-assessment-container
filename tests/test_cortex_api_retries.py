import contextlib
import gzip
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
import urllib.error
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
    def __init__(self, reply, content_encoding=None):
        self.payload = json.dumps({"reply": reply}).encode()
        self.status = 200
        if content_encoding == "gzip":
            self.payload = gzip.compress(self.payload)
        self.headers = {"Content-Encoding": content_encoding} if content_encoding else {}

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self):
        return self.payload


class CortexApiRetryTests(unittest.TestCase):
    def test_xql_start_network_failure_is_not_retried(self):
        with patch.object(cortex_api, "_headers", return_value={}), patch.object(
            cortex_api.urllib.request,
            "urlopen",
            side_effect=urllib.error.URLError("connection reset"),
        ) as urlopen, contextlib.redirect_stdout(io.StringIO()):
            status, response = xql._api(
                "/public_api/v1/xql/start_xql_query/",
                {"request_data": {"query": "dataset = xdr_data | limit 1"}},
                retry_network_errors=False,
                retry_server_errors=False,
            )

        self.assertEqual(status, 0)
        self.assertIn("failed after 1 attempt(s)", response)
        urlopen.assert_called_once()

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
        with patch.object(cortex_api.urllib.request, "urlopen", return_value=response), contextlib.redirect_stdout(output):
            result = cortex_assessment.api("/public_api/v1/alerts/get_alerts/", {})

        self.assertEqual(result, {"ok": True})
        self.assertIn("POST /public_api/v1/alerts/get_alerts/", output.getvalue())
        self.assertIn("returned HTTP 200", output.getvalue())
        self.assertNotIn("test-key", output.getvalue())

    def test_truncated_gzip_response_is_retried(self):
        truncated = FakeResponse({"ok": False}, content_encoding="gzip")
        truncated.payload = truncated.payload[:-8]
        with patch.object(
            cortex_api.urllib.request,
            "urlopen",
            side_effect=[truncated, FakeResponse({"ok": True}, content_encoding="gzip")],
        ) as urlopen, patch.object(cortex_api.time, "sleep"), contextlib.redirect_stdout(
            io.StringIO()
        ):
            result = cortex_assessment.api("/public_api/v1/alerts/get_alerts/", {})

        self.assertEqual(result, {"ok": True})
        self.assertEqual(urlopen.call_count, 2)
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("Accept-encoding"), "gzip")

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
            {"request_data": {}},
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
            size=100,
        )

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
            cortex_api.urllib.request,
            "urlopen",
            side_effect=[urllib.error.URLError("network error"), response],
        ) as urlopen, patch.object(cortex_api.time, "sleep") as sleep, contextlib.redirect_stdout(output):
            incidents = cortex_assessment.paged(
                "/public_api/v1/incidents/get_incidents/",
                "incidents",
                cap=100,
                size=100,
            )

        self.assertEqual(incidents, [{"incident_id": "incident-1"}])
        self.assertEqual(urlopen.call_count, 2)
        requests = [call.args[0] for call in urlopen.call_args_list]
        request_nonces = [
            {key.lower(): value for key, value in request.header_items()}["x-xdr-nonce"]
            for request in requests
        ]
        self.assertEqual(request_nonces, ["nonce-1", "nonce-2"])
        sleep.assert_called_once_with(1)
        self.assertIn("Retrying Cortex API request", output.getvalue())
        self.assertIn("attempt 2/3", output.getvalue())

    def test_rate_limit_retries_after_server_delay(self):
        rate_limit = urllib.error.HTTPError(
            "https://tenant.example/api",
            429,
            "Too Many Requests",
            {"Retry-After": "4"},
            io.BytesIO(),
        )
        with patch.object(cortex_api, "_headers", return_value={}), patch.object(
            cortex_api.urllib.request,
            "urlopen",
            side_effect=[rate_limit, FakeResponse({"ok": True})],
        ), patch.object(cortex_api.time, "sleep") as sleep, contextlib.redirect_stdout(
            io.StringIO()
        ):
            result = cortex_assessment.api("/public_api/v1/incidents/get_incidents/", {})

        self.assertEqual(result, {"ok": True})
        sleep.assert_called_once_with(4.0)

    def test_retry_after_delay_is_capped(self):
        rate_limit = urllib.error.HTTPError(
            "https://tenant.example/api",
            503,
            "Service Unavailable",
            {"Retry-After": "60"},
            io.BytesIO(),
        )
        with patch.object(cortex_api, "_headers", return_value={}), patch.object(
            cortex_api.urllib.request,
            "urlopen",
            side_effect=[rate_limit, FakeResponse({"ok": True})],
        ), patch.object(cortex_api.time, "sleep") as sleep, contextlib.redirect_stdout(
            io.StringIO()
        ):
            result = cortex_assessment.api("/public_api/v1/incidents/get_incidents/", {})

        self.assertEqual(result, {"ok": True})
        sleep.assert_called_once_with(cortex_api.MAX_RETRY_DELAY)

    def test_permission_error_is_not_retried(self):
        forbidden = urllib.error.HTTPError(
            "https://tenant.example/api",
            403,
            "Forbidden",
            {},
            io.BytesIO(),
        )
        with patch.object(cortex_api, "_headers", return_value={}), patch.object(
            cortex_api.urllib.request, "urlopen", side_effect=forbidden
        ) as urlopen, contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "failed with HTTP 403"):
                cortex_assessment.api("/public_api/v1/incidents/get_incidents/", {})

        urlopen.assert_called_once()

    def test_exhausted_network_retries_raise_actionable_error(self):
        output = io.StringIO()
        with patch.object(cortex_api, "_headers", return_value={}), patch.object(
            cortex_api.urllib.request,
            "urlopen",
            side_effect=urllib.error.URLError("network error"),
        ) as urlopen, patch.object(cortex_api.time, "sleep") as sleep, contextlib.redirect_stdout(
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

        self.assertEqual(urlopen.call_count, 3)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 2])
        self.assertEqual(output.getvalue().count("Retrying Cortex API request"), 2)


if __name__ == "__main__":
    unittest.main()
