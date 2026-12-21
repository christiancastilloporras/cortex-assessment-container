import contextlib
import gzip
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import unittest
import urllib.error
from unittest.mock import patch


ROOT = pathlib.Path(__file__).resolve().parents[1]
API_PATH = ROOT / "app" / "cortex_assessment.py"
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


class FakeResponse:
    def __init__(self, reply, content_encoding=None):
        self.payload = json.dumps({"reply": reply}).encode()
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
    def test_api_requests_and_decodes_gzip_response(self):
        response = FakeResponse({"ok": True}, content_encoding="gzip")
        with patch.object(cortex_assessment, "_headers", return_value={}), patch.object(
            cortex_assessment.urllib.request, "urlopen", return_value=response
        ) as urlopen:
            result = cortex_assessment.api("/public_api/v1/alerts/get_alerts/", {})

        self.assertEqual(result, {"ok": True})
        request = urlopen.call_args.args[0]
        self.assertEqual(
            {key.lower(): value for key, value in request.header_items()}["accept-encoding"],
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
        with patch.object(cortex_assessment, "_headers", side_effect=headers), patch.object(
            cortex_assessment.urllib.request,
            "urlopen",
            side_effect=[urllib.error.URLError("network error"), response],
        ) as urlopen, patch.object(cortex_assessment.time, "sleep") as sleep, contextlib.redirect_stdout(output):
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
        with patch.object(cortex_assessment, "_headers", return_value={}), patch.object(
            cortex_assessment.urllib.request,
            "urlopen",
            side_effect=[rate_limit, FakeResponse({"ok": True})],
        ), patch.object(cortex_assessment.time, "sleep") as sleep, contextlib.redirect_stdout(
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
        with patch.object(cortex_assessment, "_headers", return_value={}), patch.object(
            cortex_assessment.urllib.request,
            "urlopen",
            side_effect=[rate_limit, FakeResponse({"ok": True})],
        ), patch.object(cortex_assessment.time, "sleep") as sleep, contextlib.redirect_stdout(
            io.StringIO()
        ):
            result = cortex_assessment.api("/public_api/v1/incidents/get_incidents/", {})

        self.assertEqual(result, {"ok": True})
        sleep.assert_called_once_with(cortex_assessment.API_RETRY_MAX_DELAY)

    def test_permission_error_is_not_retried(self):
        forbidden = urllib.error.HTTPError(
            "https://tenant.example/api",
            403,
            "Forbidden",
            {},
            io.BytesIO(),
        )
        with patch.object(cortex_assessment, "_headers", return_value={}), patch.object(
            cortex_assessment.urllib.request, "urlopen", side_effect=forbidden
        ) as urlopen, contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "after 1 attempt\\(s\\): HTTP 403 Forbidden"):
                cortex_assessment.api("/public_api/v1/incidents/get_incidents/", {})

        urlopen.assert_called_once()

    def test_exhausted_network_retries_raise_actionable_error(self):
        output = io.StringIO()
        with patch.object(cortex_assessment, "_headers", return_value={}), patch.object(
            cortex_assessment.urllib.request,
            "urlopen",
            side_effect=urllib.error.URLError("network error"),
        ) as urlopen, patch.object(cortex_assessment.time, "sleep") as sleep, contextlib.redirect_stdout(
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
