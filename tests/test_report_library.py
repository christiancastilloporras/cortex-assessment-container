import importlib.util
import io
import pathlib
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from contextlib import redirect_stdout


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
APP_PATH = ROOT / "app" / "app.py"
SPEC = importlib.util.spec_from_file_location("assessment_app", APP_PATH)
assessment_app = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(assessment_app)


class ReportLibraryTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_root = assessment_app.ROOT
        self.original_archive = assessment_app.REPORT_ARCHIVE
        assessment_app.ROOT = self.temp_dir.name
        assessment_app.REPORT_ARCHIVE = str(pathlib.Path(self.temp_dir.name) / "out" / "reports")
        self.output_dir = pathlib.Path(self.temp_dir.name) / "out"
        self.output_dir.mkdir()
        for details in assessment_app.REPORT_TYPES.values():
            (self.output_dir / details["filename"]).write_text(
                f"<html>{details['filename']}</html>", encoding="utf-8"
            )
        (self.output_dir / "raw_data.json").write_text(
            '{"sensitive": true}', encoding="utf-8"
        )

    def tearDown(self):
        assessment_app.ROOT = self.original_root
        assessment_app.REPORT_ARCHIVE = self.original_archive
        self.temp_dir.cleanup()

    def test_lists_existing_reports_created_before_archiving_was_enabled(self):
        runs = assessment_app.list_report_runs()

        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["id"], "current")
        self.assertEqual(set(runs[0]["reports"]), {"corporate", "healthcheck"})

    def test_archives_each_assessment_and_serves_report_inside_library(self):
        first_id = assessment_app.archive_reports("Customer One")
        (self.output_dir / "corporate_report.html").write_text(
            "<html>second report</html>", encoding="utf-8"
        )
        second_id = assessment_app.archive_reports("Customer <Two>")

        runs = assessment_app.list_report_runs()
        self.assertEqual([run["id"] for run in runs], [second_id, first_id])
        self.assertEqual(runs[0]["customer"], "Customer <Two>")
        self.assertNotIn(
            "raw_data.json",
            [path.name for path in (pathlib.Path(assessment_app.REPORT_ARCHIVE) / first_id).iterdir()],
        )
        self.assertEqual(
            pathlib.Path(assessment_app.report_path(first_id, "corporate")).read_text(
                encoding="utf-8"
            ),
            "<html>corporate_report.html</html>",
        )
        self.assertIsNone(assessment_app.report_path("../outside", "corporate"))
        self.assertIsNone(assessment_app.report_path(first_id, "../raw_data.json"))

        server = ThreadingHTTPServer(("127.0.0.1", 0), assessment_app.Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{server.server_port}"
            with urllib.request.urlopen(
                f"{base_url}/reports?run={second_id}&report=corporate"
            ) as response:
                page = response.read().decode("utf-8")
            self.assertIn(f'data-run="{second_id}"', page)
            self.assertIn(f"/reports/view/{second_id}/corporate", page)
            self.assertIn("Customer &lt;Two&gt;", page)
            self.assertNotIn("Customer <Two>", page)

            with urllib.request.urlopen(
                f"{base_url}/reports/view/{first_id}/corporate"
            ) as response:
                report = response.read().decode("utf-8")
            self.assertEqual(report, "<html>corporate_report.html</html>")

            try:
                urllib.request.urlopen(f"{base_url}/reports/view/{first_id}/unknown")
            except urllib.error.HTTPError as error:
                self.assertEqual(error.code, 404)
                error.close()
            else:
                self.fail("An unsupported report type should return HTTP 404")
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_successful_generation_archives_reports_and_emits_run_id(self):
        class FakeProcess:
            stdout = ["step complete\n"]
            returncode = 0

            def wait(self):
                return self.returncode

        env_file = pathlib.Path(self.temp_dir.name) / "data" / ".env"
        env_file.parent.mkdir()
        original_env = assessment_app.ENV
        assessment_app.ENV = str(env_file)
        server = ThreadingHTTPServer(("127.0.0.1", 0), assessment_app.Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        body = urllib.parse.urlencode({
            "fqdn": "https://tenant.example",
            "kid": "10",
            "key": "test-key",
            "customer": "Test Customer",
        }).encode()
        try:
            console = io.StringIO()
            with redirect_stdout(console), patch.object(
                assessment_app, "test_conn", return_value=(True, "")
            ), patch.object(assessment_app, "Popen", return_value=FakeProcess()):
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{server.server_port}/generate", data=body
                ) as response:
                    output = response.read().decode("utf-8")

            runs = assessment_app.list_report_runs()
            self.assertEqual(len(runs), 1)
            self.assertEqual(runs[0]["customer"], "Test Customer")
            self.assertIn(f"@@DONE:{runs[0]['id']}@@", output)
            self.assertIn("[assessment] $ corporate_report.py", console.getvalue())
            self.assertIn("[assessment] step complete", console.getvalue())
            self.assertEqual(env_file.read_text(encoding="utf-8").splitlines()[0], "CORTEX_API_KEY=test-key")
        finally:
            assessment_app.ENV = original_env
            server.shutdown()
            thread.join()
            server.server_close()

    def test_connection_test_uses_shared_cortex_client(self):
        with patch.object(assessment_app, "post_json", return_value=(200, {})) as post_json:
            result = assessment_app.test_conn(
                "https://tenant.example/",
                "10",
                "test-key",
            )

        self.assertEqual(result, (True, ""))
        post_json.assert_called_once_with(
            "https://tenant.example/",
            "10",
            "test-key",
            "/public_api/v1/endpoints/get_endpoints/",
            {"request_data": {}},
            timeout=30,
        )

    def test_connection_test_forwards_api_logs_to_console_callback(self):
        logs = []
        with patch.object(assessment_app, "post_json", return_value=(200, {})) as post_json:
            result = assessment_app.test_conn(
                "https://tenant.example/",
                "10",
                "test-key",
                logger=logs.append,
            )

        self.assertEqual(result, (True, ""))
        post_json.assert_called_once_with(
            "https://tenant.example/",
            "10",
            "test-key",
            "/public_api/v1/endpoints/get_endpoints/",
            {"request_data": {}},
            timeout=30,
            logger=logs.append,
        )


if __name__ == "__main__":
    unittest.main()
