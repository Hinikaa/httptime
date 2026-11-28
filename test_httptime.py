"""Unit and integration tests for httptime using a real local http.server."""

from __future__ import annotations

from contextlib import redirect_stdout, redirect_stderr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import threading
import time
import unittest
from unittest.mock import patch

import httptime
from httptime import (
    compute_stats,
    follow_request,
    format_waterfall,
    main,
    measure_request,
    request,
)


class _RecordingHandler(BaseHTTPRequestHandler):
    recorded_requests: list[dict] = []

    def log_message(self, format, *args):  # noqa: A002
        return

    def _record(self):
        self.recorded_requests.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
            }
        )

    def do_GET(self):
        self._record()
        if self.path == "/redirect-start":
            self.send_response(302)
            self.send_header("Location", "/redirect-mid")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/redirect-mid":
            self.send_response(301)
            self.send_header("Location", "/final")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
            return
        if self.path == "/slow":
            time.sleep(0.015)

        body = b"hello"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self._record()
        self.send_response(200)
        self.send_header("Content-Length", "5")
        self.end_headers()

    def do_POST(self):
        self._record()
        if self.path == "/redirect-post":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"created"
        self.send_response(201)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_DELETE(self):
        self._record()
        self.send_response(204)
        self.end_headers()


class HttpTimeTests(unittest.TestCase):
    server: ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _RecordingHandler.recorded_requests.clear()

    def _run_cli(self, argv: list[str], env_override: dict[str, str] | None = None):
        out = io.StringIO()
        err = io.StringIO()
        env = os.environ.copy()
        if env_override:
            env.update(env_override)
        with patch.dict(os.environ, env, clear=True):
            with redirect_stdout(out), redirect_stderr(err):
                code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_request_backward_compatible(self):
        status_line, body_size, timings = request(
            f"{self.base_url}/", timeout=2.0, method="GET"
        )
        self.assertEqual(status_line, "HTTP/1.0 200 OK") if "1.0" in status_line else self.assertEqual(
            status_line, "HTTP/1.1 200 OK"
        )
        self.assertEqual(body_size, 5)
        self.assertNotIn("tls", timings)
        for phase in ("dns", "connect", "ttfb", "transfer", "total"):
            self.assertIn(phase, timings)
            self.assertGreaterEqual(timings[phase], 0.0)

    def test_custom_method_and_repeatable_headers(self):
        code, stdout, stderr = self._run_cli(
            [
                f"{self.base_url}/items",
                "-X",
                "POST",
                "-H",
                "X-Custom-One: alpha",
                "-H",
                "X-Custom-Two: beta:gamma",
                "--no-color",
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("201 Created", stdout)
        self.assertIn("7 bytes", stdout)
        self.assertEqual(len(_RecordingHandler.recorded_requests), 1)
        rec = _RecordingHandler.recorded_requests[0]
        self.assertEqual(rec["method"], "POST")
        self.assertEqual(rec["path"], "/items")
        self.assertEqual(rec["headers"]["x-custom-one"], "alpha")
        self.assertEqual(rec["headers"]["x-custom-two"], "beta:gamma")

    def test_head_and_204_methods(self):
        res_head = measure_request(f"{self.base_url}/", timeout=2.0, method="HEAD")
        self.assertEqual(res_head.status_code, 200)
        self.assertEqual(res_head.body_size, 0)

        res_del = measure_request(f"{self.base_url}/item/1", timeout=2.0, method="DELETE")
        self.assertEqual(res_del.status_code, 204)
        self.assertEqual(res_del.body_size, 0)

    def test_chunked_body_size(self):
        res = measure_request(f"{self.base_url}/chunked", timeout=2.0)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.body_size, 11)

    def test_redirects_followed_and_not_followed(self):
        no_follow = follow_request(f"{self.base_url}/redirect-start", follow_redirects=False)
        self.assertEqual(len(no_follow), 1)
        self.assertEqual(no_follow[0].status_code, 302)

        hops = follow_request(f"{self.base_url}/redirect-start", follow_redirects=True)
        self.assertEqual([h.status_code for h in hops], [302, 301, 200])
        self.assertEqual(hops[-1].body_size, 5)

        post_hops = follow_request(
            f"{self.base_url}/redirect-post", method="POST", follow_redirects=True
        )
        self.assertEqual([h.status_code for h in post_hops], [302, 200])
        self.assertEqual(post_hops[-1].method, "GET")

    def test_redirect_limit_error(self):
        code, _, stderr = self._run_cli(
            [f"{self.base_url}/loop", "-L", "--max-redirects", "2"]
        )
        self.assertEqual(code, 1)
        self.assertIn("maximum redirects", stderr)

    def test_multi_request_stats_and_output(self):
        code, stdout, stderr = self._run_cli(
            [f"{self.base_url}/slow", "-n", "4", "--no-color"]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("(4 requests)", stdout)
        self.assertIn("#1", stdout)
        self.assertIn("#4", stdout)
        self.assertIn("Average waterfall:", stdout)
        for header in ("min", "avg", "p95", "max"):
            self.assertIn(header, stdout)
        self.assertIn("Total", stdout)

        stats = compute_stats([10.0, 20.0, 30.0, 40.0, 50.0])
        self.assertEqual(stats["min"], 10.0)
        self.assertEqual(stats["avg"], 30.0)
        self.assertEqual(stats["max"], 50.0)
        self.assertAlmostEqual(stats["p95"], 48.0)

    def test_waterfall_formatting_plain_and_color(self):
        timings = {
            "dns": 0.010,
            "connect": 0.020,
            "tls": 0.030,
            "ttfb": 0.030,
            "transfer": 0.010,
            "total": 0.100,
        }
        plain = "\n".join(format_waterfall(timings, use_color=False, bar_width=20))
        self.assertNotIn("\x1b[", plain)
        for label in ("DNS", "TCP", "TLS", "TTFB", "Transfer", "Total"):
            self.assertIn(label, plain)
        self.assertIn("█", plain)
        self.assertIn("100.0 ms", plain)

        colored = "\n".join(format_waterfall(timings, use_color=True, bar_width=20))
        self.assertIn("\x1b[", colored)

        code, out_no_color, _ = self._run_cli(
            [f"{self.base_url}/", "--no-color"], env_override={"FORCE_COLOR": "1"}
        )
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b[", out_no_color)

        code, out_env_no_color, _ = self._run_cli(
            [f"{self.base_url}/"], env_override={"NO_COLOR": "1", "FORCE_COLOR": "1"}
        )
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b[", out_env_no_color)

    def test_json_output_single_redirect_and_multi(self):
        code, stdout, stderr = self._run_cli([f"{self.base_url}/", "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["status_code"], 200)
        self.assertEqual(data["body_bytes"], 5)
        self.assertIn("ttfb", data["timings_ms"])
        self.assertIn("transfer", data["timings_ms"])
        self.assertIn("total", data["timings_ms"])

        code, stdout, stderr = self._run_cli(
            [f"{self.base_url}/redirect-start", "-L", "--json"]
        )
        self.assertEqual(code, 0, stderr)
        redir_data = json.loads(stdout)
        self.assertEqual(redir_data["status_code"], 200)
        self.assertEqual(len(redir_data["hops"]), 3)
        self.assertIn("total_timings_ms", redir_data)

        code, stdout, stderr = self._run_cli([f"{self.base_url}/", "-n", "3", "--json"])
        self.assertEqual(code, 0, stderr)
        multi = json.loads(stdout)
        self.assertEqual(multi["count"], 3)
        self.assertEqual(len(multi["requests"]), 3)
        for key in ("min", "avg", "p95", "max"):
            self.assertIn(key, multi["summary_ms"]["total"])

    def test_tls_inspection_helper(self):
        class _FakeSSLSock:
            def version(self):
                return "TLSv1.3"

            def cipher(self):
                return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

            def getpeercert(self):
                return {
                    "subject": ((("commonName", "example.com"),),),
                    "issuer": ((("organizationName", "Example CA"), ("commonName", "Example Root")),),
                    "notBefore": "Jan  1 00:00:00 2026 GMT",
                    "notAfter": "Dec 31 23:59:59 2028 GMT",
                    "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
                }

        info = httptime._inspect_tls(_FakeSSLSock())
        self.assertEqual(info["protocol"], "TLSv1.3")
        self.assertEqual(info["cipher"], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(info["subject"], "example.com")
        self.assertEqual(info["issuer"], "Example Root")
        self.assertEqual(info["expires"], "2028-12-31")
        self.assertEqual(info["san"], ["example.com", "www.example.com"])

    def test_cli_flags_and_errors(self):
        with self.assertRaises(SystemExit) as ctx:
            self._run_cli(["--version"])
        self.assertEqual(ctx.exception.code, 0)

        with self.assertRaises(SystemExit) as ctx_help:
            self._run_cli(["--help"])
        self.assertEqual(ctx_help.exception.code, 0)

        code, _, stderr = self._run_cli([f"{self.base_url}/", "-H", "BadHeader"])
        self.assertEqual(code, 2)
        self.assertIn("invalid header", stderr)

        code, _, stderr = self._run_cli([f"{self.base_url}/", "-n", "0"])
        self.assertEqual(code, 2)
        self.assertIn("--count", stderr)


if __name__ == "__main__":
    unittest.main()
