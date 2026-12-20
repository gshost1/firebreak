"""Repeatable offline end-to-end tests against the real loopback Firebreak app.

Exercises the real FirebreakServer, real Board + firebreak.remediation.generate,
and real static assets in firebreak/static/ with zero external network calls.
"""

import http.client
import json
import os
import re
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from firebreak import remediation as rem_mod
from firebreak import server as server_mod
from firebreak.board import Board


class OfflineEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

        # Guarantee offline-only execution: isolated HOME, no API key, no outbound HTTP.
        patches = [
            mock.patch.object(rem_mod.Path, "home", return_value=self.home),
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(rem_mod, "_build_opener", side_effect=AssertionError("unexpected live call")),
            mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("unexpected urlopen")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop(rem_mod.ENV_KEY, None)

        self.board = Board()
        self.httpd = server_mod.make_server(0, board=self.board, quiet=True)
        self.port = self.httpd.port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.board.shutdown()

    def _request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", f"127.0.0.1:{self.port}")
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
        hdrs = {
            "Origin": f"http://127.0.0.1:{self.port}",
            "Sec-Fetch-Site": "same-origin",
        }
        if data is not None:
            hdrs["Content-Type"] = "application/json"
            hdrs["Content-Length"] = str(len(data))
        hdrs.update(headers or {})
        for k, v in hdrs.items():
            conn.putheader(k, v)
        conn.endheaders(data)
        resp = conn.getresponse()
        return resp, resp.read()

    def _wait_job_done(self, job_id, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            resp, raw = self._request("GET", "/api/board")
            self.assertEqual(resp.status, 200)
            snap = json.loads(raw.decode("utf-8"))
            for job in snap["jobs"]:
                if job["id"] == job_id and job["status"] in ("done", "failed"):
                    return job
            time.sleep(0.02)
        self.fail(f"job {job_id} did not finish in time")

    def test_real_static_assets_and_offline_sample_to_markdown_download(self):
        # 1. Server binds loopback only and serves real static assets with no external links.
        self.assertEqual(self.httpd.server_address[0], "127.0.0.1")
        for path, ctype, needle in (
            ("/", "text/html", "Firebreak"),
            ("/index.html", "text/html", 'id="finding-form"'),
            ("/app.js", "text/javascript", "renderMarkdown"),
            ("/style.css", "text/css", ".report"),
        ):
            resp, raw = self._request("GET", path)
            self.assertEqual(resp.status, 200, path)
            self.assertTrue(resp.getheader("Content-Type").startswith(ctype))
            self.assertIsNone(resp.getheader("Access-Control-Allow-Origin"))
            text = raw.decode("utf-8")
            self.assertIn(needle, text)
            urls = [u for u in re.findall(r"https?://[^\s'\"<>)]+", text)
                    if u != "http://www.w3.org/2000/svg"]
            self.assertEqual(urls, [], f"external URLs found in {path}: {urls}")

        # 2. Initial board snapshot is empty and offline by default.
        resp, raw = self._request("GET", "/api/board")
        self.assertEqual(resp.status, 200)
        snap = json.loads(raw.decode("utf-8"))
        self.assertEqual(snap, {"jobs": [], "live_available": False})

        # 3. Submit a supplied benign sample finding without specifying live (defaults offline).
        sample = {
            "title": "Billing worker image pinned to end-of-life Python 3.8 (v1) & <base>",
            "severity": "medium",
            "description": (
                "The Dockerfile for billing-worker pins python:3.8-slim (marker-e2e-42).\n"
                "Python 3.8 reached end of life and no longer receives security updates."
            ),
        }
        resp, raw = self._request("POST", "/api/jobs", sample)
        self.assertEqual(resp.status, 201, raw)
        created = json.loads(raw.decode("utf-8"))
        self.assertFalse(created["live"])

        # 4. Poll /api/board until the real offline remediation worker completes.
        done = self._wait_job_done(created["id"])
        self.assertEqual(done["status"], "done", done)
        self.assertFalse(done["live"])
        self.assertEqual(done["model"], rem_mod.OFFLINE_MODEL)
        self.assertEqual(done["tokens"], 0)
        self.assertIn("DRAFT — NOT VERIFIED", done["report"])
        self.assertIn("## Plan", done["report"])
        self.assertIn("## Regression checks", done["report"])
        self.assertIn("## Rollback", done["report"])
        self.assertNotIn("[truncated]", done["report"])

        # 5. Download Markdown report and verify single finding block (no duplicate text).
        resp, raw = self._request("GET", f"/api/jobs/{created['id']}/report")
        self.assertEqual(resp.status, 200, raw)
        self.assertEqual(resp.getheader("Content-Type"), "text/markdown; charset=utf-8")
        self.assertEqual(
            resp.getheader("Content-Disposition"),
            f'attachment; filename="firebreak-{created["id"]}.md"',
        )
        md = raw.decode("utf-8")
        self.assertTrue(md.startswith(f"# Firebreak remediation: {sample['title']}\n"))
        self.assertIn("- Mode: offline", md)
        self.assertIn(f"- Model: {rem_mod.OFFLINE_MODEL}", md)
        self.assertIn("## Finding (as submitted)", md)
        self.assertNotIn("## Finding as supplied", md)
        self.assertEqual(md.count("marker-e2e-42"), 1)
        self.assertIn("## Remediation", md)
        self.assertIn("## Plan", md)
        self.assertIn("## Regression checks", md)

    def test_e2e_description_8000_accepted_and_8001_rejected(self):
        desc_8000 = "a" * 7985 + " marker-8000-ok"
        self.assertEqual(len(desc_8000), 8000)
        resp, raw = self._request("POST", "/api/jobs", {
            "title": "Boundary test 8000",
            "severity": "low",
            "description": desc_8000,
        })
        self.assertEqual(resp.status, 201, raw)
        job_id = json.loads(raw.decode("utf-8"))["id"]
        done = self._wait_job_done(job_id)
        self.assertEqual(done["status"], "done")
        self.assertNotIn("[truncated]", done["report"])

        resp, raw = self._request("GET", f"/api/jobs/{job_id}/report")
        self.assertEqual(resp.status, 200)
        md = raw.decode("utf-8")
        self.assertEqual(md.count("marker-8000-ok"), 1)

        resp, raw = self._request("POST", "/api/jobs", {
            "title": "Boundary test 8001",
            "severity": "low",
            "description": "a" * 8001,
        })
        self.assertEqual(resp.status, 400)
        self.assertIn("8000", json.loads(raw.decode("utf-8"))["error"])


if __name__ == "__main__":
    unittest.main()
