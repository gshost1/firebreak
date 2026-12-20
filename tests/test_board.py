"""Tests for the Firebreak board and local HTTP server (no network, no live calls)."""

import http.client
import json
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from firebreak import board as board_mod  # noqa: E402
from firebreak import server as server_mod  # noqa: E402
from firebreak.__main__ import _port  # noqa: E402
from firebreak.board import Board, BoardFull, ValidationError, report_markdown, validate_submission  # noqa: E402

GOOD = {"title": "SQL injection in login", "description": "User input concatenated into query.",
        "severity": "high", "live": False}
JOB_KEYS = {"id", "title", "description", "severity", "live", "status", "created_at",
            "updated_at", "report", "error", "model", "tokens", "elapsed_ms"}


def fake_generate(title, description, severity, live=False):
    return {"report": f"## Fix for {title}\nUse parameterized queries.", "model": "offline-template",
            "tokens": 42}


def wait_finished(board, job_id, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = board.get(job_id)
        if job and job["status"] in ("done", "failed"):
            return job
        time.sleep(0.01)
    raise AssertionError(f"job {job_id} did not finish")


class ValidationTests(unittest.TestCase):
    def test_accepts_and_normalises(self):
        clean = validate_submission({"title": "  T  ", "description": "a\r\nb\rc", "severity": " HIGH "})
        self.assertEqual(clean, {"title": "T", "description": "a\nb\nc", "severity": "high", "live": False})

    def test_description_length_boundary(self):
        exact = validate_submission({**GOOD, "description": "x" * 8000})
        self.assertEqual(len(exact["description"]), 8000)
        with self.assertRaises(ValidationError):
            validate_submission({**GOOD, "description": "x" * 8001})

    def test_rejections(self):
        cases = [
            [],
            "text",
            {**GOOD, "extra": 1},
            {**GOOD, "title": ""},
            {**GOOD, "title": "   "},
            {**GOOD, "title": 5},
            {**GOOD, "title": "x" * 201},
            {**GOOD, "title": "a\nb"},
            {**GOOD, "title": "a\u202eb"},
            {**GOOD, "description": ""},
            {**GOOD, "description": None},
            {**GOOD, "description": "x" * 20_001},
            {**GOOD, "description": "a\x00b"},
            {**GOOD, "severity": "urgent"},
            {**GOOD, "severity": 1},
            {**GOOD, "live": "false"},
            {**GOOD, "live": 0},
            {k: v for k, v in GOOD.items() if k != "severity"},
        ]
        for payload in cases:
            with self.subTest(payload=str(payload)[:60]):
                with self.assertRaises(ValidationError):
                    validate_submission(payload)

    def test_all_severities(self):
        for sev in ("critical", "high", "medium", "low"):
            self.assertEqual(validate_submission({**GOOD, "severity": sev})["severity"], sev)


class BoardTests(unittest.TestCase):
    def make(self, **kw):
        kw.setdefault("generator", fake_generate)
        kw.setdefault("live_check", lambda: False)
        b = Board(**kw)
        self.addCleanup(b.shutdown)
        return b

    def test_job_lifecycle(self):
        b = self.make()
        job = b.submit(GOOD)
        self.assertEqual(set(job), JOB_KEYS)
        self.assertIn(job["status"], ("queued", "running", "done"))
        self.assertTrue(job["created_at"].endswith("Z"))
        done = wait_finished(b, job["id"])
        self.assertEqual(done["status"], "done")
        self.assertIn("parameterized", done["report"])
        self.assertEqual(done["model"], "offline-template")
        self.assertEqual(done["tokens"], 42)
        self.assertEqual(done["error"], "")
        self.assertGreaterEqual(done["elapsed_ms"], 0)
        snap = b.snapshot()
        self.assertEqual(snap["live_available"], False)
        self.assertEqual([j["id"] for j in snap["jobs"]], [job["id"]])

    def test_generator_receives_only_finding_fields(self):
        gen = mock.Mock(side_effect=fake_generate)
        b = self.make(generator=gen)
        wait_finished(b, b.submit(GOOD)["id"])
        gen.assert_called_once_with(GOOD["title"], GOOD["description"], "high", live=False)

    def test_error_is_sanitized(self):
        def boom(*a, **k):
            raise RuntimeError("sk-ant-SECRET at https://internal/x")
        b = self.make(generator=boom)
        job = wait_finished(b, b.submit(GOOD)["id"])
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["error"], "report generation failed (RuntimeError)")
        self.assertNotIn("SECRET", json.dumps(b.snapshot()))

    def test_bad_generator_results_fail(self):
        for result in (None, "text", {"report": ""}, {"model": "m"}, {"report": 5}):
            with self.subTest(result=result):
                b = self.make(generator=lambda *a, _r=result, **k: _r)
                self.assertEqual(wait_finished(b, b.submit(GOOD)["id"])["status"], "failed")

    def test_result_fields_coerced(self):
        b = self.make(generator=lambda *a, **k: {"report": "ok", "model": 7, "tokens": True})
        job = wait_finished(b, b.submit(GOOD)["id"])
        self.assertEqual((job["status"], job["model"], job["tokens"]), ("done", "", 0))

    def test_live_requires_availability(self):
        b = self.make()
        with self.assertRaises(ValidationError):
            b.submit({**GOOD, "live": True})
        gen = mock.Mock(side_effect=fake_generate)
        b2 = self.make(generator=gen, live_check=lambda: True)
        # Even when live is available, omitting live or setting live=False stays offline.
        without_live = {k: v for k, v in GOOD.items() if k != "live"}
        job_default = wait_finished(b2, b2.submit(without_live)["id"])
        self.assertFalse(job_default["live"])
        self.assertEqual(gen.call_args.kwargs, {"live": False})
        job_explicit_false = wait_finished(b2, b2.submit({**GOOD, "live": False})["id"])
        self.assertFalse(job_explicit_false["live"])
        self.assertEqual(gen.call_args.kwargs, {"live": False})
        # Live generation happens only when explicitly requested with live=True.
        job = wait_finished(b2, b2.submit({**GOOD, "live": True})["id"])
        self.assertTrue(job["live"])
        self.assertEqual(gen.call_args.kwargs, {"live": True})

    def test_live_check_exception_means_unavailable(self):
        def broken():
            raise RuntimeError("no key")
        self.assertFalse(self.make(live_check=broken).live_available())

    def test_concurrency_bounded_to_four(self):
        release = threading.Event()
        lock = threading.Lock()
        state = {"now": 0, "peak": 0}

        def slow(*a, **k):
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            release.wait(5)
            with lock:
                state["now"] -= 1
            return {"report": "ok", "model": "m", "tokens": 1}

        b = self.make(generator=slow)
        ids = [b.submit(GOOD)["id"] for _ in range(8)]
        deadline = time.monotonic() + 3
        while state["now"] < 4 and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.1)
        statuses = [b.get(i)["status"] for i in ids]
        self.assertEqual(statuses.count("running"), 4)
        self.assertEqual(statuses.count("queued"), 4)
        release.set()
        for i in ids:
            self.assertEqual(wait_finished(b, i)["status"], "done")
        self.assertEqual(state["peak"], 4)

    def test_pending_cap(self):
        release = threading.Event()
        self.addCleanup(release.set)
        b = self.make(generator=lambda *a, **k: release.wait(5) and {"report": "ok"},
                      max_pending=3)
        for _ in range(3):
            b.submit(GOOD)
        with self.assertRaises(BoardFull):
            b.submit(GOOD)

    def test_history_cap_evicts_oldest_finished(self):
        b = self.make(max_history=3)
        ids = []
        for _ in range(5):
            ids.append(b.submit(GOOD)["id"])
            wait_finished(b, ids[-1])
        b.submit(GOOD)  # triggers eviction
        kept = [j["id"] for j in b.snapshot()["jobs"]]
        self.assertEqual(len(kept), 3)
        self.assertNotIn(ids[0], kept)
        self.assertIn(ids[4], kept)

    def test_snapshot_is_a_copy(self):
        b = self.make()
        job_id = b.submit(GOOD)["id"]
        wait_finished(b, job_id)
        b.snapshot()["jobs"][0]["title"] = "mutated"
        self.assertEqual(b.get(job_id)["title"], GOOD["title"])

    def test_report_markdown(self):
        b = self.make()
        job = wait_finished(b, b.submit({**GOOD, "description": "line1\n# not a heading"})["id"])
        md = report_markdown(job)
        self.assertTrue(md.startswith("# Firebreak remediation: SQL injection in login\n"))
        self.assertIn("- Severity: high", md)
        self.assertIn("    # not a heading", md)  # submitted text is indented, not live markdown
        self.assertIn("## Remediation", md)
        self.assertIn("Use parameterized queries.", md)

    def test_report_markdown_avoids_duplicate_finding_text(self):
        from firebreak import remediation as rem_mod
        desc = "Unique finding marker 9a8b7c.\n```\ninner fence\n```\nSecond line."
        b = self.make(generator=rem_mod.generate)
        job = wait_finished(b, b.submit({**GOOD, "description": desc})["id"])
        md = report_markdown(job)
        self.assertEqual(md.count("Unique finding marker 9a8b7c."), 1)
        self.assertIn("## Finding (as submitted)", md)
        self.assertNotIn("## Finding as supplied", md)
        self.assertIn("## Plan", md)
        self.assertIn("## Regression checks", md)


class RemediationImportTests(unittest.TestCase):
    """Default hooks import firebreak.remediation lazily; mocked here, never live."""

    def test_missing_module_means_not_live(self):
        import firebreak
        saved = firebreak.__dict__.pop("remediation", None)
        try:
            with mock.patch.dict(sys.modules, {"firebreak.remediation": None}):
                self.assertFalse(board_mod.default_live_available())
        finally:
            if saved is not None:
                firebreak.remediation = saved

    def test_uses_remediation_module(self):
        fake = types.ModuleType("firebreak.remediation")
        fake.live_available = mock.Mock(return_value=True)
        fake.generate = mock.Mock(return_value={"report": "r", "model": "m", "tokens": 3})
        with mock.patch.dict(sys.modules, {"firebreak.remediation": fake}):
            import firebreak
            with mock.patch.object(firebreak, "remediation", fake, create=True):
                self.assertTrue(board_mod.default_live_available())
                out = board_mod.default_generate("t", "d", "low", live=False)
        self.assertEqual(out["tokens"], 3)
        fake.generate.assert_called_once_with("t", "d", "low", live=False)


class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        static = Path(cls.tmp.name) / "static"
        static.mkdir()
        (static / "index.html").write_text("<!doctype html><title>Firebreak</title>")
        (static / "app.js").write_text("console.log('fb');")
        (static / "style.css").write_text("body{}")
        (Path(cls.tmp.name) / "secret.txt").write_text("nope")
        cls.gen_release = threading.Event()
        cls.gen_release.set()

        def gen(title, description, severity, live=False):
            cls.gen_release.wait(5)
            return fake_generate(title, description, severity, live)

        cls.board = Board(generator=gen, live_check=lambda: False)
        cls.httpd = server_mod.make_server(0, board=cls.board, static_dir=static, quiet=True)
        cls.port = cls.httpd.port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.gen_release.set()
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.board.shutdown()
        cls.tmp.cleanup()

    def request(self, method, path, body=None, headers=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host if host is not None else f"127.0.0.1:{self.port}")
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
        hdrs = {"Content-Type": "application/json"} if data is not None else {}
        hdrs.update(headers or {})
        for k, v in hdrs.items():
            conn.putheader(k, v)
        if data is not None and "Content-Length" not in hdrs:
            conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        resp = conn.getresponse()
        return resp, resp.read()

    def json_of(self, raw):
        return json.loads(raw.decode())

    def post_job(self, payload=GOOD, **kw):
        return self.request("POST", "/api/jobs", payload, **kw)

    def test_board_endpoint(self):
        resp, raw = self.request("GET", "/api/board")
        self.assertEqual(resp.status, 200)
        self.assertTrue(resp.getheader("Content-Type").startswith("application/json"))
        data = self.json_of(raw)
        self.assertEqual(set(data), {"jobs", "live_available"})
        self.assertIs(data["live_available"], False)

    def test_create_and_download_report(self):
        resp, raw = self.post_job(headers={"Origin": f"http://localhost:{self.port}",
                                           "Sec-Fetch-Site": "same-origin"})
        self.assertEqual(resp.status, 201, raw)
        job = self.json_of(raw)
        self.assertEqual(set(job), JOB_KEYS)
        self.assertEqual(resp.getheader("Location"), f"/api/jobs/{job['id']}")
        wait_finished(self.board, job["id"])
        resp, raw = self.request("GET", "/api/board")
        self.assertIn(job["id"], [j["id"] for j in self.json_of(raw)["jobs"]])
        resp, raw = self.request("GET", f"/api/jobs/{job['id']}/report")
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Content-Type"), "text/markdown; charset=utf-8")
        self.assertEqual(resp.getheader("Content-Disposition"),
                         f'attachment; filename="firebreak-{job["id"]}.md"')
        self.assertIn("Use parameterized queries.", raw.decode())

    def test_report_not_ready_and_missing(self):
        self.gen_release.clear()
        try:
            _, raw = self.post_job()
            job_id = self.json_of(raw)["id"]
            resp, raw = self.request("GET", f"/api/jobs/{job_id}/report")
            self.assertEqual(resp.status, 409)
            self.assertIn("error", self.json_of(raw))
        finally:
            self.gen_release.set()
        wait_finished(self.board, job_id)
        resp, raw = self.request("GET", f"/api/jobs/{'0' * 32}/report")
        self.assertEqual(resp.status, 404)
        self.assertEqual(self.json_of(raw), {"error": "job not found"})
        resp, _ = self.request("GET", "/api/jobs/../../etc/passwd/report")
        self.assertEqual(resp.status, 404)

    def test_validation_errors(self):
        resp, raw = self.post_job({**GOOD, "severity": "urgent"})
        self.assertEqual(resp.status, 400)
        self.assertIn("severity", self.json_of(raw)["error"])
        resp, raw = self.post_job({**GOOD, "live": True})
        self.assertEqual(resp.status, 400)
        self.assertEqual(self.json_of(raw), {"error": "live mode is not available"})
        resp, raw = self.post_job({**GOOD, "description": "d" * 8000})
        self.assertEqual(resp.status, 201)
        wait_finished(self.board, self.json_of(raw)["id"])
        resp, raw = self.post_job({**GOOD, "description": "d" * 8001})
        self.assertEqual(resp.status, 400)
        self.assertIn("8000", self.json_of(raw)["error"])

    def test_bad_bodies(self):
        cases = [
            (b"{not json", {}, 400),
            (b'{"title":"a","title":"b","description":"d","severity":"low"}', {}, 400),
            (b'{"title":NaN}', {}, 400),
            (b"\xff\xfe", {}, 400),
            (json.dumps(GOOD).encode(), {"Content-Type": "text/plain"}, 415),
            (json.dumps(GOOD).encode(), {"Content-Type": "application/x-www-form-urlencoded"}, 415),
            (b"x" * (server_mod.MAX_BODY + 1), {}, 413),
        ]
        for body, headers, status in cases:
            with self.subTest(status=status, body=body[:30]):
                resp, raw = self.request("POST", "/api/jobs", body, headers=headers)
                self.assertEqual(resp.status, status)
                self.assertIn("error", self.json_of(raw))

    def test_missing_content_length(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.putrequest("POST", "/api/jobs", skip_host=True)
        conn.putheader("Host", f"127.0.0.1:{self.port}")
        conn.putheader("Content-Type", "application/json")
        conn.endheaders()
        resp = conn.getresponse()
        self.assertEqual(resp.status, 411)

    def test_host_check(self):
        for host in ("evil.example", f"evil.example:{self.port}", "127.0.0.1:1", ""):
            with self.subTest(host=host):
                resp, raw = self.request("GET", "/api/board", host=host)
                self.assertEqual(resp.status, 403)
                self.assertEqual(self.json_of(raw), {"error": "host not allowed"})
        resp, _ = self.request("GET", "/api/board", host=f"localhost:{self.port}")
        self.assertEqual(resp.status, 200)

    def test_origin_and_fetch_site_checks(self):
        for headers in ({"Origin": "http://evil.example"}, {"Origin": "null"},
                        {"Origin": f"http://127.0.0.1:{self.port}.evil.example"},
                        {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}):
            with self.subTest(headers=headers):
                resp, _ = self.post_job(headers=headers)
                self.assertEqual(resp.status, 403)
                resp, _ = self.request("GET", "/api/board", headers=headers)
                self.assertEqual(resp.status, 403)

    def test_no_cors_and_security_headers(self):
        resp, _ = self.request("GET", "/api/board", headers={"Origin": f"http://127.0.0.1:{self.port}"})
        self.assertIsNone(resp.getheader("Access-Control-Allow-Origin"))
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
        self.assertIn("frame-ancestors 'none'", resp.getheader("Content-Security-Policy"))
        resp, raw = self.request("OPTIONS", "/api/jobs",
                                 headers={"Access-Control-Request-Method": "POST"})
        self.assertEqual(resp.status, 405)
        self.assertIsNone(resp.getheader("Access-Control-Allow-Origin"))

    def test_static_files(self):
        for path, ctype, needle in (("/", "text/html", "Firebreak"),
                                    ("/index.html", "text/html", "Firebreak"),
                                    ("/app.js", "text/javascript", "fb"),
                                    ("/style.css", "text/css", "body")):
            with self.subTest(path=path):
                resp, raw = self.request("GET", path)
                self.assertEqual(resp.status, 200)
                self.assertTrue(resp.getheader("Content-Type").startswith(ctype))
                self.assertIn(needle, raw.decode())

    def test_unknown_and_traversal_paths(self):
        for path in ("/secret.txt", "/../secret.txt", "/static/../secret.txt", "/%2e%2e/secret.txt",
                     "/api/nope", "/api/jobs"):
            with self.subTest(path=path):
                resp, raw = self.request("GET", path)
                self.assertEqual(resp.status, 404)
                self.assertNotIn(b"nope", raw)

    def test_wrong_methods(self):
        resp, _ = self.request("POST", "/api/board", GOOD)
        self.assertEqual(resp.status, 405)
        resp, _ = self.request("DELETE", "/api/board")
        self.assertEqual(resp.status, 405)

    def test_head(self):
        resp, raw = self.request("HEAD", "/api/board")
        self.assertEqual(resp.status, 200)
        self.assertEqual(raw, b"")

    def test_binds_loopback_only(self):
        self.assertEqual(self.httpd.server_address[0], "127.0.0.1")


class MainTests(unittest.TestCase):
    def test_port_parsing(self):
        import argparse
        self.assertEqual(_port("8765"), 8765)
        for bad in ("0", "65536", "-1", "abc", "80.5"):
            with self.subTest(bad=bad):
                with self.assertRaises(argparse.ArgumentTypeError):
                    _port(bad)

    def test_main_serves_on_requested_port(self):
        from firebreak import __main__ as main_mod
        with mock.patch.object(main_mod, "serve") as serve:
            self.assertEqual(main_mod.main(["--port", "9001"]), 0)
        serve.assert_called_once_with(port=9001)
        with mock.patch.object(main_mod, "serve") as serve:
            main_mod.main([])
        serve.assert_called_once_with(port=8765)


if __name__ == "__main__":
    unittest.main()
