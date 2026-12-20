"""Tests for the demo runner and its HTTP routes (no live calls; Docker smoke is offline)."""

import hashlib
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from firebreak import demo as demo_mod  # noqa: E402
from firebreak import server as server_mod  # noqa: E402
from firebreak.board import Board  # noqa: E402
from firebreak.demo import DemoError, DemoRunner, summarize_proof, validate_request  # noqa: E402

PATCH = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n"
BEFORE = {"tests.test_app.T.test_a": "pass", "tests.test_app.T.test_b": "fail"}
AFTER_OK = {"tests.test_app.T.test_a": "pass", "tests.test_app.T.test_b": "pass"}
AFTER_BAD = {"tests.test_app.T.test_a": "fail", "tests.test_app.T.test_b": "pass"}
SECRET = "fw_" + "A" * 24


def proof_doc(status="verified", after=None, patch=True, second=False, **extra):
    doc = {"format": "firebreak-patch-proof/1", "status": status, "before": dict(BEFORE),
           "after": dict(after or AFTER_OK), "error": None, "usage": None,
           "model": None, "patch": None}
    if status == "verified" and patch:
        doc["patch"] = {"file": "patch-20260101T000000Z-abcdef123456.patch",
                        "sha256": hashlib.sha256(PATCH.encode()).hexdigest()}
    if second:
        doc["model"] = {"configured": "router", "actual": "accounts/x/models/glm"}
        doc["usage"] = {"total_tokens": 1000}
        doc["second_pass"] = {"review_usage": {"input_tokens": 200, "output_tokens": 50},
                              "attempts": [
                                  {"attempt": 1, "review": {"verdict": "repair",
                                                            "feedback": "first"}},
                                  {"attempt": 2, "review": {"verdict": "approve",
                                                            "feedback": "looks right"}}]}
    doc.update(extra)
    return doc


# A stand-in for `python -m firebreak.patch`: prints progress (and noise that must
# never surface), then writes a proof (and patch) into FIREBREAK_RUNS_DIR.
FAKE = textwrap.dedent("""
    import json, os, sys, time
    spec = json.loads(sys.argv[1])
    runs = os.environ["FIREBREAK_RUNS_DIR"]
    print("Traceback: raw failure with " + spec.get("secret", ""), file=sys.stderr, flush=True)
    for line in spec.get("lines", []):
        print(line, file=sys.stderr, flush=True)
    time.sleep(spec.get("sleep", 0))
    if spec.get("proof") is not None:
        if spec.get("patch") is not None:
            with open(os.path.join(runs, "patch-20260101T000000Z-abcdef123456.patch"), "w") as f:
                f.write(spec["patch"])
        with open(os.path.join(runs, "patch-x-proof.json"), "w") as f:
            json.dump(spec["proof"], f)
    print("Status: done", flush=True)
    sys.exit(spec.get("code", 0))
""")


def fake_command(spec_for):
    def command(mode):
        return [sys.executable, "-c", FAKE, json.dumps(spec_for(mode))]
    return command


class ValidateRequestTests(unittest.TestCase):
    def test_accepts_exact_shapes(self):
        self.assertEqual(validate_request({"mode": "local"}, False), "local")
        self.assertEqual(validate_request({"mode": "regression"}, False), "regression")
        self.assertEqual(validate_request({"mode": "live", "confirm": True}, True), "live")

    def test_rejects_everything_else(self):
        for payload in (None, [], "local", {}, {"mode": "LOCAL"}, {"mode": "shell"},
                        {"mode": 1}, {"mode": "local", "confirm": True},
                        {"mode": "local", "path": "/etc/passwd"},
                        {"mode": "regression", "args": ["--x"]},
                        {"mode": "live"}, {"mode": "live", "confirm": "true"},
                        {"mode": "live", "confirm": 1},
                        {"mode": "live", "confirm": True, "max_repairs": 9}):
            with self.subTest(payload=payload), self.assertRaises(DemoError) as cm:
                validate_request(payload, True)
            self.assertEqual(cm.exception.code, 400)

    def test_live_gated(self):
        with self.assertRaises(DemoError) as cm:
            validate_request({"mode": "live", "confirm": True}, False)
        self.assertEqual(cm.exception.code, 409)


class CommandTests(unittest.TestCase):
    def test_fixed_argv(self):
        case = str(demo_mod.CASE_DIR)
        local = demo_mod.build_command("local")
        self.assertEqual(local[1:5], ["-E", "-B", "-u", "-m"])
        self.assertIn("firebreak.patch", local)
        self.assertEqual(local[local.index("--root") + 1], case)
        self.assertEqual(local[local.index("--edits") + 1],
                         str(demo_mod.CASE_DIR / "good_edits.json"))
        self.assertNotIn("--second-pass", local)
        bad = demo_mod.build_command("regression")
        self.assertEqual(bad[bad.index("--edits") + 1], str(demo_mod.CASE_DIR / "bad_edits.json"))
        live = demo_mod.build_command("live")
        self.assertNotIn("--edits", live)
        self.assertEqual(live[-3:], ["--second-pass", "--max-repairs", "2"])
        with self.assertRaises(ValueError):
            demo_mod.build_command("other")

    def test_bundled_case_files(self):
        names = sorted(str(p.relative_to(demo_mod.CASE_DIR))
                       for p in demo_mod.CASE_DIR.rglob("*") if p.is_file()
                       and "__pycache__" not in p.parts)
        self.assertEqual(names, ["app.py", "bad_edits.json", "finding.json", "good_edits.json",
                                 "tests/test_app.py"])

    def test_live_check_never_raises(self):
        runner = DemoRunner(live_check=lambda: 1 / 0)
        self.assertFalse(runner.live_available())


class SummarizeProofTests(unittest.TestCase):
    def test_local_verified(self):
        out = summarize_proof(proof_doc(), "local")
        self.assertEqual(out["status"], "verified")
        self.assertEqual(out["before"], BEFORE)
        self.assertEqual(out["after"], AFTER_OK)
        self.assertEqual((out["error"], out["model"], out["tokens"], out["rounds"]),
                         ("", "", 0, 1))

    def test_rejected_and_failed_map_to_fixed_messages(self):
        out = summarize_proof(proof_doc("not_verified", AFTER_BAD, error="raw /home/x"),
                              "regression")
        self.assertEqual(out["status"], "rejected")
        self.assertNotIn("/home", out["error"])
        for status in ("baseline_error", "verification_error", "review_failed", "weird"):
            with self.subTest(status=status):
                out = summarize_proof(proof_doc(status, error="Traceback /root"), "live")
                self.assertEqual(out["status"], "failed")
                self.assertNotIn("Traceback", out["error"])
        self.assertEqual(summarize_proof(proof_doc("repair_limit_reached"), "live")["status"],
                         "rejected")

    def test_second_pass_fields(self):
        doc = proof_doc(second=True)
        doc["second_pass"]["attempts"][1]["review"]["feedback"] = f"ok key={SECRET}\x07"
        out = summarize_proof(doc, "live")
        self.assertEqual(out["rounds"], 2)
        self.assertEqual(out["tokens"], 1250)
        self.assertEqual(out["model"], "accounts/x/models/glm")
        self.assertTrue(out["review"].startswith("approve: ok"))
        self.assertNotIn(SECRET, out["review"])
        self.assertNotIn("\x07", out["review"])

    def test_filters_test_map(self):
        doc = proof_doc(after={"ok.id": "pass", "bad\nid": "pass", "e.id": "error"})
        self.assertEqual(summarize_proof(doc, "local")["after"], {"ok.id": "pass"})

    def test_rejects_unknown_format(self):
        for doc in (None, [], {"format": "other"}):
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                summarize_proof(doc, "local")


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.runs = Path(self.tmp.name) / "runs"

    def runner(self, spec_for, **kw):
        r = DemoRunner(live_check=kw.pop("live", lambda: False), runs_root=self.runs,
                       command=fake_command(spec_for), **kw)
        self.addCleanup(r.shutdown, 10)
        return r

    def run_one(self, runner, payload):
        started = runner.start(payload)
        self.assertEqual(started["status"], "running")
        runner.wait(30)
        return runner.get(started["id"])

    def assert_clean(self):
        self.assertEqual(list(self.runs.iterdir()) if self.runs.exists() else [], [])

    def test_verified_run_collects_patch_and_proof(self):
        r = self.runner(lambda m: {"proof": proof_doc(), "patch": PATCH, "secret": SECRET})
        run = self.run_one(r, {"mode": "local"})
        self.assertEqual(run["status"], "verified")
        self.assertEqual(run["stage"], "done")
        self.assertEqual(run["patch"], PATCH)
        self.assertEqual(run["after"], AFTER_OK)
        self.assertIsInstance(run["elapsed_ms"], int)
        self.assertEqual(set(run), {"id", "mode", "status", "stage", "elapsed_ms", "before",
                                    "after", "patch", "error", "model", "tokens", "review",
                                    "rounds"})
        self.assertEqual(r.patch(run["id"]), (True, PATCH.encode()))
        found, proof = r.proof(run["id"])
        self.assertTrue(found)
        self.assertEqual(json.loads(proof)["status"], "verified")
        dumped = json.dumps(r.state())
        self.assertNotIn(SECRET, dumped)
        self.assertNotIn("Traceback", dumped)
        self.assert_clean()

    def test_regression_rejected_has_no_patch(self):
        r = self.runner(lambda m: {"proof": proof_doc("not_verified", AFTER_BAD), "code": 1})
        run = self.run_one(r, {"mode": "regression"})
        self.assertEqual(run["status"], "rejected")
        self.assertEqual(run["patch"], "")
        self.assertEqual(r.patch(run["id"]), (True, None))
        self.assertTrue(r.proof(run["id"])[1])
        self.assert_clean()

    def test_patch_hash_mismatch_fails(self):
        r = self.runner(lambda m: {"proof": proof_doc(), "patch": PATCH + "tampered\n"})
        run = self.run_one(r, {"mode": "local"})
        self.assertEqual(run["status"], "failed")
        self.assertEqual(run["patch"], "")
        self.assertEqual(r.patch(run["id"]), (True, None))

    def test_no_proof_is_failed_with_fixed_error(self):
        r = self.runner(lambda m: {"proof": None, "code": 2, "secret": SECRET})
        run = self.run_one(r, {"mode": "local"})
        self.assertEqual(run["status"], "failed")
        self.assertEqual(run["error"], "the run could not start (input or setup error)")
        self.assertEqual(r.proof(run["id"]), (True, None))
        self.assert_clean()

    def test_live_progress_and_fields(self):
        lines = ["LIVE second pass: ...",
                 "[second pass] round 1: requesting the first proposal from Fireworks",
                 "[second pass] round 1: 4/5 tests pass, review repair; so far",
                 "[second pass] round 2: requesting repair 1/2 from Fireworks",
                 "[second pass] round 2: 5/5 tests pass, review approve; so far"]
        r = self.runner(lambda m: {"proof": proof_doc(second=True), "patch": PATCH,
                                   "lines": lines}, live=lambda: True)
        run = self.run_one(r, {"mode": "live", "confirm": True})
        self.assertEqual(run["status"], "verified")
        self.assertEqual((run["rounds"], run["tokens"]), (2, 1250))
        self.assertEqual(run["review"], "approve: looks right")

    def test_stage_parser(self):
        r = DemoRunner(live_check=lambda: False, runs_root=self.runs)
        r._runs["x"] = {"stage": "", "rounds": 0}
        for line, stage in (("LIVE second pass: x", "round 1: requesting proposal"),
                            ("[second pass] round 2: requesting repair 1/2",
                             "round 2: requesting repair"),
                            ("[second pass] round 2: 5/5 tests pass, review approve; so far",
                             "round 2: 5/5 tests pass, review approve"),
                            ("random raw noise " + SECRET, "round 2: 5/5 tests pass, review "
                                                           "approve"),
                            ("Status: verified", "writing proof")):
            r._on_line("x", "live", line)
            self.assertEqual(r._runs["x"]["stage"], stage)
        self.assertEqual(r._runs["x"]["rounds"], 2)

    def test_one_at_a_time_and_running_snapshot(self):
        r = self.runner(lambda m: {"proof": proof_doc(), "patch": PATCH, "sleep": 1.5})
        first = r.start({"mode": "local"})
        with self.assertRaises(DemoError) as cm:
            r.start({"mode": "regression"})
        self.assertEqual(cm.exception.code, 409)
        time.sleep(0.3)
        mid = r.state()["run"]
        self.assertEqual(mid["status"], "running")
        self.assertEqual(mid["id"], first["id"])
        self.assertGreater(mid["elapsed_ms"], 0)
        self.assertEqual(r.patch(first["id"]), (True, None))
        r.wait(30)
        self.assertEqual(r.get(first["id"])["status"], "verified")
        second = r.start({"mode": "regression"})  # allowed once the first finished
        r.wait(30)
        self.assertNotEqual(second["id"], first["id"])

    def test_timeout_stops_process_and_cleans_up(self):
        r = self.runner(lambda m: {"proof": proof_doc(), "sleep": 60},
                        timeouts={"local": 0.5})
        t0 = time.monotonic()
        run = self.run_one(r, {"mode": "local"})
        self.assertLess(time.monotonic() - t0, 25)
        self.assertEqual(run["status"], "failed")
        self.assertIn("time limit", run["error"])
        self.assert_clean()

    def test_live_rejected_when_unavailable(self):
        r = self.runner(lambda m: {}, live=lambda: False)
        with self.assertRaises(DemoError):
            r.start({"mode": "live", "confirm": True})
        self.assertIsNone(r.state()["run"])

    def test_history_is_bounded(self):
        r = self.runner(lambda m: {"proof": proof_doc(), "patch": PATCH})
        r._clock = time.monotonic
        with unittest.mock.patch.object(demo_mod, "MAX_HISTORY", 3):
            ids = []
            for _ in range(5):
                ids.append(r.start({"mode": "local"})["id"])
                r.wait(30)
        self.assertEqual(list(r._runs), ids[-3:])
        self.assertEqual(set(r._artifacts) - set(ids[-3:]), set())
        self.assertIsNone(r.get(ids[0]))

    def test_shutdown_refuses_new_runs(self):
        r = self.runner(lambda m: {})
        r.shutdown()
        with self.assertRaises(DemoError) as cm:
            r.start({"mode": "local"})
        self.assertEqual(cm.exception.code, 503)




class FakeDemo:
    def __init__(self):
        self.live = False
        self.started = []
        self.run = {"id": "a" * 32, "mode": "local", "status": "verified", "stage": "done",
                    "elapsed_ms": 5, "before": BEFORE, "after": AFTER_OK, "patch": PATCH,
                    "error": "", "model": "", "tokens": 0, "review": "", "rounds": 1}

    def state(self):
        return {"live_available": self.live, "source": demo_mod.SOURCE,
                "run": self.run if self.started else None}

    def start(self, payload):
        validate_request(payload, self.live)
        self.started.append(payload)
        return dict(self.run, status="running", stage="queued")

    def get(self, run_id):
        return self.run if run_id == self.run["id"] else None

    def proof(self, run_id):
        return (run_id == self.run["id"], b'{"status": "verified"}\n'
                if run_id == self.run["id"] else None)

    def patch(self, run_id):
        if run_id == "b" * 32:
            return True, None
        return (run_id == self.run["id"], PATCH.encode() if run_id == self.run["id"] else None)

    def shutdown(self, timeout=0):
        pass


class HTTPDemoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.static = Path(self.tmp.name) / "static"
        self.static.mkdir()
        (self.static / "index.html").write_text("<!doctype html><title>Board</title>")
        (Path(self.tmp.name) / "secret.txt").write_text("nope")
        self.demo = FakeDemo()
        self.board = Board(generator=lambda *a, **k: {}, live_check=lambda: False)
        self.httpd = server_mod.make_server(0, board=self.board, static_dir=self.static,
                                            quiet=True, demo=self.demo)
        self.port = self.httpd.port
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.board.shutdown)
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def request(self, method, path, body=None, headers=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host if host is not None else f"127.0.0.1:{self.port}")
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            conn.putheader("Content-Type", (headers or {}).pop("Content-Type",
                                                                "application/json"))
            conn.putheader("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            conn.putheader(k, v)
        conn.endheaders(data)
        resp = conn.getresponse()
        return resp, resp.read()

    def test_get_state(self):
        resp, raw = self.request("GET", "/api/demo")
        self.assertEqual(resp.status, 200)
        self.assertEqual(json.loads(raw), {"live_available": False, "source": demo_mod.SOURCE,
                                           "run": None})
        self.assertIn("frame-ancestors 'none'", resp.getheader("Content-Security-Policy"))

    def test_get_demo_serves_bundled_cart_source(self):
        self.httpd.demo = DemoRunner(live_check=lambda: False)
        self.addCleanup(self.httpd.demo.shutdown)
        resp, raw = self.request("GET", "/api/demo")
        self.assertEqual(resp.status, 200)
        source = json.loads(raw)["source"]
        cart = Path(__file__).resolve().parents[1] / "firebreak" / "demo_case" / "app.py"
        self.assertEqual(source, cart.read_text(encoding="utf-8"))
        self.assertEqual(source.splitlines()[7].strip(), 'total += item["unit_price"]')

    def test_post_valid_returns_202(self):
        resp, raw = self.request("POST", "/api/demo", {"mode": "local"})
        self.assertEqual(resp.status, 202)
        body = json.loads(raw)
        self.assertEqual(body["status"], "running")
        self.assertEqual(resp.getheader("Location"), f"/api/demo/{body['id']}")

    def test_post_invalid(self):
        for payload, status in (({"mode": "live"}, 400), ({"mode": "x"}, 400),
                                ({"mode": "local", "extra": 1}, 400),
                                ({"mode": "live", "confirm": True}, 409)):
            with self.subTest(payload=payload):
                resp, _ = self.request("POST", "/api/demo", payload)
                self.assertEqual(resp.status, status)
        resp, _ = self.request("POST", "/api/demo", b'{"mode":"local","mode":"local"}')
        self.assertEqual(resp.status, 400)
        resp, _ = self.request("POST", "/api/demo", b"mode=local",
                               headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(resp.status, 415)
        self.assertEqual(self.demo.started, [])

    def test_live_when_available(self):
        self.demo.live = True
        resp, _ = self.request("POST", "/api/demo", {"mode": "live", "confirm": True})
        self.assertEqual(resp.status, 202)

    def test_guards_apply(self):
        resp, _ = self.request("POST", "/api/demo", {"mode": "local"},
                               headers={"Origin": "http://evil.example"})
        self.assertEqual(resp.status, 403)
        resp, _ = self.request("POST", "/api/demo", {"mode": "local"},
                               headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(resp.status, 403)
        resp, _ = self.request("GET", "/api/demo", host="evil.example")
        self.assertEqual(resp.status, 403)
        self.assertEqual(self.demo.started, [])

    def test_downloads(self):
        rid = "a" * 32
        resp, raw = self.request("GET", f"/api/demo/{rid}")
        self.assertEqual((resp.status, json.loads(raw)["id"]), (200, rid))
        resp, raw = self.request("GET", f"/api/demo/{rid}/proof")
        self.assertEqual(resp.status, 200)
        self.assertTrue(resp.getheader("Content-Type").startswith("application/json"))
        self.assertIn("attachment", resp.getheader("Content-Disposition"))
        resp, raw = self.request("GET", f"/api/demo/{rid}/patch")
        self.assertEqual((resp.status, raw), (200, PATCH.encode()))
        self.assertTrue(resp.getheader("Content-Type").startswith("text/x-diff"))
        self.assertIn(f"firebreak-demo-{rid}.patch", resp.getheader("Content-Disposition"))
        resp, _ = self.request("GET", f"/api/demo/{'b' * 32}/patch")
        self.assertEqual(resp.status, 409)
        for path in (f"/api/demo/{'c' * 32}/proof", "/api/demo/zz/proof",
                     f"/api/demo/{rid}/../../secret.txt", f"/api/demo/{rid}/other",
                     f"/api/demo/{rid.upper()}/proof"):
            with self.subTest(path=path):
                resp, raw = self.request("GET", path)
                self.assertEqual(resp.status, 404)
                self.assertNotIn(b"nope", raw)
        resp, _ = self.request("POST", f"/api/demo/{rid}/proof", {"mode": "local"})
        self.assertEqual(resp.status, 405)

    def test_static_routes(self):
        resp, raw = self.request("GET", "/")
        self.assertEqual((resp.status, raw), (200, b"<!doctype html><title>Board</title>"))
        for path in ("/repair.js", "/benchmark.json", "/benchmarks.html"):
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[0].status, 404)
        files = {"repair.html": ("/", "text/html", "R"), "repair.js": ("/repair.js",
                 "text/javascript", "J"), "repair.css": ("/repair.css", "text/css", "C"),
                 "benchmarks.html": ("/benchmarks.html", "text/html", "BH"),
                 "benchmarks.js": ("/benchmarks.js", "text/javascript", "BJ"),
                 "benchmarks.css": ("/benchmarks.css", "text/css", "BC"),
                 "benchmark.json": ("/benchmark.json", "application/json", '{"b":1}')}
        for name, (_p, _c, content) in files.items():
            (self.static / name).write_text(content)
        for name, (path, ctype, content) in files.items():
            with self.subTest(path=path):
                resp, raw = self.request("GET", path)
                self.assertEqual(resp.status, 200)
                self.assertTrue(resp.getheader("Content-Type").startswith(ctype))
                self.assertEqual(raw.decode(), content)
        resp, raw = self.request("GET", "/index.html")
        self.assertIn(b"Board", raw)
        for path in ("/secret.txt", "/../secret.txt", "/repair.html", "/static/repair.js"):
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[0].status, 404)


def _docker_ready() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    try:
        return subprocess.run([docker, "image", "inspect", "python:3.12-slim"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@unittest.skipUnless(_docker_ready(), "Docker and the python:3.12-slim image are required")
class RealDockerSmokeTests(unittest.TestCase):
    """Offline end-to-end: real firebreak.patch subprocess, real Docker tests, over HTTP."""

    def test_local_and_regression(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        runs = Path(tmp.name) / "runs"
        runner = DemoRunner(live_check=lambda: False, runs_root=runs)
        board = Board(generator=lambda *a, **k: {}, live_check=lambda: False)
        httpd = server_mod.make_server(0, board=board, quiet=True, demo=runner)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(board.shutdown)
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.addCleanup(runner.shutdown)

        def call(method, path, body=None):
            conn = http.client.HTTPConnection("127.0.0.1", httpd.port, timeout=30)
            try:
                headers = {"Host": f"127.0.0.1:{httpd.port}"}
                data = None
                if body is not None:
                    data = json.dumps(body).encode()
                    headers.update({"Content-Type": "application/json",
                                    "Content-Length": str(len(data))})
                conn.request(method, path, data, headers)
                resp = conn.getresponse()
                return resp.status, resp.read()
            finally:
                conn.close()

        status, raw = call("GET", "/api/demo")
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["live_available"])
        status, _ = call("POST", "/api/demo", {"mode": "live", "confirm": True})
        self.assertEqual(status, 409)
        results = {}
        for mode in ("local", "regression"):
            status, raw = call("POST", "/api/demo", {"mode": mode})
            self.assertEqual(status, 202, raw)
            rid = json.loads(raw)["id"]
            deadline = time.monotonic() + 400
            while time.monotonic() < deadline:
                status, raw = call("GET", "/api/demo")
                run = json.loads(raw)["run"]
                if run["status"] != "running":
                    break
                time.sleep(0.5)
            self.assertEqual(run["id"], rid)
            results[mode] = run
        local, bad = results["local"], results["regression"]
        target = "tests.test_app.ShoppingCartTests.test_subtotal_multiple_quantities"
        discount = "tests.test_app.ShoppingCartTests.test_apply_discount"
        self.assertEqual(local["status"], "verified", local["error"])
        self.assertEqual(local["before"][target], "fail")
        self.assertTrue(all(v == "pass" for v in local["after"].values()))
        self.assertIn('+        total += item["unit_price"] * item["quantity"]', local["patch"])
        status, raw = call("GET", f"/api/demo/{local['id']}/patch")
        self.assertEqual((status, raw.decode()), (200, local["patch"]))
        status, raw = call("GET", f"/api/demo/{local['id']}/proof")
        self.assertEqual(status, 200)
        proof = json.loads(raw)
        self.assertEqual((proof["format"], proof["mode"], proof["status"]),
                         ("firebreak-patch-proof/1", "local-edits", "verified"))
        self.assertFalse(proof["http_attempted"])
        self.assertEqual(bad["status"], "rejected")
        self.assertEqual(bad["after"][discount], "fail")
        self.assertEqual(bad["patch"], "")
        status, _ = call("GET", f"/api/demo/{bad['id']}/patch")
        self.assertEqual(status, 409)
        status, raw = call("GET", f"/api/demo/{bad['id']}/proof")
        self.assertEqual((status, json.loads(raw)["status"]), (200, "not_verified"))
        self.assertEqual(list(runs.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
