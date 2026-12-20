"""Tests for importing existing Semgrep JSON / SARIF reports (offline only).

All report data is synthetic and benign (maintenance-style findings). Nothing
here runs Semgrep, opens paths named in a report, or makes non-loopback calls.
"""

import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from firebreak import __main__ as cli  # noqa: E402
from firebreak import remediation as rem_mod  # noqa: E402
from firebreak import semgrep_import as si  # noqa: E402
from firebreak.board import MAX_DESCRIPTION, MAX_TITLE, validate_submission  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
SNIPPET = "SNIPPET-MARKER-should-not-appear"
META = "METADATA-MARKER-should-not-appear"


def semgrep_doc():
    def res(check_id, path, line, sev, msg, **extra):
        return {"check_id": check_id, "path": path,
                "start": {"line": line, "col": 1, "offset": 0},
                "end": {"line": line, "col": 20, "offset": 19},
                "extra": {"message": msg, "severity": sev, "lines": f"    {SNIPPET}",
                          "fingerprint": "requires login",
                          "metadata": {"category": "maintainability", "references": [META]},
                          "is_ignored": False, **extra}}
    return {
        "version": "1.99.0",
        "results": [
            res("dockerfile.maintenance.eol-base-image", "services/billing/Dockerfile", 1, "ERROR",
                "Base image python:3.8-slim is end-of-life; move to a supported tag."),
            res("python.maintenance.deprecated-utcnow", "app/clock.py", 12, "WARNING",
                "datetime.utcnow() is deprecated; use datetime.now(timezone.utc)."),
            res("python.maintenance.deprecated-utcnow", "app/clock.py", 12, "WARNING",
                "datetime.utcnow() is deprecated; use datetime.now(timezone.utc)."),  # dup
            res("yaml.maintenance.unpinned-ci-image", "ci/build.yml", 7, "INFO",
                "CI image tag is floating; pin a version for reproducible builds."),
            res("python.maintenance.todo-left", "app/util.py", 3, "INFO",
                "Leftover TODO marker.", is_ignored=True),  # nosemgrep
            "not-an-object",
        ],
        "errors": [{"type": "Syntax error", "message": "Could not parse vendor/x.py"}],
        "paths": {"scanned": ["app/clock.py"]},
    }


def sarif_doc(secret_path="/nonexistent/sentinel.txt"):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "inlineExternalProperties": [],
        "runs": [{
            "tool": {"driver": {"name": "Semgrep OSS", "rules": [
                {"id": "maint.eol-runtime", "helpUri": "https://example.invalid/help",
                 "defaultConfiguration": {"level": "error"},
                 "properties": {"security-severity": "9.1", "tags": [META]}},
                {"id": "maint.deprecated-api", "defaultConfiguration": {"level": "note"}},
                {"id": "maint.lint"},
            ]}},
            "invocations": [{"executionSuccessful": True}],
            "originalUriBaseIds": {"SRCROOT": {"uri": "file:///should/not/be/used/"}},
            "results": [
                {"ruleId": "maint.eol-runtime", "level": "error",
                 "message": {"text": "Node 16 runtime is end-of-life in deploy/function.yaml."},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "deploy/function.yaml", "uriBaseId": "SRCROOT"},
                     "region": {"startLine": 4, "snippet": {"text": SNIPPET}}}}]},
                {"ruleId": "maint.deprecated-api",  # no level -> rule default (note -> low)
                 "message": {"text": "Uses deprecated logging.warn alias."},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": secret_path},
                     "region": {"startLine": 9}}}]},
                {"ruleId": "maint.lint", "level": "warning",
                 "message": {"text": "Accepted suppression."},
                 "suppressions": [{"kind": "inSource"}],
                 "locations": []},
                {"ruleId": "maint.lint", "level": "warning",
                 "message": {"text": "Under review is still active."},
                 "suppressions": [{"kind": "external", "status": "underReview"}],
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "lib/a.py"}, "region": {"startLine": 2}}}]},
                {"ruleId": "maint.lint", "level": "warning", "baselineState": "absent",
                 "message": {"text": "Fixed already."}},
                {"rule": {"id": "maint.rule-by-object"}, "level": "bogus",
                 "message": {"id": "default"}},
            ],
        }, "bad-run", {"tool": {}, "results": None}],
    }


def encode(doc):
    return json.dumps(doc).encode("utf-8")


class NoNetworkMixin:
    def setUp(self):
        super().setUp()
        for target in (mock.patch.object(socket, "create_connection",
                                         side_effect=AssertionError("network")),
                       mock.patch.object(urllib.request, "urlopen",
                                         side_effect=AssertionError("network")),
                       mock.patch.object(rem_mod, "_build_opener",
                                         side_effect=AssertionError("live call"))):
            target.start()
            self.addCleanup(target.stop)


class SemgrepJsonTests(NoNetworkMixin, unittest.TestCase):
    def test_parses_maps_dedups_suppresses(self):
        r = si.parse_report(encode(semgrep_doc()), limit=32)
        self.assertEqual(r.fmt, "semgrep-json")
        self.assertEqual(r.counts, {"results": 6, "imported": 3, "suppressed": 1, "duplicates": 1,
                                    "invalid": 1, "over_limit": 0})
        self.assertEqual([f["severity"] for f in r.findings], ["high", "medium", "low"])
        first = r.findings[0]
        self.assertEqual(first["title"],
                         "Semgrep dockerfile.maintenance.eol-base-image at services/billing/Dockerfile:1")
        self.assertIn("Rule: dockerfile.maintenance.eol-base-image", first["description"])
        self.assertIn("Location: services/billing/Dockerfile:1", first["description"])
        self.assertIn("Reported severity: ERROR", first["description"])
        self.assertIn("python:3.8-slim is end-of-life", first["description"])
        self.assertTrue(any("Semgrep error" in w for w in r.warnings))
        blob = json.dumps(r.findings)
        for marker in (SNIPPET, META, "fingerprint", "requires login"):
            self.assertNotIn(marker, blob)
        for f in r.findings:
            self.assertIs(f["live"], False)
            self.assertEqual(validate_submission(f), f)

    def test_unknown_severity_and_missing_fields(self):
        doc = {"results": [{"extra": {"severity": "WHATEVER"}}, {"check_id": "x", "path": "p",
                                                                  "start": {"line": True}}]}
        r = si.parse_report(encode(doc), limit=32)
        self.assertEqual([f["severity"] for f in r.findings], ["medium", "medium"])
        self.assertIn("(rule id not supplied)", r.findings[0]["title"])
        self.assertIn("(no message text supplied)", r.findings[0]["description"])
        self.assertEqual(r.findings[1]["title"], "Semgrep x at p")
        self.assertTrue(any("no recognised severity" in w for w in r.warnings))
        self.assertTrue(any("placeholders" in w for w in r.warnings))

    def test_new_style_severities(self):
        doc = {"results": [{"check_id": f"r{i}", "path": "a", "extra": {"severity": s, "message": "m"}}
                           for i, s in enumerate(["CRITICAL", "HIGH", "MEDIUM", "LOW"])]}
        r = si.parse_report(encode(doc), limit=32)
        self.assertEqual([f["severity"] for f in r.findings], ["critical", "high", "medium", "low"])

    def test_control_chars_and_long_fields_fit_board_limits(self):
        doc = {"results": [{"check_id": "r." + "x" * 400, "path": "p\u202e\x1b[31m" + "d/" * 300,
                            "start": {"line": 5},
                            "extra": {"severity": "WARNING",
                                      "message": "line1\r\n\x00bad\u2066\n" + "y" * 20000}}]}
        r = si.parse_report(encode(doc), limit=32)
        f = r.findings[0]
        self.assertLessEqual(len(f["title"]), MAX_TITLE)
        self.assertLessEqual(len(f["description"]), MAX_DESCRIPTION)
        self.assertNotIn("\x1b", f["title"] + f["description"])
        self.assertNotIn("\u202e", f["title"] + f["description"])
        self.assertIn("line1\nbad\n", f["description"])
        self.assertEqual(validate_submission(f), f)


class SarifTests(NoNetworkMixin, unittest.TestCase):
    def test_parses_runs_levels_rules_suppressions(self):
        with tempfile.TemporaryDirectory() as tmp:
            sentinel = Path(tmp) / "sentinel.txt"
            sentinel.write_text("SENTINEL-FILE-CONTENT")
            with mock.patch("builtins.open", wraps=open) as opened:
                r = si.parse_report(encode(sarif_doc(str(sentinel))), limit=32)
            self.assertFalse(any(str(sentinel) in str(c) for c in opened.call_args_list))
        self.assertEqual(r.fmt, "sarif")
        self.assertEqual(r.counts, {"results": 6, "imported": 4, "suppressed": 2, "duplicates": 0,
                                    "invalid": 0, "over_limit": 0})
        sev = {f["title"]: f["severity"] for f in r.findings}
        self.assertEqual(sev["Semgrep maint.eol-runtime at deploy/function.yaml:4"], "critical")
        self.assertEqual(sev[f"Semgrep maint.deprecated-api at {sentinel}:9"], "low")
        self.assertEqual(sev["Semgrep maint.lint at lib/a.py:2"], "medium")
        self.assertEqual(sev["Semgrep maint.rule-by-object at (path not supplied)"], "medium")
        blob = json.dumps(r.findings)
        for marker in (SNIPPET, META, "SENTINEL-FILE-CONTENT", "example.invalid",
                       "should/not/be/used", "SRCROOT"):
            self.assertNotIn(marker, blob)
        self.assertTrue(any("not an object" in w for w in r.warnings))
        for f in r.findings:
            self.assertIs(f["live"], False)
            self.assertEqual(validate_submission(f), f)

    def test_failed_invocation_warns(self):
        doc = {"runs": [{"invocations": [{"executionSuccessful": False}], "results": []}]}
        r = si.parse_report(encode(doc), limit=32)
        self.assertEqual(r.counts["imported"], 0)
        self.assertTrue(any("executionSuccessful=false" in w for w in r.warnings))

    def test_dedup_across_runs(self):
        res = {"ruleId": "a", "level": "note", "message": {"text": "m"},
               "locations": [{"physicalLocation": {"artifactLocation": {"uri": "f"},
                                                   "region": {"startLine": 1}}}]}
        r = si.parse_report(encode({"runs": [{"results": [res]}, {"results": [res]}]}), limit=32)
        self.assertEqual((r.counts["imported"], r.counts["duplicates"]), (1, 1))


class LimitAndMalformedTests(NoNetworkMixin, unittest.TestCase):
    def test_over_limit_keeps_most_severe_and_reports_rest(self):
        sev = ["INFO", "WARNING", "ERROR"]
        doc = {"results": [{"check_id": f"r{i}", "path": "f.py", "start": {"line": i + 1},
                            "extra": {"severity": sev[i % 3], "message": "m"}} for i in range(40)]}
        r = si.parse_report(encode(doc), limit=32)
        self.assertEqual((r.counts["imported"], r.counts["over_limit"]), (32, 8))
        self.assertEqual(len(r.dropped), 8)
        self.assertTrue(all(d[0] == "low" for d in r.dropped))
        self.assertEqual(sum(1 for f in r.findings if f["severity"] == "high"), 13)
        lines = si.summary_lines(r, max_dropped=5)
        self.assertIn("8 over limit", lines[0])
        self.assertTrue(any("not imported: board holds at most 32" in x for x in lines))
        self.assertEqual(sum(1 for x in lines if x.startswith("  not imported:")), 5)
        self.assertIn("  ... and 3 more not imported", lines)

    def test_malformed_inputs_raise_cleanly(self):
        cases = {
            b"": "empty", b"  \n": "empty", b"{not json": "valid JSON",
            b"\xff\xfe\x00": "UTF-8", b'{"results": [NaN]}': "valid JSON",
            b"[]": "not a Semgrep", b'{"results": {}}': "not a Semgrep",
            b'{"runs": "x"}': "not a Semgrep", b"[" * 100000: "valid JSON",
        }
        for data, needle in cases.items():
            with self.subTest(data=data[:20]):
                with self.assertRaises(si.ImportFailed) as ctx:
                    si.parse_report(data, limit=32)
                self.assertIn(needle, str(ctx.exception))

    def test_bom_and_empty_results_ok(self):
        r = si.parse_report(b"\xef\xbb\xbf" + encode({"results": []}), limit=32)
        self.assertEqual(r.counts["imported"], 0)
        self.assertEqual(r.findings, [])

    def test_size_bound(self):
        with mock.patch.object(si, "MAX_REPORT_BYTES", 100):
            with self.assertRaises(si.ImportFailed):
                si.parse_report(b'{"results": []}' + b" " * 100, limit=32)
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp) / "big.json"
                p.write_bytes(b'{"results": []}' + b" " * 500)
                with self.assertRaises(si.ImportFailed):
                    si.load_report(p, limit=32)

    def test_load_report_missing_and_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            for p in (Path(tmp) / "missing.json", Path(tmp)):
                with self.assertRaises(si.ImportFailed):
                    si.load_report(p, limit=32)


class CliTests(NoNetworkMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(rem_mod.Path, "home", return_value=Path(self.tmp.name))
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop(rem_mod.ENV_KEY, None)

    def test_ordinary_launch_passes_no_board(self):
        with mock.patch.object(cli, "serve") as serve:
            self.assertEqual(cli.main(["--port", "9999"]), 0)
        serve.assert_called_once_with(port=9999)

    def test_malformed_report_exits_2_without_serving(self):
        bad = Path(self.tmp.name) / "bad.json"
        bad.write_text("{oops")
        with mock.patch.object(cli, "serve") as serve, \
                mock.patch("sys.stderr") as err:
            self.assertEqual(cli.main(["--import-semgrep", str(bad)]), 2)
        serve.assert_not_called()
        self.assertIn("not valid JSON", "".join(str(c) for c in err.write.call_args_list))

    def test_import_queues_offline_jobs_on_board(self):
        rep = Path(self.tmp.name) / "r.json"
        rep.write_bytes(encode(semgrep_doc()))
        captured = {}

        def fake_serve(port, board, on_ready):
            captured["board"] = board
            on_ready(None)
        with mock.patch.object(cli, "serve", side_effect=fake_serve), \
                mock.patch.object(cli, "review_batch", return_value="# ok\n"), \
                mock.patch.object(cli, "RUNS_DIR", Path(self.tmp.name) / "runs"), \
                mock.patch("sys.stdout") as out:
            self.assertEqual(cli.main(["--import-semgrep", str(rep), "--offline"]), 0)
        board = captured["board"]
        self.addCleanup(board.shutdown)
        text = "".join(str(c) for c in out.write.call_args_list)
        self.assertIn("Imported 3 finding(s) from Semgrep JSON report", text)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            jobs = board.snapshot()["jobs"]
            if all(j["status"] == "done" for j in jobs):
                break
            time.sleep(0.02)
        self.assertEqual([j["severity"] for j in jobs], ["high", "medium", "low"])
        for j in jobs:
            self.assertEqual(j["status"], "done")
            self.assertIs(j["live"], False)
            self.assertEqual(j["model"], rem_mod.OFFLINE_MODEL)

    def test_offline_flag_with_key_present_stays_offline(self):
        os.environ[rem_mod.ENV_KEY] = "dummy-key-for-test-only"
        self.addCleanup(os.environ.pop, rem_mod.ENV_KEY, None)
        rep = Path(self.tmp.name) / "r.sarif"
        rep.write_bytes(encode(sarif_doc()))
        captured = {}
        def fake_serve(port, board, on_ready):
            captured["b"] = board
            on_ready(None)
        with mock.patch.object(cli, "serve", side_effect=fake_serve), \
                mock.patch.object(cli, "review_batch", return_value="# ok\n"), \
                mock.patch.object(cli, "RUNS_DIR", Path(self.tmp.name) / "runs"), \
                mock.patch("sys.stdout"):
            cli.main(["--import-semgrep", str(rep), "--offline"])
        board = captured["b"]
        self.addCleanup(board.shutdown)
        self.assertTrue(all(j["live"] is False for j in board.snapshot()["jobs"]))


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RealCliEndToEnd(unittest.TestCase):
    """Real `python3 -m firebreak --import-semgrep` -> loopback board -> Markdown."""

    def test_cli_import_to_markdown_download(self):
        for name, doc, top in (("r.json", semgrep_doc(),
                                "dockerfile.maintenance.eol-base-image"),
                               ("r.sarif", sarif_doc(), "maint.eol-runtime")):
            with self.subTest(fmt=name):
                self._run(name, doc, top)

    def _run(self, name, doc, top_rule):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        report = Path(tmp.name) / name
        report.write_bytes(encode(doc))
        env = {k: v for k, v in os.environ.items() if k != rem_mod.ENV_KEY}
        env["HOME"] = tmp.name  # no key file -> live unavailable
        env["FIREBREAK_RUNS_DIR"] = str(Path(tmp.name) / "runs")
        port = _free_port()
        proc = subprocess.Popen(
            [sys.executable, "-m", "firebreak", "--import-semgrep", str(report),
             "--offline", "--port", str(port)],
            cwd=REPO, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self._stop, proc)
        lines = []
        for _ in range(50):
            line = proc.stdout.readline()
            if not line:
                break
            lines.append(line)
            if line.startswith("Firebreak board on"):
                break
        out = "".join(lines)
        self.assertIn(f"Firebreak board on http://127.0.0.1:{port}/", out, out + proc.stderr.read()
                      if proc.poll() is not None else out)
        self.assertIn("Imported", out)

        def get(path):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
                resp = conn.getresponse()
                return resp, resp.read()
            finally:
                conn.close()

        deadline = time.monotonic() + 10
        while True:
            resp, raw = get("/api/board")
            snap = json.loads(raw)
            if snap["jobs"] and all(j["status"] == "done" for j in snap["jobs"]):
                break
            self.assertLess(time.monotonic(), deadline, snap)
            time.sleep(0.05)
        self.assertFalse(snap["live_available"])
        self.assertIn(top_rule, snap["jobs"][0]["title"])
        for job in snap["jobs"]:
            self.assertIs(job["live"], False)
            self.assertEqual(job["model"], rem_mod.OFFLINE_MODEL)
        resp, raw = get(f"/api/jobs/{snap['jobs'][0]['id']}/report")
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Content-Type"), "text/markdown; charset=utf-8")
        md = raw.decode("utf-8")
        self.assertIn("- Mode: offline", md)
        self.assertIn(f"Rule: {top_rule}", md)
        self.assertIn("## Remediation", md)
        self.assertNotIn(SNIPPET, md)
        self.assertNotIn(META, md)

    @staticmethod
    def _stop(proc):
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        proc.stdout.close()
        proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
