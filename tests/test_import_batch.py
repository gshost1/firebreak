"""CLI tests for live-by-default Semgrep report processing (all offline).

The Fireworks generator and the Claude consolidation wrapper are mocked, so
nothing here contacts an external service. Only loopback sockets are used.
"""

import contextlib
import functools
import io
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from firebreak import __main__ as cli  # noqa: E402
from firebreak import remediation as rem_mod  # noqa: E402
from firebreak import review as review_mod  # noqa: E402
from firebreak.board import Board  # noqa: E402

SECRET = "dummy-SECRET-key-for-tests-only"
MSG_MARKER = "MESSAGE-MARKER-must-not-be-printed"


def report_doc(n=8):
    sevs = ["ERROR", "WARNING", "INFO"]
    return {"results": [{
        "check_id": f"maint.rule-{i}", "path": f"app/mod{i}.py",
        "start": {"line": i + 1}, "end": {"line": i + 1},
        "extra": {"message": f"{MSG_MARKER} {i}: pin the dependency.",
                  "severity": sevs[i % 3]},
    } for i in range(n)]}


class Base(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmpdir = Path(self.tmp.name)
        self.runs = self.tmpdir / "runs"
        self.report = self.tmpdir / "r.json"
        self.report.write_text(json.dumps(report_doc()))
        os.environ.pop(rem_mod.ENV_KEY, None)
        os.environ.pop("FIREBREAK_RUNS_DIR", None)
        self.release = threading.Event()
        self.addCleanup(self.release.set)
        self.lock = threading.Lock()
        self.calls = []          # (title, live)
        self.active = 0
        self.max_active = 0
        self.fail_titles = ()
        self.block = False
        self.out = io.StringIO()
        self.err = io.StringIO()
        self.out_at_first_call = None
        self.boards = []
        patches = [
            mock.patch.object(socket, "create_connection",
                              side_effect=AssertionError("network")),
            mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("network")),
            mock.patch.object(rem_mod, "_build_opener", side_effect=AssertionError("live call")),
            mock.patch.object(rem_mod.Path, "home", return_value=self.tmpdir),
            mock.patch.object(cli, "RUNS_DIR", self.runs),
            mock.patch.object(cli, "POLL_S", 0.01),
            mock.patch.object(cli, "Board", side_effect=self._board),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.review = mock.MagicMock(side_effect=self._fake_review)
        self.review_status = review_mod.STATUS_COMPLETED
        for p in (mock.patch.object(cli, "review_batch", self.review),
                  mock.patch.object(cli, "_claude_available", return_value=True),
                  mock.patch.object(review_mod, "cancel_running", return_value=0)):
            p.start()
            self.addCleanup(p.stop)

    def _fake_review(self, jobs):
        live = [f"J{i}" for i, j in enumerate(jobs, 1) if j.get("live") and j["status"] == "done"]
        status = self.review_status if live else review_mod.STATUS_NOT_APPLICABLE
        cut = len(live) // 2 if status == review_mod.STATUS_PARTIAL else \
            (0 if status == review_mod.STATUS_UNAVAILABLE else len(live))
        return review_mod.BatchReview(markdown="# Consolidated\n\nbody\n", status=status,
                                      eligible=len(live), reviewed=live[:cut],
                                      unreviewed=live[cut:])

    def _board(self):
        board = Board(generator=self._generate, live_check=lambda: True)
        self.boards.append(board)
        self.addCleanup(board.shutdown)
        return board

    def _generate(self, title, description, severity, live=False):
        with self.lock:
            if self.out_at_first_call is None:
                self.out_at_first_call = self.out.getvalue()
            self.calls.append((title, live))
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if self.block:
                self.release.wait(10)
            time.sleep(0.05)
            if any(t in title for t in self.fail_titles):
                raise rem_mod.RemediationError(f"boom {SECRET} {MSG_MARKER}")
            return {"report": "## Plan\n1. step\n", "model": "mock-live" if live else "mock",
                    "tokens": 7}
        finally:
            with self.lock:
                self.active -= 1

    def run_cli(self, *args):
        with contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.err):
            try:
                return cli.main(["--import-semgrep", str(self.report), *args])
            except SystemExit as exc:
                return exc.code

    def live_ready(self):
        os.environ[rem_mod.ENV_KEY] = SECRET
        self.addCleanup(os.environ.pop, rem_mod.ENV_KEY, None)
        p = mock.patch.object(cli, "_review_ready", return_value=True)
        p.start()
        self.addCleanup(p.stop)

    def saved(self):
        return sorted(self.runs.glob("*.md")) if self.runs.exists() else []

    def checkpoints(self):
        return sorted(self.runs.glob("*-jobs.json")) if self.runs.exists() else []

    def assert_no_leaks(self):
        text = self.out.getvalue() + self.err.getvalue()
        self.assertNotIn(SECRET, text)
        self.assertNotIn(MSG_MARKER, text)
        self.assertNotIn("app/mod", text)


class BatchLiveTests(Base):
    def test_default_is_live_parallel_and_saves_owner_only_markdown(self):
        self.live_ready()
        self.assertEqual(self.run_cli("--batch"), 0, self.err.getvalue())
        self.assertEqual(len(self.calls), 8)
        self.assertTrue(all(live is True for _, live in self.calls))
        self.assertEqual(self.max_active, 4)
        self.assertIn(cli.LIVE_DISCLOSURE, self.out_at_first_call)
        self.review.assert_called_once()
        jobs = self.review.call_args.args[0]
        self.assertEqual(len(jobs), 8)
        self.assertTrue(all(j["status"] == "done" and j["live"] is True for j in jobs))
        self.assertEqual([j["severity"] for j in jobs][:3], ["high", "high", "high"])
        files = self.saved()
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].read_text(), "# Consolidated\n\nbody\n")
        self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.runs.stat().st_mode), 0o700)
        out = self.out.getvalue()
        self.assertIn(f"Consolidated report saved to {files[0]}", out)
        self.assertIn("8 done, 0 failed", out)
        self.assertIn("run live (Fireworks, billed)", out)
        self.assertIn("Frontier review completed for 8 live proposal(s)", out)
        cps = self.checkpoints()
        self.assertEqual(len(cps), 1)
        self.assertIn(f"Live job proposals checkpointed to {cps[0]}", out)
        self.assertEqual(stat.S_IMODE(cps[0].stat().st_mode), 0o600)
        data = json.loads(cps[0].read_text())
        self.assertEqual(len(data["jobs"]), 8)
        self.assertTrue(all(set(j) == set(cli.CHECKPOINT_FIELDS) for j in data["jobs"]))
        self.assertTrue(all(j["report"] == "## Plan\n1. step\n" for j in data["jobs"]))
        self.assertNotIn(SECRET, cps[0].read_text())
        self.assert_no_leaks()

    def test_job_failures_are_summarized_and_exit_nonzero(self):
        self.live_ready()
        self.fail_titles = ("maint.rule-1 ", "maint.rule-4 ")
        self.assertEqual(self.run_cli("--batch"), 1)
        out = self.out.getvalue()
        self.assertIn("6 done, 2 failed", out)
        self.assertEqual(out.count("  failed: imported job"), 2)
        self.assertIn("report generation failed (RemediationError)", out)
        jobs = self.review.call_args.args[0]
        self.assertEqual(sorted(j["status"] for j in jobs), ["done"] * 6 + ["failed"] * 2)
        self.assertEqual(len(self.saved()), 1)  # consolidated anyway, path printed
        self.assertIn("Consolidated report saved to", out)
        self.assert_no_leaks()

    def test_missing_key_fails_fast_without_jobs(self):
        with mock.patch.object(cli, "_review_ready", return_value=True):
            self.assertEqual(self.run_cli("--batch"), 2)
        self.assertIn("needs a Fireworks API key", self.err.getvalue())
        self.assertIn("--offline", self.err.getvalue())
        self.assertEqual(self.calls, [])
        self.assertEqual(self.boards, [])
        self.review.assert_not_called()
        self.assertEqual(self.saved(), [])

    def test_missing_review_module_fails_fast(self):
        os.environ[rem_mod.ENV_KEY] = SECRET
        self.addCleanup(os.environ.pop, rem_mod.ENV_KEY, None)
        with mock.patch.object(cli, "_review_ready", return_value=False):
            self.assertEqual(self.run_cli("--batch"), 2)
        self.assertIn("firebreak.review", self.err.getvalue())
        self.assertEqual(self.calls, [])
        self.assert_no_leaks()

    def test_review_failure_saves_nothing_and_exits_nonzero(self):
        self.live_ready()
        self.review.side_effect = RuntimeError(f"claude said {SECRET}")
        self.assertEqual(self.run_cli("--batch"), 1)
        self.assertIn("consolidation failed (RuntimeError)", self.err.getvalue())
        self.assertEqual(self.saved(), [])
        self.assert_no_leaks()

    def test_partial_review_saves_markdown_and_exits_nonzero(self):
        self.live_ready()
        self.review_status = review_mod.STATUS_PARTIAL
        self.assertEqual(self.run_cli("--batch"), 1)
        err = self.err.getvalue()
        self.assertIn("frontier review PARTIAL: 4 of 8 live proposals reviewed", err)
        self.assertIn("UNREVIEWED: J5, J6, J7, J8", err)
        self.assertEqual(len(self.saved()), 1)
        self.assertEqual(len(self.checkpoints()), 1)
        self.assert_no_leaks()

    def test_unavailable_review_saves_markdown_and_exits_nonzero(self):
        self.live_ready()
        self.review_status = review_mod.STATUS_UNAVAILABLE
        self.assertEqual(self.run_cli("--batch"), 1)
        self.assertIn("frontier review UNAVAILABLE: 0 of 8", self.err.getvalue())
        self.assertEqual(len(self.saved()), 1)
        self.assertIn("Consolidated report saved to", self.out.getvalue())

    def test_missing_claude_cli_fails_fast_before_billing(self):
        self.live_ready()
        with mock.patch.object(cli, "_claude_available", return_value=False):
            self.assertEqual(self.run_cli("--batch"), 2)
        self.assertIn("`claude` CLI on PATH", self.err.getvalue())
        self.assertIn("--offline", self.err.getvalue())
        self.assertEqual(self.calls, [])
        self.review.assert_not_called()
        self.assertEqual(list(self.runs.glob("*")) if self.runs.exists() else [], [])

    def test_checkpoint_written_before_review_and_survives_interrupt(self):
        self.live_ready()
        seen = {}

        def interrupted(jobs):
            seen["checkpoints"] = self.checkpoints()
            raise KeyboardInterrupt
        self.review.side_effect = interrupted
        # Ctrl-C arrives in the main thread while it waits for the reviewer.
        with mock.patch.object(cli, "_run_review", side_effect=lambda jobs, t: interrupted(jobs)):
            self.assertEqual(self.run_cli("--batch"), 130)
        self.assertEqual(len(seen["checkpoints"]), 1)
        cp = seen["checkpoints"][0]
        self.assertIn(f"live proposals are preserved in {cp}", self.err.getvalue())
        self.assertEqual(len(json.loads(cp.read_text())["jobs"]), 8)
        self.assertEqual(self.saved(), [])
        review_mod.cancel_running.assert_called()

    def test_markdown_write_failure_points_at_checkpoint(self):
        self.live_ready()
        with mock.patch.object(cli, "save_markdown", side_effect=OSError(28, "No space left")):
            self.assertEqual(self.run_cli("--batch"), 1)
        cp = self.checkpoints()
        self.assertEqual(len(cp), 1)
        err = self.err.getvalue()
        self.assertIn("cannot save consolidated report: No space left", err)
        self.assertIn(f"live proposals are preserved in {cp[0]}", err)

    def test_checkpoint_write_failure_still_reviews_but_exits_nonzero(self):
        self.live_ready()
        with mock.patch.object(cli, "save_checkpoint", side_effect=OSError(13, "Permission denied")):
            self.assertEqual(self.run_cli("--batch"), 1)
        self.assertIn("cannot save job checkpoint: Permission denied", self.err.getvalue())
        self.assertEqual(len(self.saved()), 1)

    def test_review_timeout_cancels_reviewer_and_names_checkpoint(self):
        self.live_ready()
        self.review.side_effect = lambda jobs: self.release.wait(10) and None
        with mock.patch.object(cli, "REVIEW_TIMEOUT_S", 0.2):
            self.assertEqual(self.run_cli("--batch"), 1)
        review_mod.cancel_running.assert_called()
        cp = self.checkpoints()
        self.assertIn(f"live proposals are preserved in {cp[0]}", self.err.getvalue())

    def test_failed_live_jobs_are_checkpointed_too(self):
        self.live_ready()
        self.fail_titles = ("maint.rule-1 ",)
        self.assertEqual(self.run_cli("--batch"), 1)
        data = json.loads(self.checkpoints()[0].read_text())
        self.assertEqual(sorted(j["status"] for j in data["jobs"]), ["done"] * 7 + ["failed"])
        self.assertNotIn(SECRET, json.dumps(data))

    def test_hung_jobs_time_out(self):
        self.live_ready()
        self.block = True
        with mock.patch.object(cli, "JOB_DEADLINE_S", 0.3):
            started = time.monotonic()
            self.assertEqual(self.run_cli("--batch"), 1)
        self.assertLess(time.monotonic() - started, 5)
        self.assertIn("timed out waiting for the job", self.out.getvalue())
        self.assertIn("0 done, 8 failed", self.out.getvalue())
        self.assertEqual(len(self.calls), 4)  # queued jobs were never started

    def test_hung_review_times_out(self):
        self.live_ready()
        self.review.side_effect = lambda jobs: self.release.wait(10) and "# late\n"
        with mock.patch.object(cli, "REVIEW_TIMEOUT_S", 0.2):
            self.assertEqual(self.run_cli("--batch"), 1)
        self.assertIn("consolidation failed (timed out)", self.err.getvalue())
        self.assertEqual(self.saved(), [])


class OfflineTests(Base):
    def test_offline_batch_never_checks_key_and_runs_offline(self):
        with mock.patch.object(cli, "_live_key_available",
                               side_effect=AssertionError("key checked")), \
                mock.patch.object(cli, "_review_ready",
                                  side_effect=AssertionError("review checked")):
            self.assertEqual(self.run_cli("--offline", "--batch"), 0, self.err.getvalue())
        self.assertTrue(all(live is False for _, live in self.calls))
        self.assertNotIn(cli.LIVE_DISCLOSURE, self.out.getvalue())
        self.assertIn("run offline only", self.out.getvalue())
        self.assertTrue(all(j["live"] is False for j in self.review.call_args.args[0]))
        self.assertEqual(len(self.saved()), 1)
        self.assertEqual(self.checkpoints(), [])   # offline jobs are never checkpointed
        self.assertNotIn("checkpointed", self.out.getvalue())

    def test_flags_require_import(self):
        with contextlib.redirect_stderr(self.err), mock.patch.object(cli, "serve") as serve:
            for flag in ("--offline", "--batch"):
                with self.assertRaises(SystemExit) as ctx:
                    cli.main([flag])
                self.assertEqual(ctx.exception.code, 2)
        serve.assert_not_called()

    def test_help_discloses_external_billed_calls(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["--help"])
        text = " ".join(out.getvalue().split())
        for word in ("LIVE BY DEFAULT", "Fireworks", "Claude", "billed", "--offline"):
            self.assertIn(word, text)

    def test_save_markdown_is_unique_and_never_overwrites(self):
        a = cli.save_markdown("a", runs_dir=self.runs)
        b = cli.save_markdown("b", runs_dir=self.runs)
        self.assertNotEqual(a, b)
        self.assertEqual((a.read_text(), b.read_text()), ("a", "b"))
        self.assertEqual(stat.S_IMODE(a.stat().st_mode), 0o600)

    def test_save_checkpoint_whitelists_fields_and_skips_offline(self):
        jobs = [{"id": "a", "live": True, "status": "done", "report": "r",
                 "api_key": SECRET, "headers": {"Authorization": SECRET}},
                {"id": "b", "live": False, "status": "done", "report": "offline"},
                {"id": "c", "live": True, "status": "running"}]
        path = cli.save_checkpoint(jobs, runs_dir=self.runs)
        text = path.read_text()
        self.assertNotIn(SECRET, text)
        data = json.loads(text)
        self.assertEqual([j["id"] for j in data["jobs"]], ["a"])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        other = cli.save_checkpoint(jobs, runs_dir=self.runs)
        self.assertNotEqual(path, other)
        self.assertIsNone(cli.save_checkpoint([jobs[1]], runs_dir=self.runs))


class BoardModeTests(Base):
    def test_bind_failure_incurs_no_charges(self):
        self.live_ready()
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen(1)
            port = busy.getsockname()[1]
            self.assertEqual(self.run_cli("--port", str(port)), 1)
        self.assertIn("cannot listen", self.err.getvalue())
        self.assertEqual(self.calls, [])
        self.review.assert_not_called()
        self.assertEqual(self.saved(), [])

    def test_board_mode_consolidates_only_imported_jobs_once(self):
        self.live_ready()
        seen = {}

        def fake_serve(port, board, on_ready):
            self.assertEqual(self.calls, [])  # nothing runs before the bind succeeded
            on_ready(None)
            seen["manual"] = board.submit({"title": "manual job", "description": "d",
                                           "severity": "low", "live": False})["id"]
            deadline = time.monotonic() + 5
            while not self.saved() and time.monotonic() < deadline:
                time.sleep(0.02)
            time.sleep(0.1)

        with mock.patch.object(cli, "serve", side_effect=fake_serve):
            self.assertEqual(self.run_cli(), 0, self.err.getvalue())
        self.review.assert_called_once()
        jobs = self.review.call_args.args[0]
        self.assertEqual(len(jobs), 8)
        self.assertNotIn(seen["manual"], [j["id"] for j in jobs])
        self.assertTrue(all(j["live"] is True for j in jobs))
        self.assertEqual(len(self.saved()), 1)
        self.assertEqual(self.max_active, 4)
        self.assert_no_leaks()

    def test_stopping_board_early_saves_nothing(self):
        self.live_ready()
        self.block = True

        def fake_serve(port, board, on_ready):
            on_ready(None)
            time.sleep(0.1)

        with mock.patch.object(cli, "serve", side_effect=fake_serve):
            self.assertEqual(self.run_cli(), 0)
        self.assertIn("no consolidated report saved", self.out.getvalue())
        self.review.assert_not_called()
        self.assertEqual(self.saved(), [])

    def test_ordinary_launch_unchanged(self):
        with mock.patch.object(cli, "serve") as serve:
            self.assertEqual(cli.main(["--port", "9999"]), 0)
        serve.assert_called_once_with(port=9999)
        self.assertEqual(self.boards, [])


if __name__ == "__main__":
    unittest.main()
