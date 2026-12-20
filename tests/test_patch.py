"""Tests for firebreak/patch.py.

firebreak.verification and firebreak.edits are replaced by fake modules (the
fake apply_edits delegates to the real, pure edits.apply_edits). No code from the selected
files is executed and no external calls are made (git, if present, only runs
``git apply --check`` on the emitted patch in a temp repo).
"""

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from firebreak import edits as real_edits
from firebreak import patch

SRC = "def add(a, b):\n    return a - b\n"
FIXED = "def add(a, b):\n    return a + b\n"
TEST = "from app import add\n\ndef test_add():\n    assert add(1, 2) == 3\n"


class Env:
    """Temp project root + runs dir + fake collaborator modules."""

    def __init__(self, case):
        self.case = case
        self.tmp = Path(tempfile.mkdtemp())
        case.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "proj"
        (self.root / "tests").mkdir(parents=True)
        (self.root / "app.py").write_text(SRC)
        (self.root / "tests" / "test_app.py").write_text(TEST)
        self.runs = self.tmp / "runs"
        self.calls = {"run_suite": [], "propose": [], "apply_edits": []}
        self.results = [{"t::test_add": "fail"}, {"t::test_add": "pass"}]
        self.proposal = {"app.py": FIXED}
        # What the fake propose() reports through meta (as edits.propose does).
        self.meta = {"http_attempted": True, "response_model": "accounts/x/models/m",
                     "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}}

        ver = types.ModuleType("firebreak.verification")

        def run_suite(sources, tests):
            self.calls["run_suite"].append((dict(sources), dict(tests)))
            r = self.results[len(self.calls["run_suite"]) - 1]
            if isinstance(r, Exception):
                raise r
            return r

        def verified(before, after):
            return (bool(before) and set(before) == set(after) and "fail" in before.values()
                    and all(v in ("pass", "fail") for v in before.values())
                    and all(v == "pass" for v in after.values()))

        ver.run_suite, ver.verified = run_suite, verified
        ed = types.ModuleType("firebreak.edits")

        def propose(finding, sources, *, meta=None):
            self.calls["propose"].append((dict(finding), dict(sources)))
            if meta is not None:
                meta.update(self.meta)
            if isinstance(self.proposal, Exception):
                raise self.proposal
            return self.proposal

        def apply_edits(sources, edits):
            self.calls["apply_edits"].append((dict(sources), list(edits)))
            return real_edits.apply_edits(sources, edits)

        ver.IMAGE = "python:3.12-slim"
        ed.propose, ed.apply_edits = propose, apply_edits
        p = mock.patch.dict(sys.modules, {"firebreak.verification": ver, "firebreak.edits": ed})
        p.start()
        case.addCleanup(p.stop)
        e = mock.patch.dict(os.environ, {"FIREBREAK_RUNS_DIR": str(self.runs)})
        e.start()
        case.addCleanup(e.stop)

    def write_json(self, name, obj):
        path = self.tmp / name
        path.write_text(json.dumps(obj))
        return str(path)

    def finding(self):
        return self.write_json("finding.json", {"title": "Wrong sum",
                                                "description": "add() subtracts"})

    def checkpoint(self, jobs=None):
        jobs = jobs if jobs is not None else [
            {"id": "job-1", "title": "Wrong sum", "description": "add subtracts",
             "severity": "high", "status": "done", "report": "Use +."},
            {"id": "job-2", "title": "Other", "description": "x", "status": "failed"}]
        return self.write_json("ckpt.json", {"format": patch.CHECKPOINT_FORMAT, "jobs": jobs})

    def argv(self, *extra, source=("app.py",), test=("tests/test_app.py",), finding=True):
        args = ["--root", str(self.root)]
        if finding:
            args += ["--finding", self.finding()]
        for s in source:
            args += ["--source", s]
        for t in test:
            args += ["--test", t]
        return args + list(extra)

    def main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = patch.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def outputs(self):
        if not self.runs.exists():
            return [], []
        files = sorted(self.runs.iterdir())
        return ([f for f in files if f.suffix == ".patch"],
                [f for f in files if f.name.endswith("-proof.json")])

    def proof(self):
        _, proofs = self.outputs()
        self.case.assertEqual(len(proofs), 1)
        return json.loads(proofs[0].read_text())


class HappyPathTests(unittest.TestCase):
    def test_live_proposal_verified_writes_patch_and_proof(self):
        env = Env(self)
        code, out, err = env.main(env.argv())
        self.assertEqual(code, 0, err)
        self.assertIn("Fireworks", err)
        self.assertIn("No test files are sent", err)
        self.assertEqual(len(env.calls["propose"]), 1)
        finding, sent = env.calls["propose"][0]
        self.assertEqual(sent, {"app.py": SRC})                 # tests never sent
        self.assertEqual(set(finding), {"title", "description"})
        # Both runs use the same tests; second uses merged sources.
        (s1, t1), (s2, t2) = env.calls["run_suite"]
        self.assertEqual(t1, t2)
        self.assertEqual(s1, {"app.py": SRC})
        self.assertEqual(s2, {"app.py": FIXED})
        patches, proofs = env.outputs()
        self.assertEqual((len(patches), len(proofs)), (1, 1))
        for f in patches + proofs + [env.runs]:
            mode = stat.S_IMODE(os.stat(f).st_mode)
            self.assertEqual(mode & 0o077, 0, f)
        proof = env.proof()
        self.assertEqual(proof["status"], "verified")
        self.assertIs(proof["billed"], True)
        self.assertIs(proof["http_attempted"], True)
        self.assertEqual(proof["usage"]["total_tokens"], 15)
        self.assertEqual(proof["model"], {"configured": patch._rem.LIVE_MODEL,
                                          "actual": "accounts/x/models/m"})
        self.assertEqual(proof["image"], "python:3.12-slim")
        self.assertEqual(proof["before"], {"t::test_add": "fail"})
        self.assertEqual(proof["after"], {"t::test_add": "pass"})
        self.assertEqual(proof["sources"]["app.py"]["before_sha256"], patch.sha256(SRC))
        self.assertEqual(proof["sources"]["app.py"]["after_sha256"], patch.sha256(FIXED))
        self.assertEqual(proof["patch"]["sha256"], patch.sha256(patches[0].read_text()))
        self.assertNotIn("subtracts", json.dumps(proof))       # finding text not stored
        # Checkout untouched.
        self.assertEqual((env.root / "app.py").read_text(), SRC)
        self.assertIn(str(patches[0]), out)

    def test_patch_applies_with_git(self):
        if not shutil.which("git"):
            self.skipTest("git not installed")
        env = Env(self)
        (env.root / "app.py").write_text("x = 1\n" * 10 + SRC.rstrip("\n"))  # no final newline
        env.proposal = {"app.py": "x = 1\n" * 10 + FIXED}
        code, _, err = env.main(env.argv())
        self.assertEqual(code, 0, err)
        patches, _ = env.outputs()
        copy = env.tmp / "copy"
        shutil.copytree(env.root, copy)
        subprocess.run(["git", "init", "-q"], cwd=copy, check=True)
        r = subprocess.run(["git", "apply", "--check", str(patches[0])], cwd=copy,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        subprocess.run(["git", "apply", str(patches[0])], cwd=copy, check=True)
        self.assertEqual((copy / "app.py").read_text(), "x = 1\n" * 10 + FIXED)

    def test_offline_edits(self):
        env = Env(self)
        edits = env.write_json("edits.json", [{"path": "app.py", "old": "a - b", "new": "a + b"}])
        code, _, err = env.main(env.argv("--edits", edits))
        self.assertEqual(code, 0, err)
        self.assertEqual(env.calls["propose"], [])
        self.assertEqual(len(env.calls["apply_edits"]), 1)
        self.assertNotIn("Fireworks", err)
        proof = env.proof()
        self.assertEqual((proof["status"], proof["mode"], proof["billed"],
                          proof["http_attempted"], proof["model"]),
                         ("verified", "local-edits", False, False, None))

    def test_checkpoint_selects_completed_job_by_exact_id(self):
        env = Env(self)
        code, _, err = env.main(env.argv("--checkpoint", env.checkpoint(), "--job", "job-1",
                                         finding=False))
        self.assertEqual(code, 0, err)
        finding, _ = env.calls["propose"][0]
        self.assertEqual(finding, {"title": "Wrong sum", "description": "add subtracts",
                                   "severity": "high", "report": "Use +."})
        self.assertIn("report", err)                           # disclosed
        self.assertEqual(env.proof()["origin"]["job"], "job-1")


class StopEarlyTests(unittest.TestCase):
    def assert_no_patch(self, env, status):
        patches, _ = env.outputs()
        self.assertEqual(patches, [])
        self.assertEqual(env.proof()["status"], status)

    def test_baseline_passing_stops_before_billing(self):
        env = Env(self)
        env.results = [{"t::a": "pass"}]
        code, _, _ = env.main(env.argv())
        self.assertEqual(code, 1)
        self.assertEqual(env.calls["propose"], [])
        self.assert_no_patch(env, "baseline_invalid")
        self.assertFalse(env.proof()["billed"])

    def test_baseline_error_or_skip_or_empty_stops(self):
        for baseline in ({"t::a": "fail", "t::b": "error"}, {"t::a": "fail", "t::b": "skip"},
                         {}, {"t::a": "weird"}):
            with self.subTest(baseline=baseline):
                env = Env(self)
                env.results = [baseline]
                code, _, _ = env.main(env.argv())
                self.assertEqual(code, 1)
                self.assertEqual(env.calls["propose"], [])
                self.assertEqual(env.outputs()[0], [])

    def test_baseline_exception_is_sanitized(self):
        env = Env(self)
        env.results = [RuntimeError("boom fw_ABCDEFGHIJKLMNOPQRSTUV\nline2")]
        code, _, err = env.main(env.argv())
        self.assertEqual(code, 1)
        proof = env.proof()
        self.assertEqual(proof["status"], "baseline_error")
        self.assertNotIn("fw_ABCDEFGHIJKLMNOP", json.dumps(proof) + err)
        self.assertNotIn("\n", proof["error"])

    def test_not_verified_after_run(self):
        env = Env(self)
        env.results = [{"t::a": "fail"}, {"t::a": "fail"}]
        code, _, _ = env.main(env.argv())
        self.assertEqual(code, 1)
        self.assert_no_patch(env, "not_verified")
        self.assertEqual(env.proof()["after"], {"t::a": "fail"})

    def test_changed_test_ids_not_verified(self):
        env = Env(self)
        env.results = [{"t::a": "fail"}, {"t::b": "pass"}]
        self.assertEqual(env.main(env.argv())[0], 1)
        self.assert_no_patch(env, "not_verified")

    def test_proposal_touching_tests_or_other_files_rejected(self):
        for bad in ({"tests/test_app.py": "x"}, {"other.py": "x"}, {}, {"app.py": SRC},
                    {"app.py": 3}, "nope", {"app.py": 'API_KEY = "abcdefghijklmnopqrstu"\n'}):
            with self.subTest(bad=bad):
                env = Env(self)
                env.proposal = bad
                code, _, _ = env.main(env.argv())
                self.assertEqual(code, 1)
                self.assertEqual(len(env.calls["run_suite"]), 1)   # no second run
                self.assert_no_patch(env, "invalid_proposal")

    def test_proposal_failure(self):
        env = Env(self)
        env.proposal = RuntimeError("upstream 500")
        self.assertEqual(env.main(env.argv())[0], 1)
        self.assert_no_patch(env, "proposal_failed")

    def test_local_failure_before_http_is_not_billed(self):
        # e.g. no API key / invalid finding: propose() fails before the opener.
        env = Env(self)
        env.meta = {"http_attempted": False}
        env.proposal = RuntimeError("no Fireworks API key configured")
        self.assertEqual(env.main(env.argv())[0], 1)
        proof = env.proof()
        self.assertEqual((proof["status"], proof["http_attempted"], proof["billed"]),
                         ("proposal_failed", False, False))
        self.assertEqual(proof["model"], {"configured": patch._rem.LIVE_MODEL, "actual": None})

    def test_attempted_without_usage_is_unknown(self):
        for meta in ({"http_attempted": True},
                     {"http_attempted": True, "usage": {"total_tokens": 0}}):
            with self.subTest(meta=meta):
                env = Env(self)
                env.meta = meta
                env.proposal = RuntimeError("Fireworks API returned HTTP 500")
                self.assertEqual(env.main(env.argv())[0], 1)
                proof = env.proof()
                self.assertEqual((proof["http_attempted"], proof["billed"]), (True, "unknown"))

    def test_billing_state(self):
        self.assertIs(patch.billing_state({}), False)
        self.assertIs(patch.billing_state({"http_attempted": False, "usage": {"x": 9}}), False)
        self.assertEqual(patch.billing_state({"http_attempted": True}), "unknown")
        self.assertIs(patch.billing_state({"http_attempted": True,
                                           "usage": {"total_tokens": 3}}), True)


class InputValidationTests(unittest.TestCase):
    def expect_error(self, env, argv, fragment):
        code, _, err = env.main(argv)
        self.assertEqual(code, 2, err)
        self.assertIn(fragment, err)
        self.assertEqual(env.calls["run_suite"], [])
        self.assertEqual(env.calls["propose"], [])
        self.assertEqual(env.outputs(), ([], []))

    def test_bad_source_paths(self):
        env = Env(self)
        (env.root / ".hidden.py").write_text("x = 1\n")
        (env.root / "secrets.py").write_text("x = 1\n")
        (env.root / "notes.txt").write_text("x\n")
        cases = {"../app.py": "'..'", "/etc/passwd.py": "relative", "./app.py": "'.'",
                 ".hidden.py": "hidden", ".env": "hidden", "secrets.py": "unsafe",
                 "notes.txt": ".py", "a b.py": "unsafe", "missing.py": "not found",
                 "tests/test_app.py": "both", "test_x.py": "test file"}
        for path, frag in cases.items():
            with self.subTest(path=path):
                self.expect_error(env, env.argv(source=(path,)), frag)

    def test_symlinks_rejected(self):
        env = Env(self)
        os.symlink(env.root / "app.py", env.root / "link.py")
        self.expect_error(env, env.argv(source=("link.py",)), "symlink")
        (env.tmp / "outside").mkdir()
        (env.tmp / "outside" / "mod.py").write_text("x = 1\n")
        os.symlink(env.tmp / "outside", env.root / "pkg")
        self.expect_error(env, env.argv(source=("pkg/mod.py",)), "symlink")
        os.symlink(env.root, env.tmp / "rootlink")
        argv = env.argv()
        argv[1] = str(env.tmp / "rootlink")
        self.expect_error(env, argv, "symlink")

    def test_secret_and_oversize_and_binary_rejected(self):
        env = Env(self)
        (env.root / "cfg.py").write_text('API_KEY = "sk-ant-abcdefghijklmnopqrstuvwxyz"\n')
        self.expect_error(env, env.argv(source=("cfg.py",)), "secret")
        (env.root / "big.py").write_text("x = 1\n" * 50_000)
        self.expect_error(env, env.argv(source=("big.py",)), "too large")
        (env.root / "bin.py").write_bytes(b"x\x00y")
        self.expect_error(env, env.argv(source=("bin.py",)), "not a text")

    def test_bad_test_paths(self):
        env = Env(self)
        (env.root / "helper.py").write_text("x = 1\n")
        self.expect_error(env, env.argv(test=("helper.py",)), "test file")
        self.expect_error(env, env.argv(test=("tests/../app.py",)), "'..'")

    def test_finding_and_checkpoint_errors(self):
        env = Env(self)
        ck = env.checkpoint()
        self.expect_error(env, env.argv("--checkpoint", ck, "--job", "job-2", finding=False),
                          "not completed")
        self.expect_error(env, env.argv("--checkpoint", ck, "--job", "job", finding=False),
                          "not found")
        dup = env.checkpoint([{"id": "j", "title": "t", "description": "d", "status": "done"}] * 2)
        self.expect_error(env, env.argv("--checkpoint", dup, "--job", "j", finding=False),
                          "ambiguous")
        wrong = env.write_json("wrong.json", {"format": "other/1", "jobs": []})
        self.expect_error(env, env.argv("--checkpoint", wrong, "--job", "j", finding=False),
                          "format")
        bad = env.write_json("bad.json", {"title": "t"})
        self.expect_error(env, env.argv("--finding", bad, finding=False), "description")
        self.expect_error(env, env.argv("--checkpoint", ck, finding=False), "--job")
        self.expect_error(env, env.argv("--checkpoint", ck, "--job", "job-1"), "not both")

    def test_bad_edits_file(self):
        env = Env(self)
        ok = {"path": "app.py", "old": "a - b", "new": "a + b"}
        for edits, frag in (([{"path": "tests/test_app.py", "old": "a", "new": "b"}], "not a"),
                            ([{"path": "app.py", "old": "", "new": "b"}], "empty"),
                            ([{"path": "app.py", "old": "a"}], "exactly"), ([], "non-empty"),
                            ([{"path": "app.py", "old": "a - b", "new": "a - b"}], "no-op"),
                            ([{"path": "app.py", "old": "nope", "new": "x"}], "not found"),
                            ([{"path": "app.py", "old": "a", "new": "b"}], "not unique"),
                            ([ok] * 13, "too many edits"),
                            ([ok, ok], "overlap"),
                            ([{"path": "app.py", "old": "a - b", "new": "x" * 9000}], "too large"),
                            ([{"path": "app.py", "old": "a - b", "new": "a +"}], "parse")):
            with self.subTest(edits=edits[:1], frag=frag):
                self.expect_error(env, env.argv("--edits", env.write_json("e.json", edits)), frag)
                self.assertEqual(env.calls["run_suite"], [])        # before Docker

    def test_paths_docker_would_refuse_are_input_errors(self):
        env = Env(self)
        deep = "/".join(["d"] * 8) + "/m.py"
        (env.root / deep).parent.mkdir(parents=True)
        (env.root / deep).write_text("x = 1\n")
        (env.root / "my-mod.py").write_text("x = 1\n")
        for path in (deep, "my-mod.py"):
            with self.subTest(path=path):
                self.expect_error(env, env.argv(source=(path,)), "unsafe source path")

    def test_test_designation_matches_edits(self):
        env = Env(self)
        for path in ("testing/util.py", "cart_tests.py"):
            (env.root / path).parent.mkdir(parents=True, exist_ok=True)
            (env.root / path).write_text("x = 1\n")
            with self.subTest(path=path):
                self.expect_error(env, env.argv(source=(path,)), "test file")

    def test_oversized_finding_fields_rejected_not_truncated(self):
        env = Env(self)
        long_title = env.write_json("f.json", {"title": "t" * (patch._rem.MAX_TITLE_CHARS + 1),
                                               "description": "d"})
        self.expect_error(env, env.argv("--finding", long_title, finding=False), "too long")
        long_desc = env.write_json("f.json", {
            "title": "t", "description": "d" * (patch._rem.MAX_DESCRIPTION_CHARS + 1)})
        self.expect_error(env, env.argv("--finding", long_desc, finding=False), "too long")
        job = {"id": "j", "title": "t", "description": "d", "status": "done"}
        for extra in ({"severity": "h" * 33}, {"report": "r" * (patch._rem.MAX_REPORT_CHARS + 1)}):
            with self.subTest(field=list(extra)):
                ck = env.checkpoint([{**job, **extra}])
                self.expect_error(env, env.argv("--checkpoint", ck, "--job", "j", finding=False),
                                  "too long")
        ck = env.checkpoint([job])
        self.expect_error(env, env.argv("--checkpoint", ck, "--job", "j" * 101, finding=False),
                          "too long")

    def test_missing_collaborator_module(self):
        env = Env(self)
        with mock.patch.dict(sys.modules, {"firebreak.verification": None}):
            self.expect_error(env, env.argv(), "firebreak.verification is not available")


class DiffTests(unittest.TestCase):
    def test_multi_file_and_no_newline(self):
        out = patch.unified_patch({"a.py": "x\n", "b.py": "y", "c.py": "z\n"},
                                  {"a.py": "x2\n", "b.py": "y2\n", "c.py": "z\n"})
        self.assertIn("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n", out)
        self.assertIn("-y\n\\ No newline at end of file\n+y2\n", out)
        self.assertNotIn("c.py", out)


if __name__ == "__main__":
    unittest.main()
