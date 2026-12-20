"""Tests for firebreak/verification.py.

Unit tests mock Docker. Real-container tests are opt-in: set FIREBREAK_DOCKER_TESTS=1
(needs a local Docker daemon with python:3.12-slim already pulled; nothing is pulled).
"""

import importlib.util
import json
import os
import stat
import subprocess
import unittest
from pathlib import Path
from unittest import mock

_PATH = Path(__file__).resolve().parent.parent / "firebreak" / "verification.py"
_spec = importlib.util.spec_from_file_location("firebreak_verification", _PATH)
ver = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ver)

BROKEN_APP = {"app.py": "def add(a, b):\n    return a - b\n"}
FIXED_APP = {"app.py": "def add(a, b):\n    return a + b\n"}
ARITH_TESTS = {
    "tests/test_example.py": (
        "import unittest\n"
        "from app import add\n\n"
        "class AddTest(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        print('noise that must not reach the runner channel')\n"
        "        self.assertEqual(add(2, 3), 5)\n\n"
        "    def test_zero(self):\n"
        "        self.assertEqual(add(0, 0), 0)\n"
    )
}
IDS = ["tests.test_example.AddTest.test_add", "tests.test_example.AddTest.test_zero"]
NONCE = "n" * 32


def _line(payload, nonce=NONCE):
    payload = dict(payload, nonce=nonce)
    return (ver.RESULT_PREFIX + json.dumps(payload) + "\n").encode()


def _ok(results, ids=None, extra=None, starts=None):
    ids = list(results) if ids is None else ids
    return _line({"ok": True, "ids": ids, "results": results, "extra": extra or [],
                  "starts": starts if starts is not None else {i: 1 for i in ids}})


class VerifiedTest(unittest.TestCase):
    def test_fail_to_pass_is_verified(self):
        self.assertTrue(ver.verified({"a": "fail", "b": "pass"}, {"a": "pass", "b": "pass"}))

    def test_rejections(self):
        cases = [
            ({}, {}),                                          # empty
            ({"a": "pass"}, {"a": "pass"}),                    # baseline never failed
            ({"a": "fail"}, {"a": "fail"}),                    # still failing
            ({"a": "fail", "b": "error"}, {"a": "pass", "b": "pass"}),  # baseline error
            ({"a": "fail", "b": "skip"}, {"a": "pass", "b": "pass"}),   # baseline skip
            ({"a": "error"}, {"a": "pass"}),                   # error is not an assertion failure
            ({"a": "fail"}, {"a": "skip"}),                    # skip after is not a pass
            ({"a": "fail"}, {"a": "error"}),
            ({"a": "fail"}, {"b": "pass"}),                    # different ids
            ({"a": "fail"}, {"a": "pass", "b": "pass"}),       # added test
            ({"a": "fail", "b": "pass"}, {"a": "pass"}),       # dropped test
            ({"a": "fail"}, {"a": "PASS"}),                    # invalid status
            ({"": "fail"}, {"": "pass"}),                      # empty id
            (None, {"a": "pass"}),
            ({"a": "fail"}, [("a", "pass")]),
        ]
        for before, after in cases:
            with self.subTest(before=before, after=after):
                self.assertFalse(ver.verified(before, after))


class ValidationTest(unittest.TestCase):
    def test_accepts_nested_paths(self):
        tree, selected = ver._validate_maps(
            {"app.py": "", "pkg/__init__.py": "", "pkg/mod.py": ""},
            {"tests/test_a.py": "", "tests/helpers.py": ""})
        self.assertEqual(selected, ["tests/test_a.py"])
        self.assertEqual(len(tree), 5)

    def test_rejects_bad_paths(self):
        bad = ["/abs.py", "../up.py", "a/../b.py", "./a.py", "a//b.py", "a\\b.py", "a.txt",
               "a.py/", "", "1bad.py", "has space.py", "a-b.py", "a\x00.py", " a.py",
               ".hidden.py", "x/" * 9 + "deep.py", "a.b.py", "py"]
        for path in bad:
            with self.subTest(path=path):
                with self.assertRaises(ver.VerificationError):
                    ver._validate_maps({path: ""}, {"tests/test_a.py": ""})

    def test_rejects_collisions_and_misplaced_files(self):
        cases = [
            ({"tests/test_a.py": ""}, {"tests/test_a.py": ""}),   # source/test collision
            ({"App.py": "", "app.py": ""}, {"tests/test_a.py": ""}),  # case collision
            ({"app.py": ""}, {"test_a.py": ""}),                 # test outside tests/
            ({"tests/app.py": ""}, {"tests/test_a.py": ""}),     # source inside tests/
            ({"app.py": ""}, {"tests/helpers.py": ""}),          # no test file selected
            ({"app.py": ""}, {}),
            ({"app.py": b"bytes"}, {"tests/test_a.py": ""}),
            ({"app.py": "\ud800"}, {"tests/test_a.py": ""}),
            ({"app.py": "x" * (ver.MAX_FILE_BYTES + 1)}, {"tests/test_a.py": ""}),
            ([("app.py", "")], {"tests/test_a.py": ""}),
            ({1: ""}, {"tests/test_a.py": ""}),
        ]
        for sources, tests in cases:
            with self.subTest(sources=str(sources)[:60], tests=tests):
                with self.assertRaises(ver.VerificationError):
                    ver._validate_maps(sources, tests)

    def test_rejects_too_many_and_too_large_in_total(self):
        many = {f"m{i}.py": "" for i in range(ver.MAX_FILES)}
        with self.assertRaises(ver.VerificationError):
            ver._validate_maps(many, {"tests/test_a.py": ""})
        big = {f"m{i}.py": "x" * ver.MAX_FILE_BYTES for i in range(9)}
        with self.assertRaises(ver.VerificationError):
            ver._validate_maps(big, {"tests/test_a.py": ""})

    def test_invalid_input_never_reaches_docker(self):
        with mock.patch.object(ver.subprocess, "Popen") as popen:
            with self.assertRaises(ver.VerificationError):
                ver.run_suite({"../evil.py": ""}, ARITH_TESTS)
        popen.assert_not_called()


class MaterializeTest(unittest.TestCase):
    def test_writes_world_readable_tree_and_run_cleans_it_up(self):
        root = ver._materialize({"app.py": "x = 1\n", "pkg/sub/m.py": "y = 2\n"})
        try:
            self.assertEqual(Path(root, "pkg/sub/m.py").read_text(), "y = 2\n")
            self.assertEqual(stat.S_IMODE(os.stat(root).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.stat(Path(root, "pkg/sub")).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.stat(Path(root, "app.py")).st_mode), 0o644)
        finally:
            ver.shutil.rmtree(root)

    def test_run_suite_removes_tree_even_on_failure(self):
        seen = {}

        def fake_run(cmd, name, docker, timeout):
            seen["dir"] = cmd[cmd.index("--mount") + 1].split(",")[1].split("=", 1)[1]
            self.assertTrue(Path(seen["dir"], "app.py").exists())
            raise OSError("boom")

        with mock.patch.object(ver, "_docker_binary", return_value="/usr/bin/docker"), \
                mock.patch.object(ver, "_run_container", side_effect=fake_run):
            with self.assertRaises(OSError):
                ver.run_suite(BROKEN_APP, ARITH_TESTS)
        self.assertFalse(Path(seen["dir"]).exists())


class DockerCommandTest(unittest.TestCase):
    def test_hardened_flags_and_fixed_runner(self):
        cmd = ver._docker_command("/usr/bin/docker", "firebreak-verify-x", "/tmp/tree",
                                  NONCE, ["tests/test_example.py"])
        for flag in ["--rm", "--pull=never", "--network=none", "--cap-drop=ALL",
                     "--security-opt=no-new-privileges", "--user=65534:65534", "--read-only",
                     "--pids-limit=64", "--memory=256m", "--memory-swap=256m", "--cpus=1",
                     "--ipc=none", "--entrypoint=/usr/local/bin/python"]:
            self.assertIn(flag, cmd)
        self.assertIn("type=bind,source=/tmp/tree,target=/work,readonly", cmd)
        image_at = cmd.index(ver.IMAGE)
        self.assertEqual(cmd[image_at + 1:], ["-I", "-B", "-c", ver.RUNNER, NONCE,
                                              "tests/test_example.py"])
        joined = " ".join(cmd[:image_at])
        for forbidden in ["--privileged", "-e", "--env", "docker.sock", "--cap-add", "-v",
                          "--network=host", ".env"]:
            self.assertNotIn(f" {forbidden} ", f" {joined} ")
        self.assertNotIn("--env", joined)

    def test_cli_env_forwards_only_daemon_settings(self):
        env = {"PATH": "/bin", "DOCKER_HOST": "unix:///x", "AWS_SECRET_ACCESS_KEY": "s",
               "FIREWORKS_API_KEY": "k", "GITHUB_TOKEN": "t"}
        with mock.patch.dict(ver.os.environ, env, clear=True):
            self.assertEqual(ver._cli_env(), {"PATH": "/bin", "DOCKER_HOST": "unix:///x"})

    def test_missing_docker_has_no_host_fallback(self):
        with mock.patch.object(ver.shutil, "which", return_value=None), \
                mock.patch.object(ver.subprocess, "Popen") as popen:
            with self.assertRaisesRegex(ver.VerificationError, "refusing"):
                ver.run_suite(BROKEN_APP, ARITH_TESTS)
        popen.assert_not_called()


class RunSuiteMockedTest(unittest.TestCase):
    """Drive run_suite through canned container outcomes."""

    def _run(self, code=0, stdout=b"", stderr=b"", timed_out=False, overflow=False, nonce=NONCE):
        def fake(cmd, name, docker, timeout):
            return code, stdout, stderr, timed_out, overflow

        with mock.patch.object(ver, "_docker_binary", return_value="/usr/bin/docker"), \
                mock.patch.object(ver.secrets, "token_hex", return_value=nonce), \
                mock.patch.object(ver, "_run_container", side_effect=fake):
            return ver.run_suite(BROKEN_APP, ARITH_TESTS)

    def test_valid_output(self):
        res = {IDS[0]: "fail", IDS[1]: "pass"}
        self.assertEqual(self._run(stdout=_ok(res)), res)

    def test_untrusted_outcomes_raise(self):
        res = {IDS[0]: "pass", IDS[1]: "pass"}
        cases = {
            "timeout": dict(timed_out=True, stdout=_ok(res)),
            "overflow": dict(overflow=True, stdout=_ok(res)),
            "nonzero exit": dict(code=1, stdout=_ok(res), stderr=b"crash"),
            "killed": dict(code=137),
            "early exit": dict(stdout=b""),
            "no newline": dict(stdout=_ok(res).rstrip(b"\n")),
            "extra line": dict(stdout=b"hello\n" + _ok(res)),
            "two results": dict(stdout=_ok(res) + _ok(res)),
            "not json": dict(stdout=ver.RESULT_PREFIX.encode() + b"{oops\n"),
            "not utf8": dict(stdout=b"\xff\n"),
            "no marker": dict(stdout=b'{"ok": true}\n'),
            "wrong nonce": dict(stdout=_line({"ok": True, "ids": IDS, "results": res,
                                              "extra": [], "starts": {i: 1 for i in IDS}},
                                             nonce="x" * 32)),
            "load failure": dict(code=3, stdout=_line({"ok": False, "error": "load: boom"})),
            "load failure exit 0": dict(stdout=_line({"ok": False, "error": "load: boom"})),
            "empty": dict(stdout=_ok({})),
            "duplicate ids": dict(stdout=_ok(res, ids=[IDS[0], IDS[0], IDS[1]])),
            "missing result": dict(stdout=_ok({IDS[0]: "pass"}, ids=IDS)),
            "unknown result": dict(stdout=_ok(dict(res, other="pass"), ids=IDS)),
            "bad status": dict(stdout=_ok({IDS[0]: "ok", IDS[1]: "pass"})),
            "fixture error": dict(stdout=_ok(res, extra=["setUpClass (tests.x.C)"])),
            "ran twice": dict(stdout=_ok(res, starts={IDS[0]: 2, IDS[1]: 1})),
            "never started": dict(stdout=_ok(res, starts={IDS[0]: 1})),
            "malformed": dict(stdout=_line({"ok": True, "ids": "x", "results": res,
                                            "extra": [], "starts": {}})),
        }
        for label, kwargs in cases.items():
            with self.subTest(label):
                with self.assertRaises(ver.VerificationError):
                    self._run(**kwargs)

    def test_load_failure_message_is_surfaced(self):
        with self.assertRaisesRegex(ver.VerificationError, "load: boom"):
            self._run(code=3, stdout=_line({"ok": False, "error": "load: boom"}))


class RunContainerTest(unittest.TestCase):
    """_run_container with a stand-in process instead of docker."""

    def test_timeout_kills_and_removes_container(self):
        cmd = ["python3", "-c", "import time; time.sleep(30)"]
        with mock.patch.object(ver, "_remove_container") as rm:
            code, out, err, timed_out, overflow = ver._run_container(cmd, "c1", "docker", 0.5)
        self.assertTrue(timed_out)
        rm.assert_called_once_with("docker", "c1")

    def test_output_is_bounded_and_process_killed(self):
        cmd = ["python3", "-c", "import sys\nwhile True: sys.stdout.write('x' * 65536)"]
        with mock.patch.object(ver, "MAX_OUTPUT_BYTES", 100_000), \
                mock.patch.object(ver, "_remove_container"):
            code, out, err, timed_out, overflow = ver._run_container(cmd, "c2", "docker", 20)
        self.assertTrue(overflow)
        self.assertFalse(timed_out)
        self.assertLessEqual(len(out), 100_001)

    def test_normal_exit(self):
        cmd = ["python3", "-c", "print('hi')"]
        with mock.patch.object(ver, "_remove_container") as rm:
            code, out, err, timed_out, overflow = ver._run_container(cmd, "c3", "docker", 20)
        self.assertEqual((code, out, timed_out, overflow), (0, b"hi\n", False, False))
        rm.assert_called_once()


DOCKER_OPT_IN = os.environ.get("FIREBREAK_DOCKER_TESTS") == "1"


@unittest.skipUnless(DOCKER_OPT_IN, "set FIREBREAK_DOCKER_TESTS=1 to run real Docker tests")
class RealDockerTest(unittest.TestCase):
    def _containers(self):
        out = subprocess.run(["docker", "ps", "-a", "--filter", "name=firebreak-verify-",
                              "--format", "{{.Names}}"], capture_output=True, text=True,
                             check=True).stdout
        return set(out.split())

    def setUp(self):
        self.before_containers = self._containers()

    def tearDown(self):
        self.assertEqual(self._containers() - self.before_containers, set(),
                         "container left behind")

    def test_arithmetic_fixture_fails_then_passes(self):
        before = ver.run_suite(BROKEN_APP, ARITH_TESTS)
        self.assertEqual(before, {IDS[0]: "fail", IDS[1]: "pass"})
        after = ver.run_suite(FIXED_APP, ARITH_TESTS)
        self.assertEqual(after, {IDS[0]: "pass", IDS[1]: "pass"})
        self.assertTrue(ver.verified(before, after))
        self.assertFalse(ver.verified(after, after))

    def test_statuses_error_skip_and_subtests(self):
        tests = {"tests/test_mix.py": (
            "import unittest\n"
            "class M(unittest.TestCase):\n"
            "    def test_error(self):\n        raise ValueError('x')\n"
            "    @unittest.skip('later')\n    def test_skip(self):\n        pass\n"
            "    def test_sub(self):\n"
            "        for i in range(3):\n"
            "            with self.subTest(i=i):\n                self.assertNotEqual(i, 1)\n"
            "    def test_exit(self):\n        raise SystemExit(0)\n"
        )}
        res = ver.run_suite(FIXED_APP, tests)
        self.assertEqual(res, {"tests.test_mix.M.test_error": "error",
                               "tests.test_mix.M.test_exit": "error",
                               "tests.test_mix.M.test_skip": "skip",
                               "tests.test_mix.M.test_sub": "fail"})

    def test_sandbox_properties(self):
        tests = {"tests/test_sandbox.py": (
            "import os, socket, unittest\n"
            "class S(unittest.TestCase):\n"
            "    def test_nonroot(self):\n        self.assertEqual(os.getuid(), 65534)\n"
            "    def test_no_network(self):\n"
            "        with self.assertRaises(OSError):\n"
            "            socket.create_connection(('1.1.1.1', 53), timeout=2)\n"
            "    def test_tree_readonly(self):\n"
            "        with self.assertRaises(OSError):\n"
            "            open('/work/new.py', 'w')\n"
            "        with self.assertRaises(OSError):\n"
            "            open('/work/app.py', 'a')\n"
            "    def test_root_fs_readonly(self):\n"
            "        with self.assertRaises(OSError):\n"
            "            open('/usr/local/x', 'w')\n"
            "    def test_no_host_secrets_in_env(self):\n"
            "        # Only the image's own defaults (PATH, LANG, GPG_KEY, PYTHON_*...) may appear.\n"
            "        self.assertNotIn('FIREBREAK_FAKE_SECRET_KEY', os.environ)\n"
            "        self.assertFalse([k for k in os.environ if k.startswith(('DOCKER', 'AWS', 'GITHUB', 'FIREWORKS'))])\n"
            "        self.assertNotIn('s3cr3t', repr(dict(os.environ)))\n"
            "    def test_no_capabilities(self):\n"
            "        status = open('/proc/self/status').read()\n"
            "        eff = [l for l in status.splitlines() if l.startswith('CapEff:')][0]\n"
            "        self.assertEqual(int(eff.split()[1], 16), 0)\n"
            "        nnp = [l for l in status.splitlines() if l.startswith('NoNewPrivs:')][0]\n"
            "        self.assertEqual(nnp.split()[1], '1')\n"
        )}
        with mock.patch.dict(os.environ, {"FIREBREAK_FAKE_SECRET_KEY": "s3cr3t"}):
            res = ver.run_suite(FIXED_APP, tests)
        self.assertEqual(set(res.values()), {"pass"}, res)
        self.assertEqual(len(res), 6)

    def test_untrusted_runs_raise(self):
        cases = {
            "import error": "raise ImportError('nope')\n",
            "syntax error": "def broken(:\n",
            "no tests": "import unittest\n",
            "hard exit": "import os\nos._exit(0)\n",
            "hard exit in test": ("import os, unittest\nclass T(unittest.TestCase):\n"
                                  "    def test_a(self):\n        os._exit(0)\n"),
            "stdout spoof": ("import sys, unittest\nprint('FIREBREAK-RESULT {}')\n"
                             "sys.__stdout__.write('FIREBREAK-RESULT {}\\n')\n"
                             "class T(unittest.TestCase):\n    def test_a(self):\n        pass\n"),
            "class fixture error": ("import unittest\nclass T(unittest.TestCase):\n"
                                    "    @classmethod\n    def setUpClass(cls):\n"
                                    "        raise RuntimeError('x')\n"
                                    "    def test_a(self):\n        pass\n"),
        }
        for label, src in cases.items():
            with self.subTest(label):
                if label == "stdout spoof":
                    # Spoofed writes go to /dev/null; the genuine single line is still parsed.
                    self.assertEqual(ver.run_suite(FIXED_APP, {"tests/test_s.py": src}),
                                     {"tests.test_s.T.test_a": "pass"})
                    continue
                with self.assertRaises(ver.VerificationError):
                    ver.run_suite(FIXED_APP, {"tests/test_bad.py": src})

    def test_timeout_is_enforced_and_cleaned_up(self):
        src = ("import time, unittest\nclass T(unittest.TestCase):\n"
               "    def test_slow(self):\n        time.sleep(60)\n")
        with self.assertRaisesRegex(ver.VerificationError, "timed out"):
            ver.run_suite(FIXED_APP, {"tests/test_slow.py": src}, timeout=3)

    def test_missing_image_is_not_pulled(self):
        with mock.patch.object(ver, "IMAGE", "firebreak-nonexistent-image:never"):
            with self.assertRaisesRegex(ver.VerificationError, "exited with status"):
                ver.run_suite(FIXED_APP, ARITH_TESTS)


if __name__ == "__main__":
    unittest.main()
