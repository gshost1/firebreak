"""Tests for firebreak/remediation.py. No live network calls are made."""

import importlib.util
import io
import json
import os
import socket
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

_PATH = Path(__file__).resolve().parent.parent / "firebreak" / "remediation.py"
_spec = importlib.util.spec_from_file_location("firebreak_remediation", _PATH)
rem = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rem)

FAKE_KEY = "fw_TESTKEY_abcdef1234567890"


class _Resp:
    def __init__(self, payload, status=200):
        self._buf = io.BytesIO(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
        self.status = status
        self.read_sizes = []

    def read(self, n=-1):
        self.read_sizes.append(n)
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Opener:
    def __init__(self, result):
        self.result = result
        self.requests = []
        self.timeouts = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        self.timeouts.append(timeout)
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


def _ok_payload(content="## Summary\nUse parameterized queries.", tokens=1234, model="accounts/fireworks/models/x"):
    return {
        "model": model,
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": content}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": tokens, "total_tokens": 100 + tokens},
    }


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        patches = [
            mock.patch.object(rem.Path, "home", return_value=self.home),
            mock.patch.dict(os.environ, {}, clear=False),
            # Belt and braces: any accidental real network use fails loudly.
            mock.patch.object(socket, "create_connection", side_effect=AssertionError("network used")),
            mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("urlopen used")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop(rem.ENV_KEY, None)
        self.addCleanup(self.tmp.cleanup)

    def write_key(self, value=FAKE_KEY):
        p = self.home / ".config" / "firebreak"
        p.mkdir(parents=True, exist_ok=True)
        (p / "fireworks.key").write_text(value + "\n")

    def opener(self, result):
        o = _Opener(result)
        p = mock.patch.object(rem, "_build_opener", return_value=o)
        p.start()
        self.addCleanup(p.stop)
        return o


class OfflineTests(Base):
    def test_default_is_offline_and_deterministic(self):
        with mock.patch.object(rem, "_build_opener", side_effect=AssertionError("network")):
            a = rem.generate("SQL injection in /search", "User input concatenated into SQL query.", "High")
            b = rem.generate("SQL injection in /search", "User input concatenated into SQL query.", "High")
        self.assertEqual(a, b)
        self.assertEqual(set(a), {"report", "model", "tokens"})
        self.assertEqual(a["model"], rem.OFFLINE_MODEL)
        self.assertEqual(a["tokens"], 0)
        r = a["report"]
        for needle in ("DRAFT", "NOT VERIFIED", "## Regression checks", "## Rollback",
                       "parameterized", "P1", "Severity (as supplied):** high", "SQL / query injection"):
            self.assertIn(needle, r)

    def test_offline_tailors_by_category(self):
        cases = {
            "Path traversal in download": ("../ in filename reads arbitrary file", "base directory"),
            "Hardcoded API key": ("AWS secret committed in config.py", "Revoke and rotate"),
            "Outdated lodash": ("Dependency affected by CVE-2021-23337", "first fixed version"),
            "Reflected XSS": ("innerHTML used with query param", "output encoding"),
            "Odd behaviour": ("Something looks wrong here", "General security weakness"),
        }
        for title, (desc, needle) in cases.items():
            with self.subTest(title=title):
                self.assertIn(needle, rem.generate(title, desc, "medium")["report"])

    def test_severity_mapping(self):
        self.assertIn("P0", rem.generate("t", "sql injection", "CRITICAL")["report"])
        self.assertIn("P3", rem.generate("t", "sql injection", "low")["report"])
        r = rem.generate("t", "sql injection", "bogus")["report"]
        self.assertIn("unspecified", r)
        self.assertIn("triage", r)
        self.assertIn("unspecified", rem.generate("t", "x", None)["report"])

    def test_untrusted_text_cannot_break_markdown(self):
        desc = "line1\n```\n# Injected heading\n````\n<script>alert(1)</script>"
        r = rem.generate("**bold** <img src=x> [link](http://e)\n# h", desc, "low")["report"]
        title_line = r.splitlines()[0]
        self.assertNotIn("<img", title_line)
        self.assertNotIn("\n# h", r)
        self.assertIn("`````text\n", r)  # fence longer than any backtick run in input

    def test_input_validation(self):
        for bad in ("", "   ", None, 5):
            with self.assertRaises(rem.RemediationError):
                rem.generate(bad, "desc", "low")
            with self.assertRaises(rem.RemediationError):
                rem.generate("title", bad, "low")
        exact = rem.generate("t" * 200, "d" * 8000, "low")["report"]
        self.assertNotIn("[truncated]", exact)
        over = rem.generate("t", "d" * 8001, "low")["report"]
        self.assertIn("[truncated]", over)
        r = rem.generate("t" * 5000, "d" * 50000, "low")["report"]
        self.assertIn("[truncated]", r)
        self.assertLess(len(r), 20000)

    def test_control_characters_stripped(self):
        r = rem.generate("t\x00\x1b[31m", "d\x07", "low")["report"]
        self.assertNotIn("\x00", r)
        self.assertNotIn("\x1b", r)
        self.assertNotIn("\x07", r)

    def test_truthy_non_true_live_stays_offline(self):
        self.write_key()
        with mock.patch.object(rem, "_build_opener", side_effect=AssertionError("network")):
            self.assertEqual(rem.generate("t", "d", "low", live="yes")["model"], rem.OFFLINE_MODEL)


class KeyTests(Base):
    def test_no_key(self):
        self.assertFalse(rem.live_available())

    def test_key_file(self):
        self.write_key()
        self.assertTrue(rem.live_available())
        self.assertEqual(rem._load_key(), FAKE_KEY)

    def test_env_key(self):
        os.environ[rem.ENV_KEY] = FAKE_KEY
        self.assertTrue(rem.live_available())

    def test_file_takes_precedence_over_env(self):
        self.write_key("fw_FILEKEY_000000000")
        os.environ[rem.ENV_KEY] = FAKE_KEY
        self.assertEqual(rem._load_key(), "fw_FILEKEY_000000000")

    def test_invalid_key_rejected(self):
        self.write_key("bad key\r\nX-Injected: 1")
        self.assertFalse(rem.live_available())

    def test_oversize_key_file_ignored(self):
        self.write_key("a" * (rem.MAX_KEY_FILE_BYTES + 10))
        self.assertFalse(rem.live_available())

    def test_dotenv_never_read(self):
        cwd = Path(self.tmp.name) / "proj"
        cwd.mkdir()
        (cwd / ".env").write_text(f"{rem.ENV_KEY}={FAKE_KEY}\n")
        (self.home / ".env").write_text(f"{rem.ENV_KEY}={FAKE_KEY}\n")
        old = os.getcwd()
        os.chdir(cwd)
        try:
            real_open = open
            opened = []

            def spy(f, *a, **k):
                opened.append(str(f))
                return real_open(f, *a, **k)

            with mock.patch("builtins.open", side_effect=spy), \
                 mock.patch("io.open", side_effect=spy):
                self.assertFalse(rem.live_available())
            self.assertFalse(any(p.endswith(".env") for p in opened), opened)
        finally:
            os.chdir(old)

    def test_live_without_key_fails_cleanly(self):
        with mock.patch.object(rem, "_build_opener", side_effect=AssertionError("network")):
            with self.assertRaises(rem.RemediationError) as cm:
                rem.generate("t", "d", "low", live=True)
        self.assertIn("no Fireworks API key", str(cm.exception))


class LiveMockedTests(Base):
    def setUp(self):
        super().setUp()
        self.write_key()

    def test_success_request_shape(self):
        o = self.opener(_Resp(_ok_payload(tokens=4321)))
        out = rem.generate("SQLi in /search", "Concatenated SQL.", "high", live=True)
        self.assertEqual(out["tokens"], 4321)
        self.assertEqual(out["model"], "accounts/fireworks/models/x")
        self.assertIn("parameterized", out["report"])
        self.assertIn("NOT VERIFIED", out["report"])
        self.assertNotIn(FAKE_KEY, json.dumps(out))

        req = o.requests[0]
        self.assertEqual(req.full_url, "https://api.fireworks.ai/inference/v1/chat/completions")
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(req.get_header("Authorization"), f"Bearer {FAKE_KEY}")
        self.assertEqual(o.timeouts[0], rem.TIMEOUT_S)
        body = json.loads(req.data)
        self.assertEqual(body["model"], "auto")
        self.assertGreaterEqual(body["max_tokens"], 8192)
        self.assertNotIn("tools", body)
        self.assertNotIn("tool_choice", body)
        self.assertFalse(body["stream"])
        sys_msg = body["messages"][0]["content"]
        self.assertIn("Do not scan", sys_msg)
        self.assertIn("exploit", sys_msg)
        self.assertIn("Concatenated SQL.", body["messages"][1]["content"])
        self.assertEqual(len(body["messages"]), 2)

    def test_response_read_is_bounded(self):
        resp = _Resp(_ok_payload())
        self.opener(resp)
        rem.generate("t", "d", "low", live=True)
        self.assertEqual(resp.read_sizes, [rem.MAX_RESPONSE_BYTES + 1])

    def test_oversize_response(self):
        self.opener(_Resp(b"x" * (rem.MAX_RESPONSE_BYTES + 5)))
        with self.assertRaisesRegex(rem.RemediationError, "too large"):
            rem.generate("t", "d", "low", live=True)

    def test_think_block_stripped_and_tokens_default(self):
        p = _ok_payload(content="<think>secret reasoning</think>\n## Plan\n1. Fix")
        del p["usage"]
        self.opener(_Resp(p))
        out = rem.generate("t", "d", "low", live=True)
        self.assertNotIn("secret reasoning", out["report"])
        self.assertIn("## Plan", out["report"])
        self.assertEqual(out["tokens"], 0)

    def test_model_name_with_underscores_not_escaped_in_code_span(self):
        self.opener(_Resp(_ok_payload(model="accounts/fireworks/models/qwen_3_v1")))
        out = rem.generate("t", "d", "low", live=True)
        self.assertIn("`accounts/fireworks/models/qwen_3_v1`", out["report"])
        self.assertNotIn(r"\_", out["report"])

    def test_model_echoed_key_is_redacted(self):
        self.opener(_Resp(_ok_payload(content=f"Your key is {FAKE_KEY}")))
        out = rem.generate("t", "d", "low", live=True)
        self.assertNotIn(FAKE_KEY, out["report"])
        self.assertIn("[redacted]", out["report"])

    def assertSanitized(self, result, pattern):
        self.opener(result)
        with self.assertRaises(rem.RemediationError) as cm:
            rem.generate("t", "d", "low", live=True)
        msg = str(cm.exception)
        self.assertRegex(msg, pattern)
        self.assertNotIn(FAKE_KEY, msg)
        self.assertIsNone(cm.exception.__cause__)
        self.assertTrue(cm.exception.__suppress_context__ or cm.exception.__context__ is None)
        return msg

    def test_http_error_body_not_leaked(self):
        body = io.BytesIO(f'{{"error":"bad key {FAKE_KEY}","detail":"internal-trace"}}'.encode())
        err = urllib.error.HTTPError(rem.API_URL, 401, "Unauthorized", {}, body)
        msg = self.assertSanitized(err, r"HTTP 401")
        self.assertNotIn("internal-trace", msg)

    def test_url_error(self):
        msg = self.assertSanitized(urllib.error.URLError(socket.gaierror(f"dns {FAKE_KEY}")),
                                   r"network error.*gaierror")
        self.assertNotIn("dns", msg)

    def test_timeout(self):
        self.assertSanitized(TimeoutError("read timed out"), r"timed out")

    def test_generic_os_error(self):
        self.assertSanitized(ConnectionResetError(f"reset {FAKE_KEY}"), r"ConnectionResetError")

    def test_non_200(self):
        self.assertSanitized(_Resp(_ok_payload(), status=202), r"HTTP 202")

    def test_malformed_json(self):
        self.assertSanitized(_Resp(b"<html>oops</html>"), r"malformed")

    def test_missing_choices(self):
        self.assertSanitized(_Resp({"error": FAKE_KEY}), r"malformed")

    def test_tool_calls_rejected(self):
        p = _ok_payload()
        p["choices"][0]["message"]["tool_calls"] = [{"id": "1", "type": "function"}]
        self.assertSanitized(_Resp(p), r"tool use is not allowed")

    def test_empty_content(self):
        self.assertSanitized(_Resp(_ok_payload(content="<think>long</think>  ")), r"empty report")

    def test_redirect_refused(self):
        handler = rem._NoRedirect()
        req = urllib.request.Request(rem.API_URL, data=b"{}", method="POST")
        with self.assertRaisesRegex(rem.RemediationError, "redirect refused"):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/")

    def test_real_opener_has_no_default_redirect_handler(self):
        opener = rem._build_opener()
        redirectors = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
        self.assertTrue(redirectors)
        self.assertTrue(all(isinstance(h, rem._NoRedirect) for h in redirectors))

    def test_redirect_via_opener_is_sanitized(self):
        self.assertSanitized(rem.RemediationError("Fireworks API redirect refused (HTTP 301)"),
                             r"redirect refused")


if __name__ == "__main__":
    unittest.main()
