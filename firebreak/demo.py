"""One-at-a-time demo runner for the bundled, benign shopping-cart case.

The demo only ever runs ``python -m firebreak.patch`` on the fixed fixture in
``firebreak/demo_case`` with one of three fixed argument lists:

* ``local``      -- ``--edits good_edits.json`` (offline; real Docker tests)
* ``regression`` -- ``--edits bad_edits.json`` (offline; must be rejected)
* ``live``       -- ``--second-pass --max-repairs 2`` (billable; only when
  explicitly confirmed and a Fireworks key, the ``claude`` CLI and Docker exist)

No request value ever reaches the command line, a path or the environment.
Each run writes into its own fresh, owner-only directory under ``runs/demo``
(via ``FIREBREAK_RUNS_DIR``), which is read back (proof JSON, verified patch)
and removed. Raw process output is parsed for progress markers only and never
stored or returned; errors are mapped to fixed messages. History is bounded and
in memory only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Callable, Optional

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_DIR = PACKAGE_DIR.parent
CASE_DIR = PACKAGE_DIR / "demo_case"
RUNS_ROOT = REPO_DIR / "runs" / "demo"          # git-ignored (runs/)

MODES = ("local", "regression", "live")
EDITS = {"local": "good_edits.json", "regression": "bad_edits.json"}
SOURCE = (CASE_DIR / "app.py").read_text(encoding="utf-8")
LIVE_MAX_REPAIRS = 2
TIMEOUTS = {"local": 300.0, "regression": 300.0, "live": 1800.0}
MAX_HISTORY = 20
MAX_PROOF_BYTES = 2_000_000
MAX_PATCH_BYTES = 200_000
MAX_REVIEW_CHARS = 2000
MAX_TESTS = 200
MAX_LINE = 4096
MAX_LINES = 5000
_TEST_ID = re.compile(r"^[A-Za-z0-9_.:\[\]/ -]{1,200}$")
_ROUND_REQ = re.compile(r"^\[second pass\] round (\d{1,3}): requesting")
_ROUND_DONE = re.compile(r"^\[second pass\] round (\d{1,3}): (\d{1,4})/(\d{1,4}) tests pass, "
                         r"review (approve|repair)")

# Proof status -> (Run status, fixed message). Never a raw error string.
_STATUS = {
    "verified": ("verified", ""),
    "not_verified": ("rejected", "the change did not make every test pass; no patch written"),
    "repair_limit_reached": ("rejected", "repair limit reached without an approved, "
                             "all-pass candidate; no patch written"),
    "repeated_candidate": ("rejected", "the model repeated an earlier candidate; "
                           "no patch written"),
    "invalid_proposal": ("rejected", "the proposed change was invalid; no patch written"),
    "baseline_error": ("failed", "the baseline test run failed"),
    "baseline_invalid": ("failed", "the baseline did not show the expected failing test"),
    "verification_error": ("failed", "the verification test run failed"),
    "proposal_failed": ("failed", "the model proposal failed"),
    "review_failed": ("failed", "the independent review failed"),
    "interrupted": ("failed", "the run was interrupted"),
}


class DemoError(Exception):
    """A user-facing request error; ``code`` is the HTTP status to return."""

    def __init__(self, message: str, code: int = 400) -> None:
        super().__init__(message)
        self.code = code


def default_live_available() -> bool:
    """Fireworks key configured, ``claude`` on PATH and Docker CLI present.
    Makes no network call and runs nothing."""
    try:
        from . import remediation, review  # noqa: PLC0415
        return bool(remediation.live_available()) and bool(review.claude_available()) \
            and shutil.which("docker") is not None
    except Exception:  # noqa: BLE001
        return False


def validate_request(payload, live_available: bool) -> str:
    """Exact JSON: {mode: local|regression} or {mode: live, confirm: true}."""
    if not isinstance(payload, dict):
        raise DemoError("body must be a JSON object")
    mode = payload.get("mode")
    if not isinstance(mode, str) or mode not in MODES:
        raise DemoError("mode must be one of: " + ", ".join(MODES))
    if mode == "live":
        if set(payload) != {"mode", "confirm"} or payload.get("confirm") is not True:
            raise DemoError("live mode requires exactly {\"mode\": \"live\", \"confirm\": true}")
        if not live_available:
            raise DemoError("live mode is not available on this server", 409)
    elif set(payload) != {"mode"}:
        raise DemoError("unexpected fields; send exactly {\"mode\": \"" + mode + "\"}")
    return mode


def build_command(mode: str) -> list:
    """Fixed argv for each mode; nothing comes from the request."""
    argv = [sys.executable, "-E", "-B", "-u", "-m", "firebreak.patch",
            "--finding", str(CASE_DIR / "finding.json"), "--root", str(CASE_DIR),
            "--source", "app.py", "--test", "tests/test_app.py"]
    if mode in EDITS:
        argv += ["--edits", str(CASE_DIR / EDITS[mode])]
    elif mode == "live":
        argv += ["--second-pass", "--max-repairs", str(LIVE_MAX_REPAIRS)]
    else:
        raise ValueError("unknown mode")
    return argv


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _tests(value) -> dict:
    if not isinstance(value, dict):
        return {}
    out = {}
    for key, status in list(value.items())[:MAX_TESTS]:
        if isinstance(key, str) and _TEST_ID.match(key) and status in ("pass", "fail"):
            out[key] = status
    return out


def _int(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _clean(text, limit: int) -> str:
    if not isinstance(text, str):
        return ""
    text = "".join(ch for ch in text if ch == "\n" or (ch.isprintable()))
    try:
        from .patch import sanitize  # noqa: PLC0415 - redacts key names / secret shapes
        return sanitize(text, limit)
    except Exception:  # noqa: BLE001
        return text[:limit]


def summarize_proof(proof: dict, mode: str) -> dict:
    """Map a firebreak-patch-proof/1 document onto the Run result fields."""
    if not isinstance(proof, dict) or proof.get("format") != "firebreak-patch-proof/1":
        raise ValueError("unexpected proof format")
    status, error = _STATUS.get(proof.get("status"), ("failed", "the run ended unexpectedly"))
    if mode == "regression" and status == "verified":
        error = ""  # reported truthfully; the UI shows the regression was NOT caught
    model = proof.get("model")
    model_name = ""
    if isinstance(model, dict):
        model_name = model.get("actual") or model.get("configured") or ""
    tokens = _int((proof.get("usage") or {}).get("total_tokens")
                  if isinstance(proof.get("usage"), dict) else 0)
    review, rounds = "", 1
    sp = proof.get("second_pass")
    if isinstance(sp, dict):
        ru = sp.get("review_usage") if isinstance(sp.get("review_usage"), dict) else {}
        tokens += _int(ru.get("input_tokens")) + _int(ru.get("output_tokens"))
        attempts = sp.get("attempts") if isinstance(sp.get("attempts"), list) else []
        rounds = len(attempts)
        for attempt in reversed(attempts):
            rv = attempt.get("review") if isinstance(attempt, dict) else None
            if isinstance(rv, dict) and rv.get("verdict") in ("approve", "repair"):
                review = f"{rv['verdict']}: {_clean(rv.get('feedback'), MAX_REVIEW_CHARS)}"
                break
    return {"status": status, "error": error, "before": _tests(proof.get("before")),
            "after": _tests(proof.get("after")),
            "model": _clean(model_name, 200) if isinstance(model_name, str) else "",
            "tokens": tokens, "review": review, "rounds": rounds}


def _read_bounded(path: Path, limit: int) -> Optional[str]:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


class DemoRunner:
    """Runs one demo at a time in a background thread; bounded in-memory history."""

    def __init__(self, *, live_check: Optional[Callable[[], bool]] = None,
                 runs_root: Path = RUNS_ROOT, timeouts: Optional[dict] = None,
                 command: Callable[[str], list] = build_command,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._live_check = live_check or default_live_available
        self._runs_root = Path(runs_root)
        self._timeouts = dict(TIMEOUTS, **(timeouts or {}))
        self._command = command
        self._clock = clock
        self._lock = threading.Lock()
        self._runs: "OrderedDict[str, dict]" = OrderedDict()
        self._artifacts: dict = {}
        self._active: Optional[str] = None
        self._latest: Optional[str] = None
        self._proc: Optional[subprocess.Popen] = None
        self._thread: Optional[threading.Thread] = None
        self._closed = False

    # -- public API ------------------------------------------------------
    def live_available(self) -> bool:
        try:
            return bool(self._live_check())
        except Exception:  # noqa: BLE001
            return False

    def state(self) -> dict:
        with self._lock:
            run = self._snapshot(self._latest) if self._latest else None
        return {"live_available": self.live_available(), "source": SOURCE, "run": run}

    def get(self, run_id: str) -> Optional[dict]:
        with self._lock:
            return self._snapshot(run_id) if run_id in self._runs else None

    def proof(self, run_id: str):
        """(found, bytes or None)."""
        with self._lock:
            if run_id not in self._runs:
                return False, None
            return True, self._artifacts.get(run_id, {}).get("proof")

    def patch(self, run_id: str):
        """(found, bytes or None); only for verified runs."""
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                return False, None
            if run["status"] != "verified":
                return True, None
            return True, self._artifacts.get(run_id, {}).get("patch")

    def start(self, payload) -> dict:
        mode = validate_request(payload, self.live_available() if
                                isinstance(payload, dict) and payload.get("mode") == "live"
                                else False)
        with self._lock:
            if self._closed:
                raise DemoError("server is shutting down", 503)
            if self._active is not None:
                raise DemoError("a demo run is already in progress", 409)
            run_id = uuid.uuid4().hex
            run = {"id": run_id, "mode": mode, "status": "running", "stage": "queued",
                   "elapsed_ms": 0, "before": {}, "after": {}, "patch": "", "error": "",
                   "model": "", "tokens": 0, "review": "", "rounds": 0,
                   "_t0": self._clock()}
            self._runs[run_id] = run
            self._active = self._latest = run_id
            self._trim()
            self._thread = threading.Thread(target=self._execute, args=(run_id, mode),
                                            name=f"firebreak-demo-{run_id[:8]}", daemon=True)
            self._thread.start()
            return self._snapshot(run_id)

    def wait(self, timeout: Optional[float] = None) -> None:
        thread = self._thread
        if thread is not None:
            thread.join(timeout)

    def shutdown(self, timeout: float = 30.0) -> None:
        with self._lock:
            self._closed = True
            proc = self._proc
        if proc is not None:
            _stop_process(proc)
        self.wait(timeout)

    # -- internals -------------------------------------------------------
    def _snapshot(self, run_id: str) -> dict:
        run = self._runs[run_id]
        out = {k: (dict(v) if isinstance(v, dict) else v)
               for k, v in run.items() if not k.startswith("_")}
        if run["status"] == "running":
            out["elapsed_ms"] = int((self._clock() - run["_t0"]) * 1000)
        return out

    def _trim(self) -> None:
        while len(self._runs) > MAX_HISTORY:
            for rid in self._runs:
                if rid != self._active:
                    del self._runs[rid]
                    self._artifacts.pop(rid, None)
                    break
            else:
                break

    def _update(self, run_id: str, **fields) -> None:
        with self._lock:
            run = self._runs.get(run_id)
            if run is not None:
                run.update(fields)

    def _finish(self, run_id: str, artifacts: Optional[dict] = None, **fields) -> None:
        with self._lock:
            run = self._runs.get(run_id)
            if run is not None:
                run.update(fields)
                run["elapsed_ms"] = int((self._clock() - run["_t0"]) * 1000)
                if artifacts:
                    self._artifacts[run_id] = artifacts
            self._active = None
            self._proc = None

    def _on_line(self, run_id: str, mode: str, line: str) -> None:
        """Progress markers printed by firebreak.patch; the line itself is discarded."""
        if line.startswith("LIVE second pass"):
            self._update(run_id, stage="round 1: requesting proposal")
            return
        m = _ROUND_REQ.match(line)
        if m:
            n = int(m.group(1))
            self._update(run_id, stage=f"round {n}: requesting "
                         + ("proposal" if n == 1 else "repair"), rounds=n)
            return
        m = _ROUND_DONE.match(line)
        if m:
            n, passed, total, verdict = m.groups()
            self._update(run_id, stage=f"round {n}: {passed}/{total} tests pass, "
                         f"review {verdict}", rounds=int(n))
            return
        if line.startswith("Status: ") or line.startswith("Patch: "):
            self._update(run_id, stage="writing proof")

    def _execute(self, run_id: str, mode: str) -> None:
        workdir = None
        try:
            self._runs_root.mkdir(mode=0o700, parents=True, exist_ok=True)
            workdir = Path(tempfile.mkdtemp(prefix="run-", dir=self._runs_root))
            os.chmod(workdir, 0o700)
            env = {k: v for k, v in os.environ.items() if k != "FIREBREAK_RUNS_DIR"}
            env["FIREBREAK_RUNS_DIR"] = str(workdir)
            argv = self._command(mode)
            self._update(run_id, stage="baseline tests (Docker)"
                         if mode != "live" else "baseline tests (Docker), then live rounds")
            proc = subprocess.Popen(argv, cwd=str(REPO_DIR), env=env,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, start_new_session=True)
            with self._lock:
                self._proc = proc
                closed = self._closed
            if closed:
                _stop_process(proc)
            readers = [threading.Thread(target=self._drain, args=(s, run_id, mode),
                                        daemon=True) for s in (proc.stdout, proc.stderr)]
            for t in readers:
                t.start()
            timed_out = False
            try:
                proc.wait(timeout=self._timeouts[mode])
            except subprocess.TimeoutExpired:
                timed_out = True
                self._update(run_id, stage="timed out; stopping")
                _stop_process(proc)
            for t in readers:
                t.join(10)
            if timed_out:
                self._finish(run_id, status="failed", stage="done",
                             error="the run exceeded its time limit and was stopped")
                return
            self._update(run_id, stage="reading proof")
            self._collect(run_id, mode, workdir, proc.returncode)
        except Exception:  # noqa: BLE001 - never surface raw errors
            self._finish(run_id, status="failed", stage="done",
                         error="the demo run could not be completed")
        finally:
            with self._lock:
                if self._active == run_id:
                    self._active = None
                    self._proc = None
            if workdir is not None:
                shutil.rmtree(workdir, ignore_errors=True)

    def _drain(self, stream, run_id: str, mode: str) -> None:
        count = 0
        try:
            for raw in iter(lambda: stream.readline(MAX_LINE), b""):
                count += 1
                if count <= MAX_LINES:
                    self._on_line(run_id, mode, raw.decode("utf-8", "replace").rstrip("\n"))
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def _collect(self, run_id: str, mode: str, workdir: Path, code: int) -> None:
        proofs = sorted(p for p in workdir.iterdir()
                        if p.name.endswith("-proof.json") and p.is_file()
                        and not p.is_symlink())
        if len(proofs) != 1:
            msg = ("the run could not start (input or setup error)" if code == 2
                   else "the run ended without a proof")
            self._finish(run_id, status="failed", stage="done", error=msg)
            return
        text = _read_bounded(proofs[0], MAX_PROOF_BYTES)
        proof = json.loads(text) if text is not None else None
        fields = summarize_proof(proof, mode)
        artifacts = {"proof": (json.dumps(proof, indent=2, sort_keys=True) + "\n")
                     .encode("utf-8")}
        patch_text = ""
        if fields["status"] == "verified":
            meta = proof.get("patch") if isinstance(proof.get("patch"), dict) else {}
            name = meta.get("file")
            candidate = workdir / name if isinstance(name, str) \
                and re.fullmatch(r"patch-[A-Za-z0-9-]{1,80}\.patch", name) else None
            body = _read_bounded(candidate, MAX_PATCH_BYTES) if candidate else None
            if body is None or _sha256(body) != meta.get("sha256") or code != 0:
                fields.update(status="failed", error="the verified patch could not be read")
            else:
                patch_text = body
                artifacts["patch"] = body.encode("utf-8")
        self._finish(run_id, artifacts, stage="done", patch=patch_text, **fields)


def _stop_process(proc: subprocess.Popen) -> None:
    """SIGINT the process group (firebreak.patch writes its proof and removes its
    container on Ctrl-C), then SIGKILL if it does not exit."""
    for sig, wait in ((signal.SIGINT, 20), (signal.SIGTERM, 5), (signal.SIGKILL, 5)):
        if proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            proc.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue
