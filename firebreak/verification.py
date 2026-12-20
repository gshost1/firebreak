"""Run ordinary unittest regression suites inside a locked-down local Docker container.

Scope: functional regression tests for small Python fixtures (does a proposed fix
turn a failing assertion into a passing one?). This module never scans, exploits or
runs user-supplied commands: the only thing executed is a fixed runner that loads the
explicitly given unittest files by path.

Public API:
    run_suite(sources, tests) -> {test_id: "pass" | "fail" | "error" | "skip"}
    verified(before, after) -> bool
    validate_path(path) -> path   (raises VerificationError)

Every run materialises a fresh temporary tree from the given relative-path -> text maps,
mounts it read-only into ``python:3.12-slim`` (never pulled, no network, no capabilities,
no-new-privileges, nobody user, read-only root FS, bounded CPU/memory/pids/output/time)
and removes both the container and the tree afterwards. There is no host fallback:
if Docker or the image is unavailable, ``run_suite`` raises ``VerificationError``.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

IMAGE = "python:3.12-slim"
TIMEOUT_SECONDS = 60
MAX_FILES = 200
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_PATH_DEPTH = 8
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_STDERR_BYTES = 16 * 1024
STATUSES = frozenset({"pass", "fail", "error", "skip"})
RESULT_PREFIX = "FIREBREAK-RESULT "

_COMPONENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
# Environment the *docker CLI* needs to reach the daemon. Nothing is forwarded into
# the container: `docker run` only sets variables passed with -e/--env, and we pass none.
_CLI_ENV_KEYS = (
    "PATH", "HOME", "XDG_RUNTIME_DIR", "DOCKER_HOST", "DOCKER_CONTEXT",
    "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY",
)


class VerificationError(RuntimeError):
    """The suite could not be run or its outcome cannot be trusted."""


# Fixed runner executed as `python -I -B -c RUNNER <nonce> <test paths...>` inside the
# container. It hides the real stdout from test code (fd 1/2 -> /dev/null), loads each
# selected test file by path, and reports exactly one JSON line on a private dup of fd 1.
RUNNER = r'''
import importlib.util, json, os, sys, unittest
nonce = sys.argv[1]
files = sys.argv[2:]
out = os.fdopen(os.dup(1), "w", encoding="utf-8")
null = os.open(os.devnull, os.O_WRONLY)
os.dup2(null, 1)
os.dup2(null, 2)
sys.stdout = sys.stderr = open(os.devnull, "w")
PREFIX = "FIREBREAK-RESULT "

def emit(obj, code):
    obj["nonce"] = nonce
    out.write(PREFIX + json.dumps(obj, sort_keys=True) + "\n")
    out.flush()
    os._exit(code)

def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item

RANK = {"pass": 0, "skip": 1, "fail": 2, "error": 3}
try:
    os.chdir("/work")
    sys.path.insert(0, "/work")
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for rel in files:
        name = rel[:-3].replace("/", ".")
        spec = importlib.util.spec_from_file_location(name, "/work/" + rel)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        suite.addTests(loader.loadTestsFromModule(module))
    if loader.errors:
        emit({"ok": False, "error": "load: " + loader.errors[0][-2000:]}, 3)
    tests = list(flatten(suite))
    ids = [t.id() for t in tests]
    for t in tests:
        if type(t).__name__ == "_FailedTest" or type(t).__module__.startswith("unittest"):
            emit({"ok": False, "error": "load: unexpected loader placeholder " + t.id()}, 3)
except BaseException as exc:
    emit({"ok": False, "error": "load: %s: %s" % (type(exc).__name__, str(exc)[:2000])}, 3)

expected = set(ids)

class Result(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.status = {}
        self.extra = []
        self.starts = {}

    def startTest(self, test):
        super().startTest(test)
        self.starts[test.id()] = self.starts.get(test.id(), 0) + 1

    def mark(self, test, value):
        tid = test.id()
        if tid not in expected:
            self.extra.append(tid)
            return
        cur = self.status.get(tid)
        if cur is None or RANK[value] > RANK[cur]:
            self.status[tid] = value

    def addSuccess(self, test):
        super().addSuccess(test); self.mark(test, "pass")
    def addFailure(self, test, err):
        super().addFailure(test, err); self.mark(test, "fail")
    def addError(self, test, err):
        super().addError(test, err); self.mark(test, "error")
    def addSkip(self, test, reason):
        super().addSkip(test, reason); self.mark(test, "skip")
    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err); self.mark(test, "error")
    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test); self.mark(test, "error")
    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self.mark(test, "fail" if issubclass(err[0], test.failureException) else "error")

try:
    result = Result()
    suite.run(result)
except BaseException as exc:
    emit({"ok": False, "error": "run: %s: %s" % (type(exc).__name__, str(exc)[:2000])}, 4)
emit({"ok": True, "ids": ids, "results": result.status, "extra": result.extra,
      "starts": result.starts}, 0)
'''


# ---------------------------------------------------------------- input validation

def validate_path(path: object) -> str:
    """Check one relative ``.py`` path's components and depth (shared with patch.py)."""
    if not isinstance(path, str) or not path:
        raise VerificationError(f"path must be a non-empty string: {path!r}")
    if "\x00" in path or "\\" in path or path.startswith("/") or path != path.strip():
        raise VerificationError(f"invalid path: {path!r}")
    parts = path.split("/")
    if len(parts) > MAX_PATH_DEPTH:
        raise VerificationError(f"path too deep: {path!r}")
    if not parts[-1].endswith(".py"):
        raise VerificationError(f"only .py files are allowed: {path!r}")
    for part in parts[:-1] + [parts[-1][:-3]]:
        if not _COMPONENT.match(part):
            raise VerificationError(f"invalid path component {part!r} in {path!r}")
    return path


_validate_path = validate_path


def _validate_maps(sources: object, tests: object) -> tuple[dict[str, str], list[str]]:
    if not isinstance(sources, dict) or not isinstance(tests, dict):
        raise VerificationError("sources and tests must be dicts of path -> text")
    tree: dict[str, str] = {}
    seen_folded: dict[str, str] = {}
    total = 0
    for kind, mapping in (("source", sources), ("test", tests)):
        for path, text in mapping.items():
            _validate_path(path)
            is_test_dir = path.startswith("tests/")
            if kind == "test" and not is_test_dir:
                raise VerificationError(f"test files must live under tests/: {path!r}")
            if kind == "source" and is_test_dir:
                raise VerificationError(f"source files must not live under tests/: {path!r}")
            if not isinstance(text, str):
                raise VerificationError(f"file content must be str: {path!r}")
            try:
                data = text.encode("utf-8")
            except UnicodeEncodeError:
                raise VerificationError(f"file content is not valid UTF-8 text: {path!r}") from None
            if len(data) > MAX_FILE_BYTES:
                raise VerificationError(f"file too large: {path!r}")
            total += len(data)
            folded = path.casefold()
            if path in tree or folded in seen_folded:
                raise VerificationError(f"path collision: {path!r}")
            seen_folded[folded] = path
            tree[path] = text
    # A file path that is also used as a directory prefix (e.g. a.py and a.py/x.py) is
    # impossible because components never end in .py, but stay explicit about it.
    dirs = {"/".join(p.split("/")[:i]) for p in tree for i in range(1, p.count("/") + 1)}
    if dirs & set(tree):
        raise VerificationError("path is used both as a file and a directory")
    if len(tree) > MAX_FILES:
        raise VerificationError("too many files")
    if total > MAX_TOTAL_BYTES:
        raise VerificationError("files too large in total")
    selected = sorted(p for p in tests if p.rsplit("/", 1)[-1].startswith("test"))
    if not selected:
        raise VerificationError("no test files selected (expected tests/test*.py)")
    return tree, selected


def _materialize(tree: dict[str, str]) -> str:
    """Write the tree into a fresh temp dir readable by the container's nobody user."""
    root = tempfile.mkdtemp(prefix="firebreak-verify-")
    try:
        os.chmod(root, 0o755)
        base = Path(root)
        for rel, text in tree.items():
            target = base / rel
            for parent in reversed(target.relative_to(base).parents):
                d = base / parent
                if not d.exists():
                    d.mkdir(mode=0o755)
                    os.chmod(d, 0o755)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)
            os.chmod(target, 0o644)
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return root


# ---------------------------------------------------------------- docker execution

def _docker_binary() -> str:
    docker = shutil.which("docker")
    if not docker:
        raise VerificationError("docker CLI not found; refusing to run tests on the host")
    return docker


def _cli_env() -> dict[str, str]:
    return {k: os.environ[k] for k in _CLI_ENV_KEYS if k in os.environ}


def _docker_command(docker: str, name: str, tree_dir: str, nonce: str,
                    selected: list[str]) -> list[str]:
    return [
        docker, "run", "--rm", "--name", name,
        "--pull=never",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--read-only",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
        "--mount", f"type=bind,source={tree_dir},target=/work,readonly",
        "--workdir=/work",
        "--ipc=none",
        "--memory=256m", "--memory-swap=256m",
        "--cpus=1",
        "--pids-limit=64",
        "--ulimit=nofile=256:256",
        "--ulimit=core=0",
        "--hostname=sandbox",
        "--entrypoint=/usr/local/bin/python",
        IMAGE,
        "-I", "-B", "-c", RUNNER, nonce, *selected,
    ]


def _drain(stream, limit: int, sink: list, overflow: threading.Event, on_overflow) -> None:
    kept = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        if kept <= limit:
            piece = chunk[: limit + 1 - kept]
            sink.append(piece)
            kept += len(piece)
            if kept > limit and not overflow.is_set():
                overflow.set()
                on_overflow()


def _run_container(cmd: list[str], name: str, docker: str,
                   timeout: float) -> tuple[int | None, bytes, bytes, bool, bool]:
    """Run the container; return (returncode, stdout, stderr, timed_out, overflowed)."""
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=_cli_env(), bufsize=0, close_fds=True,
    )
    out: list[bytes] = []
    err: list[bytes] = []
    overflow = threading.Event()
    err_overflow = threading.Event()
    readers = [
        threading.Thread(target=_drain, args=(proc.stdout, MAX_OUTPUT_BYTES, out, overflow, proc.kill), daemon=True),
        threading.Thread(target=_drain, args=(proc.stderr, MAX_STDERR_BYTES, err, err_overflow, lambda: None), daemon=True),
    ]
    for t in readers:
        t.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        proc.wait()
    finally:
        _remove_container(docker, name)
        for t in readers:
            t.join(timeout=10)
        for stream in (proc.stdout, proc.stderr):
            stream.close()
    return proc.returncode, b"".join(out), b"".join(err), timed_out, overflow.is_set()


def _remove_container(docker: str, name: str) -> None:
    try:
        subprocess.run([docker, "rm", "-f", name], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       env=_cli_env(), timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


# ---------------------------------------------------------------- output parsing

def _parse_output(stdout: bytes, nonce: str) -> dict[str, str]:
    try:
        text = stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise VerificationError("runner output is not UTF-8") from None
    lines = text.splitlines()
    if len(lines) != 1 or not text.endswith("\n"):
        raise VerificationError(f"runner must print exactly one result line, got {len(lines)}")
    line = lines[0]
    if not line.startswith(RESULT_PREFIX):
        raise VerificationError("runner output has no result marker")
    try:
        payload = json.loads(line[len(RESULT_PREFIX):])
    except ValueError:
        raise VerificationError("runner output is not valid JSON") from None
    if not isinstance(payload, dict) or payload.get("nonce") != nonce:
        raise VerificationError("runner output nonce mismatch")
    if payload.get("ok") is not True:
        msg = payload.get("error")
        raise VerificationError(f"suite did not run: {str(msg)[:2000] if msg else 'unknown error'}")
    ids, results = payload.get("ids"), payload.get("results")
    extra, starts = payload.get("extra"), payload.get("starts")
    if not (isinstance(ids, list) and isinstance(results, dict)
            and isinstance(extra, list) and isinstance(starts, dict)):
        raise VerificationError("runner output is malformed")
    if not ids:
        raise VerificationError("no tests were collected")
    if not all(isinstance(i, str) and i for i in ids):
        raise VerificationError("runner output has invalid test ids")
    if len(set(ids)) != len(ids):
        raise VerificationError("duplicate test ids")
    if extra:
        raise VerificationError(f"fixture-level errors outside tests: {extra[:5]!r}")
    if set(results) != set(ids):
        raise VerificationError("some collected tests did not report a result (early exit?)")
    if any(v not in STATUSES for v in results.values()):
        raise VerificationError("runner output has invalid statuses")
    if any(starts.get(i) != 1 for i in ids) or set(starts) != set(ids):
        raise VerificationError("a test id was run more than once or not at all")
    return {i: results[i] for i in ids}


# ---------------------------------------------------------------- public API

def run_suite(sources: dict[str, str], tests: dict[str, str],
              *, timeout: float = TIMEOUT_SECONDS) -> dict[str, str]:
    """Run the given unittest files against the given sources; map test id -> status.

    Raises VerificationError whenever the run cannot be trusted (invalid input, Docker
    or image unavailable, load failure, crash, timeout, early exit, malformed/oversized
    output, empty or duplicate test ids, errors outside individual tests).
    """
    tree, selected = _validate_maps(sources, tests)
    docker = _docker_binary()
    nonce = secrets.token_hex(16)
    name = "firebreak-verify-" + secrets.token_hex(8)
    tree_dir = _materialize(tree)
    try:
        cmd = _docker_command(docker, name, tree_dir, nonce, selected)
        code, stdout, stderr, timed_out, overflowed = _run_container(cmd, name, docker, timeout)
    finally:
        shutil.rmtree(tree_dir, ignore_errors=True)
    if timed_out:
        raise VerificationError(f"suite timed out after {timeout}s")
    if overflowed:
        raise VerificationError("runner output exceeded limit")
    if code != 0:
        # Prefer the runner's own explanation (load failure etc.) when it is well formed.
        try:
            _parse_output(stdout, nonce)
        except VerificationError as exc:
            if "suite did not run" in str(exc):
                raise
        detail = stderr.decode("utf-8", "replace").strip()[-500:]
        raise VerificationError(f"container exited with status {code}: {detail}")
    return _parse_output(stdout, nonce)


def _valid_results(results: object) -> bool:
    return (isinstance(results, dict) and bool(results)
            and all(isinstance(k, str) and k for k in results)
            and all(isinstance(v, str) and v in STATUSES for v in results.values()))


def verified(before: dict, after: dict) -> bool:
    """True only if the same non-empty set of tests went from failing to all passing.

    The baseline must contain at least one assertion failure and no errors or skips;
    the after-run must pass every test.
    """
    if not (_valid_results(before) and _valid_results(after)):
        return False
    if set(before) != set(after):
        return False
    base = list(before.values())
    if "error" in base or "skip" in base or "fail" not in base:
        return False
    return all(v == "pass" for v in after.values())
