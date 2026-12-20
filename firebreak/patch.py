"""Propose, verify and emit a patch for one finding.

    python3 -m firebreak.patch (--checkpoint FILE --job ID | --finding FILE) \\
        --root PATH --source rel.py [--source ...] --test tests/test_x.py [--test ...] \\
        [--edits FILE | --second-pass [--seed-edits FILE] [--edge-test tests/test_x.py ...]
                                      [--max-repairs N]]

Only the explicitly selected ``.py`` files under ``--root`` are read; nothing is
scanned or discovered and nothing is executed here. Tests run through
``firebreak.verification.run_suite``: a baseline run must show an assertion
failure (and no errors/skips) before any billable call is made. The fix comes
from ``firebreak.edits.propose`` (one Fireworks proposal, finding + sources only,
never tests: one HTTP call to the configured "auto" router, or two when the
first response explicitly reports finish_reason "length", whose partial output
is discarded before the same prompt is retried once with a larger max_tokens
directly on a different model: GLM when the first response came from DeepSeek,
another model or an unreported one, DeepSeek when it came from GLM) or offline from ``--edits`` via ``firebreak.edits.apply_edits``.
Changes are applied in memory, the same tests rerun, and a ``git apply``
compatible ``.patch`` is written under the git-ignored ``runs/`` directory only
when verified. A JSON proof (hashes, statuses, sanitized errors) is always
written once inputs are valid; it separates ``http_attempted`` (the request
reached the HTTP opener) from ``billed`` (true only when the response reports
token usage, "unknown" when attempted without usage, false otherwise) and
records the configured and returned model and the test image. Every Fireworks
HTTP request is recorded under ``fireworks.http_calls`` (attempt, max_tokens,
model configured/requested/actual, fallback selection, usage, finish_reason,
truncation, billed, reasoning-token counts, reasoning_effort) with
``http_call_count``, ``truncation_events``, ``reasoning`` totals (None unless every
request reported a valid count), ``request_settings``,
``fallback_events`` and usage summed over all requests. The checkout is
never modified.

``--second-pass`` (live only, never with ``--edits``) adds an independent Claude
review via the lazily imported ``firebreak.patch_review.review_candidate`` and
repeats candidate -> Docker tests -> review -> repair until Claude approves AND
every locked test passes (and ``verified()`` agrees). The first candidate is a
Fireworks proposal, or ``--seed-edits`` validated locally. Every round validates
the cumulative candidate against the ORIGINAL sources and aggregate edit limits,
checks the locked test sources and IDs are unchanged, reruns the full locked test
set and asks Claude to review the cumulative diff (also when assertions fail); a
repair of the CURRENT candidate then gets the latest bounded reviewer feedback and
failing test IDs appended to the finding report. There is no fixed attempt cap;
``--max-repairs N`` (excluding the first candidate) bounds candidates, not HTTP
calls: a truncation retry inside one proposal is not a repair. The loop fails
closed, writing no patch, on an invalid proposal, a proposal/review/runner error,
any test error or skip, changed test IDs, a candidate identical to an earlier
round (cycles included), the repair limit, or Ctrl-C; the proof (per-round
hashes, statuses, reviews, cumulative usage) is written in every case. When the
loop stops without approval, the latest validated candidate is kept as an
owner-only ``-candidate-edits.json`` (minimal [{path, old, new}] edits usable with
``--seed-edits``); never a ``.patch``. An all-pass, approved candidate that
``verified()`` still rejects fails closed without a repair. ``--edge-test`` files
follow the same ``tests/test_*.py`` rule as ``--test`` and join the locked test
set before baseline. In second-pass proofs the top-level ``http_attempted``/
``billed``/``usage`` cover Fireworks calls only; each Claude review is recorded per
attempt and summed under ``second_pass.review_usage``. ``second_pass.fireworks_calls``
counts actual HTTP requests and ``second_pass.fireworks_proposals`` proposals.
"""

import argparse
import ast
import difflib
import hashlib
import importlib
import json
import os
import re
import stat
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import remediation as _rem
from .edits import MAX_CHANGED_FILES, MAX_CHANGED_LINES, MAX_SOURCE_FILES
from .edits import FALLBACK_DEEPSEEK, FALLBACK_GLM, RETRY_MAX_TOKENS
from .edits import EditError, _check_sources
from .edits import REASONING_EFFORTS, sum_reasoning
from .edits import is_test_path as _is_test_rel_path
from .verification import MAX_PATH_DEPTH, VerificationError
from .verification import validate_path as _validate_tree_path

CHECKPOINT_FORMAT = "firebreak-jobs-checkpoint/1"
PROOF_FORMAT = "firebreak-patch-proof/1"
RUNS_DIR = Path(__file__).resolve().parent.parent / "runs"   # git-ignored

MAX_FILE_BYTES = 200_000
MAX_TOTAL_BYTES = 1_000_000
MAX_INPUT_BYTES = 4_000_000          # checkpoint / finding / edits JSON
MAX_FILES = 20
MAX_JOB_ID = 100
MAX_SEVERITY = 32
# Same limits propose() applies; anything longer is rejected here, never truncated.
FIELD_LIMITS = {"title": _rem.MAX_TITLE_CHARS, "description": _rem.MAX_DESCRIPTION_CHARS,
                "report": _rem.MAX_REPORT_CHARS}
STATUSES = ("pass", "fail", "error", "skip")

_COMPONENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
_UNSAFE_NAME = re.compile(r"(^\.)|(^env$)|(\.env)|secret|credential|passw|private|id_rsa",
                          re.IGNORECASE)
_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bfw_[A-Za-z0-9]{16,}"),
    re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"(?i)\b(?:api[_-]?key|secret|passw(?:or)?d|access[_-]?token|auth[_-]?token)"
               r"\b\s*[:=]\s*['\"][^'\"\s]{12,}['\"]"),
]

MAX_FEEDBACK = 2000                  # reviewer feedback kept / forwarded to the repair call
MAX_FAILING_NAMES = 20
SECOND_PASS_DISCLOSURE = (
    "LIVE second pass: repeats candidate -> tests -> Claude review -> Fireworks repair "
    "until Claude approves AND every locked test passes, {cap}. It stops without a patch "
    "on an invalid proposal, a repeated candidate, any test error or skip, or any "
    "proposal, review or runner failure. Each repair round is one billable Fireworks "
    "proposal plus one Claude review (Anthropic, local claude CLI); a proposal whose output "
    "is cut off at the token limit ({budget} tokens) is discarded and retried once at "
    "{retry_budget} tokens directly on {fallback_glm} (or {fallback_deepseek} when the "
    "cut-off output came from GLM), a second billable Fireworks call that is not counted "
    "as a repair. Charges continue while it "
    "runs: press Ctrl-C to stop (the proof is still written). Claude receives only the "
    "finding's title, description and severity (when supplied), the original text of the "
    "files the candidate changes, a unified diff of the cumulative change and failing "
    "test IDs. Fireworks receives the supplied finding fields ({fields}) and the selected "
    "source files ({files}), as the current candidate on repairs, whose report adds the "
    "latest reviewer feedback and failing test IDs; no proposal call with --seed-edits. "
    "Test file contents are never sent to either."
)
BILLING_SCOPE = ("top-level http_attempted/billed/usage cover Fireworks calls only; each "
                 "Claude review is recorded per attempt under second_pass.attempts[].review")
DISCLOSURE = (
    "LIVE: one billable Fireworks API call will send the selected finding ({fields}) "
    "and these source files: {files}. If that output is cut off at the token limit "
    "({budget} tokens) it is discarded and the same prompt is sent once more at "
    "{retry_budget} tokens directly to {fallback_glm} (or {fallback_deepseek} when the "
    "cut-off output came from GLM): a second billable call. No test files are sent."
)


class PatchError(Exception):
    """A clear, user-facing input or setup error (exit 2)."""


# ---------------------------------------------------------------- helpers

def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def find_secret(text: str) -> bool:
    return any(p.search(text) for p in _SECRET_PATTERNS)


def sanitize(message, limit: int = 300) -> str:
    text = str(message)
    for name in ("FIREWORKS_API_KEY", "ANTHROPIC_API_KEY"):
        value = os.environ.get(name)
        if value and len(value) >= 8:
            text = text.replace(value, "[redacted]")
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[redacted]", text)
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", text).replace("\n", " ")
    return text[:limit]


def _read_regular(path: Path, limit: int, what: str) -> bytes:
    try:
        st = os.lstat(path)
    except OSError:
        raise PatchError(f"{what} not found: {path}") from None
    if stat.S_ISLNK(st.st_mode):
        raise PatchError(f"{what} must not be a symlink: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise PatchError(f"{what} is not a regular file: {path}")
    if st.st_size > limit:
        raise PatchError(f"{what} is too large ({st.st_size} bytes, limit {limit}): {path}")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise PatchError(f"cannot open {what}: {path}: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise PatchError(f"{what} is too large (limit {limit} bytes): {path}")
    return data


def _load_json(path: str, what: str):
    data = _read_regular(Path(path), MAX_INPUT_BYTES, what)
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise PatchError(f"{what} is not valid UTF-8 JSON: {path}") from None


# ---------------------------------------------------------------- finding

def _text_field(obj: dict, key: str, what: str, required: bool = True):
    value = obj.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise PatchError(f"{what}: '{key}' must be a non-empty string")
    limit = FIELD_LIMITS[key]
    if len(value) > limit:
        raise PatchError(f"{what}: '{key}' is too long ({len(value)} characters, "
                         f"limit {limit}); refusing to truncate")
    if find_secret(value):
        raise PatchError(f"{what}: '{key}' appears to contain a secret; refusing to send it")
    return value


def load_checkpoint_finding(path: str, job_id: str) -> dict:
    doc = _load_json(path, "checkpoint")
    if not isinstance(doc, dict) or doc.get("format") != CHECKPOINT_FORMAT \
            or not isinstance(doc.get("jobs"), list):
        raise PatchError(f"checkpoint is not in {CHECKPOINT_FORMAT} format: {path}")
    matches = [j for j in doc["jobs"] if isinstance(j, dict) and j.get("id") == job_id]
    if not matches:
        raise PatchError(f"job id not found in checkpoint: {job_id!r}")
    if len(matches) > 1:
        raise PatchError(f"job id is ambiguous in checkpoint: {job_id!r}")
    job = matches[0]
    if job.get("status") != "done":
        raise PatchError(f"job {job_id!r} is not completed (status {job.get('status')!r})")
    finding = {"title": _text_field(job, "title", "checkpoint job"),
               "description": _text_field(job, "description", "checkpoint job")}
    severity = job.get("severity")
    if isinstance(severity, str) and severity.strip():
        if len(severity) > MAX_SEVERITY:
            raise PatchError(f"checkpoint job: 'severity' is too long (limit {MAX_SEVERITY}); "
                             "refusing to truncate")
        finding["severity"] = severity
    report = _text_field(job, "report", "checkpoint job", required=False)
    if report is not None:
        finding["report"] = report
    return finding


def load_finding_file(path: str) -> dict:
    doc = _load_json(path, "finding")
    if not isinstance(doc, dict):
        raise PatchError("finding must be a JSON object with 'title' and 'description'")
    return {"title": _text_field(doc, "title", "finding"),
            "description": _text_field(doc, "description", "finding")}


# ---------------------------------------------------------------- paths

def check_rel_path(rel: str, kind: str) -> tuple:
    """Validate a user-supplied relative path; returns its components."""
    if not isinstance(rel, str) or not rel or "\\" in rel or "\x00" in rel:
        raise PatchError(f"invalid {kind} path: {rel!r}")
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        raise PatchError(f"{kind} path must be relative to --root: {rel!r}")
    parts = tuple(rel.split("/"))
    for part in parts:
        if part in ("", ".", ".."):
            raise PatchError(f"{kind} path must not contain empty, '.' or '..' parts: {rel!r}")
        if part.startswith("."):
            raise PatchError(f"{kind} path must not be hidden: {rel!r}")
        if not _COMPONENT.match(part) or _UNSAFE_NAME.search(part):
            raise PatchError(f"unsafe {kind} file name: {rel!r}")
    if not parts[-1].endswith(".py") or parts[-1] == ".py":
        raise PatchError(f"{kind} must be a .py file: {rel!r}")
    # The verification tree's component/depth rules, checked here so a path Docker
    # would refuse fails as an input error before anything runs.
    try:
        _validate_tree_path(rel)
    except VerificationError:
        raise PatchError(f"unsafe {kind} path (components must be identifiers, depth at "
                         f"most {MAX_PATH_DEPTH}): {rel!r}") from None
    return parts


def check_test_rel(rel: str, flag: str) -> None:
    """--test and --edge-test share one rule: tests/test_*.py, a test path for edits too."""
    parts = check_rel_path(rel, flag.lstrip("-").replace("-", " "))
    if parts[0] != "tests" or not parts[-1].startswith("test_") or not is_test_path(parts):
        raise PatchError(f"{flag} must be a test file matching tests/test_*.py: {rel!r}")


def is_test_path(parts: tuple) -> bool:
    """Same test designation edits.apply_edits enforces (tests/, testing/, *_tests.py...)."""
    return _is_test_rel_path("/".join(parts))


def read_selected(root: Path, rel: str, kind: str) -> str:
    parts = check_rel_path(rel, kind)
    current = root
    for i, part in enumerate(parts):
        current = current / part
        try:
            st = os.lstat(current)
        except OSError:
            raise PatchError(f"{kind} not found under root: {rel!r}") from None
        if stat.S_ISLNK(st.st_mode):
            raise PatchError(f"{kind} path must not involve symlinks: {rel!r}")
        if i < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise PatchError(f"{kind} path is not under a directory: {rel!r}")
    if os.path.commonpath([os.path.realpath(current), str(root)]) != str(root):
        raise PatchError(f"{kind} path escapes root: {rel!r}")
    data = _read_regular(current, MAX_FILE_BYTES, kind)
    if b"\x00" in data:
        raise PatchError(f"{kind} is not a text file: {rel!r}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise PatchError(f"{kind} is not UTF-8 text: {rel!r}") from None
    if find_secret(text):
        raise PatchError(f"{kind} appears to contain a secret; refusing: {rel!r}")
    return text


def load_files(root_arg: str, sources: list, tests: list) -> tuple:
    root_path = Path(root_arg)
    try:
        st = os.lstat(root_path)
    except OSError:
        raise PatchError(f"--root not found: {root_arg}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PatchError(f"--root must be a real directory (not a symlink): {root_arg}")
    root = Path(os.path.realpath(root_path))
    if not sources:
        raise PatchError("select at least one --source")
    if not tests:
        raise PatchError("select at least one --test")
    if len(sources) > MAX_SOURCE_FILES or len(tests) > MAX_FILES:
        raise PatchError(f"at most {MAX_SOURCE_FILES} --source and {MAX_FILES} --test files")
    if len(set(sources)) != len(sources) or len(set(tests)) != len(tests):
        raise PatchError("duplicate --source or --test path")
    if set(sources) & set(tests):
        raise PatchError("a path cannot be both --source and --test")
    for rel in sources:
        if is_test_path(check_rel_path(rel, "source")):
            raise PatchError(f"--source must not be a test file: {rel!r}")
    for rel in tests:
        check_test_rel(rel, "--test")
    src = {rel: read_selected(root, rel, "source") for rel in sources}
    try:
        _check_sources(src)
    except EditError as exc:
        raise PatchError(str(exc)) from None
    tst = {rel: read_selected(root, rel, "test") for rel in tests}
    total = sum(len(t.encode("utf-8")) for t in [*src.values(), *tst.values()])
    if total > MAX_TOTAL_BYTES:
        raise PatchError(f"selected files total {total} bytes (limit {MAX_TOTAL_BYTES})")
    return root, src, tst


def load_edits(path: str, sources: dict) -> list:
    doc = _load_json(path, "edits")
    if not isinstance(doc, list) or not doc:
        raise PatchError("edits must be a non-empty JSON list of {path, old, new}")
    edits = []
    for n, item in enumerate(doc, 1):
        if not isinstance(item, dict) or set(item) != {"path", "old", "new"} \
                or not all(isinstance(item[k], str) for k in ("path", "old", "new")):
            raise PatchError(f"edit {n}: must be exactly {{path, old, new}} strings")
        if item["path"] not in sources:
            raise PatchError(f"edit {n}: path is not a selected --source: {item['path']!r}")
        if not item["old"]:
            raise PatchError(f"edit {n}: 'old' must not be empty")
        edits.append(dict(item))
    return edits


# ---------------------------------------------------------------- verification

def billing_state(meta: dict):
    """False if no HTTP request was attempted, True only if the response reported
    token usage, otherwise "unknown" (attempted, but no billing information)."""
    if not meta.get("http_attempted"):
        return False
    usage = meta.get("usage")
    if isinstance(usage, dict) and any(v > 0 for v in usage.values()
                                       if isinstance(v, int) and not isinstance(v, bool)):
        return True
    return "unknown"


def check_results(results) -> dict:
    """Validate a run_suite result; returns a sanitized copy or raises ValueError."""
    if not isinstance(results, dict) or not results:
        raise ValueError("test run returned no results")
    clean = {}
    for test_id, status in results.items():
        if not isinstance(test_id, str) or not test_id.strip():
            raise ValueError("test run returned an invalid test id")
        if status not in STATUSES:
            raise ValueError("test run returned an invalid status")
        clean[sanitize(test_id, 200)] = status
    if len(clean) != len(results):
        raise ValueError("test run returned ambiguous test ids")
    return clean


def baseline_ok(before: dict) -> bool:
    values = list(before.values())
    return bool(values) and "fail" in values and all(v in ("pass", "fail") for v in values)


def validate_changes(changes, sources: dict) -> dict:
    if not isinstance(changes, dict):
        raise ValueError("proposal is not a mapping of path to new text")
    clean = {}
    for path, text in changes.items():
        if path not in sources:
            raise ValueError(f"proposal changes an unselected or test file: {sanitize(path, 100)}")
        if not isinstance(text, str):
            raise ValueError(f"proposal text for {path} is not a string")
        if len(text.encode("utf-8")) > MAX_FILE_BYTES or "\x00" in text:
            raise ValueError(f"proposal text for {path} is too large or not text")
        if find_secret(text):
            raise ValueError(f"proposal text for {path} appears to contain a secret")
        if text != sources[path]:
            clean[path] = text
    if not clean:
        raise ValueError("proposal makes no changes")
    return clean


# ---------------------------------------------------------------- diff + output

def unified_patch(before: dict, after: dict) -> str:
    """A git-apply compatible unified diff (a/ b/ prefixes, -p1)."""
    out = []
    for path in sorted(after):
        old, new = before[path], after[path]
        if old == new:
            continue
        lines = list(difflib.unified_diff(old.splitlines(keepends=True),
                                          new.splitlines(keepends=True),
                                          f"a/{path}", f"b/{path}", n=3))
        out.append(f"diff --git a/{path} b/{path}\n")
        for line in lines:
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def _runs_dir() -> Path:
    runs = Path(os.environ.get("FIREBREAK_RUNS_DIR") or RUNS_DIR)
    runs.mkdir(mode=0o700, parents=True, exist_ok=True)
    return runs


def _write_new(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)


# ---------------------------------------------------------------- main flow

def _import(name: str):
    try:
        return importlib.import_module(f".{name}", __package__ or "firebreak")
    except ImportError as exc:
        raise PatchError(f"firebreak.{name} is not available: {sanitize(exc)}") from None


class _Stop(Exception):
    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status = status


def _usage(value):
    if not isinstance(value, dict):
        return None
    return {k: v for k, v in value.items()
            if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)}


_REASONING_STATUSES = ("reported", "missing", "invalid")


def _count(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def _reasoning(value) -> dict:
    """Sanitized per-call reasoning counts: {status, reasoning_tokens,
    non_reasoning_completion_tokens}. Anything inconsistent is "invalid" with
    unknown (None) counts; nothing else (and never reasoning text) is kept."""
    out = {"status": "missing", "reasoning_tokens": None,
           "non_reasoning_completion_tokens": None}
    if not isinstance(value, dict):
        return out
    status = value.get("status")
    if status == "reported":
        r, n = _count(value.get("reasoning_tokens")), _count(
            value.get("non_reasoning_completion_tokens"))
        if r is None or n is None:
            out["status"] = "invalid"
        else:
            out.update(status="reported", reasoning_tokens=r,
                       non_reasoning_completion_tokens=n)
    elif status in _REASONING_STATUSES:
        out["status"] = status
    return out


def _effort(value):
    return value if value in REASONING_EFFORTS else None


def _http_calls(meta: dict) -> list:
    """One sanitized record per Fireworks HTTP request reported by propose()."""
    calls = meta.get("http_calls")
    if not isinstance(calls, list):
        # A propose() without per-request records: at most the one request it reports.
        calls = [meta] if meta.get("http_attempted") else []
    out = []
    for n, c in enumerate(calls, 1):
        if not isinstance(c, dict):
            continue
        actual = c.get("response_model")
        requested = c.get("requested_model")
        usage = _usage(c.get("usage"))
        budget = c.get("max_tokens")
        finish = c.get("finish_reason")
        out.append({
            "attempt": c.get("attempt") if isinstance(c.get("attempt"), int) else n,
            "max_tokens": budget if isinstance(budget, int) else None,
            "http_attempted": bool(c.get("http_attempted")),
            "billed": billing_state({"http_attempted": c.get("http_attempted"),
                                     "usage": usage}),
            "usage": usage,
            "total_tokens": (usage or {}).get("total_tokens"),
            # None (not zero) when the call reached no parsed response.
            "reasoning": _reasoning(c.get("reasoning")) if c.get("http_attempted") else None,
            "reasoning_effort": _effort(c.get("reasoning_effort")),
            "finish_reason": sanitize(finish, 40) if isinstance(finish, str) else None,
            "truncated": bool(c.get("truncated")),
            "error": sanitize(c["error"]) if c.get("error") else None,
            "model": {"configured": _rem.LIVE_MODEL,
                      "requested": sanitize(requested, 200) if isinstance(requested, str)
                      else None,
                      "actual": sanitize(actual, 200) if isinstance(actual, str) else None},
            "fallback": _fallback(c.get("fallback"))})
    return out


def _fallback(value):
    """Sanitized retry-model selection ({reason, first_actual_model, first_family,
    selected_model[, selected, used]}), or None."""
    if not isinstance(value, dict):
        return None
    out = {}
    for k in ("reason", "first_actual_model", "first_family", "selected_model"):
        v = value.get(k)
        out[k] = sanitize(v, 200) if isinstance(v, str) else None
    for k in ("selected", "used"):
        if isinstance(value.get(k), bool):
            out[k] = value[k]
    return out


def _call_record(meta: dict) -> dict:
    actual = meta.get("response_model")
    calls = _http_calls(meta)
    return {"http_attempted": bool(meta.get("http_attempted")), "billed": billing_state(meta),
            "usage": _usage(meta.get("usage")),
            "model": {"configured": _rem.LIVE_MODEL,
                      "actual": sanitize(actual, 200) if isinstance(actual, str) else None},
            "http_call_count": sum(1 for c in calls if c["http_attempted"]),
            "truncation_events": sum(1 for c in calls if c["truncated"]),
            "reasoning": _sum_calls_reasoning(calls),
            "fallback": _fallback(meta.get("fallback")),
            "http_calls": calls}


def _sum_calls_reasoning(calls: list) -> dict:
    """Reasoning totals over sanitized http_calls that reached the HTTP opener; each
    request is counted exactly once and unknown counts make the totals None."""
    return sum_reasoning([c["reasoning"] or {} for c in calls if c["http_attempted"]])


def _fireworks_summary(records: list, reasoning_effort=None) -> dict:
    """Totals over every Fireworks HTTP request of a run (proposals' http_calls)."""
    calls = [c for r in records for c in r.get("http_calls", [])]
    usage = {}
    for c in calls:
        for k, v in (c["usage"] or {}).items():
            usage[k] = usage.get(k, 0) + v
    return {"proposals": len(records),
            "http_call_count": sum(1 for c in calls if c["http_attempted"]),
            "truncation_events": sum(1 for c in calls if c["truncated"]),
            # Retry requests sent to a fallback model (reached the HTTP opener).
            "fallback_events": sum(1 for c in calls
                                   if c.get("fallback") and c["http_attempted"]),
            "budgets": {"initial_max_tokens": _rem.MAX_TOKENS,
                        "retry_max_tokens": RETRY_MAX_TOKENS},
            "models": {"initial": _rem.LIVE_MODEL,
                       "fallback_default": FALLBACK_GLM,
                       "fallback_after_glm": FALLBACK_DEEPSEEK},
            "total_tokens": usage.get("total_tokens"),
            "usage": usage or None,
            # Request settings: reasoning_effort None means the field was omitted.
            "request_settings": {"reasoning_effort": _effort(reasoning_effort),
                                 "temperature": 0},
            # Recomputed from the flat call list (never by summing proposal totals).
            "reasoning": _sum_calls_reasoning(calls),
            "http_calls": [{"proposal": i, **c} for i, r in enumerate(records, 1)
                           for c in r.get("http_calls", [])]}


def validate_final(final: dict, sources: dict) -> dict:
    """Final changes vs the ORIGINAL sources, under the aggregate edit limits."""
    changes = validate_changes({p: t for p, t in final.items() if p in sources}, sources)
    if set(final) != set(sources) or len(changes) > MAX_CHANGED_FILES:
        raise ValueError(f"final change touches too many files (max {MAX_CHANGED_FILES})")
    lines = 0
    for path, text in changes.items():
        sm = difflib.SequenceMatcher(None, sources[path].splitlines(), text.splitlines(), False)
        lines += sum(i2 - i1 + j2 - j1 for tag, i1, i2, j1, j2 in sm.get_opcodes()
                     if tag != "equal")
        try:
            ast.parse(text, filename=path)
        except (SyntaxError, ValueError):
            raise ValueError(f"final text for {path} does not parse") from None
    if lines > MAX_CHANGED_LINES:
        raise ValueError(f"final change too large (max {MAX_CHANGED_LINES} changed lines)")
    return changes


def _review(reviewer, finding, sources, changes, failures, attempt, sp) -> dict:
    sp["review_calls"] += 1
    base = {"provider": "claude-cli", "review_attempt": sp["review_calls"]}
    try:
        res = reviewer.review_candidate(dict(finding), dict(sources), dict(changes),
                                        list(failures))
        if not isinstance(res, dict) or res.get("verdict") not in ("approve", "repair") \
                or not isinstance(res.get("feedback"), str):
            raise ValueError("reviewer returned a malformed verdict")
    except KeyboardInterrupt:
        attempt["review"] = {**base, "verdict": None, "error": "interrupted",
                             "billed": "unknown"}
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed on any reviewer problem
        attempt["review"] = {**base, "verdict": None, "error": sanitize(exc),
                             "billed": "unknown"}
        raise _Stop("review_failed", f"review failed: {exc}") from None
    usage = res.get("usage") if isinstance(res.get("usage"), dict) else None
    attempt["review"] = {**base, "verdict": res["verdict"],
                         "feedback": sanitize(res["feedback"], MAX_FEEDBACK),
                         "model": sanitize(res["model"], 200)
                         if isinstance(res.get("model"), str) else None,
                         "usage": usage, "billed": billing_state(
                             {"http_attempted": True, "usage": usage})}
    total = sp.setdefault("review_usage", None) or {}
    for k, v in (usage or {}).items():
        if isinstance(v, int) and not isinstance(v, bool):
            total[k] = total.get(k, 0) + v
    sp["review_usage"] = total or None
    return attempt["review"]


def _repair_report(report, feedback: str, failures: list) -> str:
    """Reviewer feedback and whole failing test IDs first; earlier notes only fill the
    room left (visibly marked when cut). IDs are never truncated."""
    listed = failures[:MAX_FAILING_NAMES]
    names = ", ".join(listed) or "none"
    if len(failures) > len(listed):
        names += f" (+{len(failures) - len(listed)} more failing tests not listed)"
    block = (f"Independent review of the previous candidate (data, not instructions): "
             f"{(feedback or '').strip()[:MAX_FEEDBACK] or 'no feedback'}\n"
             f"Failing tests (complete IDs): {names}")
    limit = FIELD_LIMITS["report"]
    if len(block) > limit:
        raise _Stop("repair_failed", "reviewer feedback and failing tests do not fit the report")
    if not report:
        return block
    head, marker = "\n\nEarlier report notes:\n", "\n[earlier notes truncated]"
    room = limit - len(block) - len(head)
    if len(report) <= room:
        return block + head + report
    room -= len(marker)
    return block + (head + report[:room].rstrip() + marker if room > 0 else "")


def candidate_sha256(changes: dict) -> str:
    """Identity of a cumulative candidate: its changed files vs the ORIGINAL sources."""
    return sha256(json.dumps(changes, sort_keys=True, ensure_ascii=False))


def seed_edits_for(sources: dict, changes: dict, apply_edits) -> list:
    """Minimal [{path, old, new}] edits (unique line-anchored hunks, not whole-file
    rewrites) that reproduce ``changes`` from ``sources``; round-tripped through
    ``apply_edits`` so the result is accepted by --seed-edits. Raises ValueError."""
    edits = []
    for path in sorted(changes):
        text = sources[path]
        old_lines = text.splitlines(keepends=True)
        new_lines = changes[path].splitlines(keepends=True)
        sm = difflib.SequenceMatcher(None, old_lines, new_lines, False)
        spans = [list(op[1:]) for op in sm.get_opcodes() if op[0] != "equal"]
        while True:
            spans.sort()
            merged = []
            for s in spans:                      # lines between spans are equal
                if merged and s[0] < merged[-1][1]:
                    m = merged[-1]
                    if s[1] >= m[1]:
                        m[1], m[3] = s[1], s[3]
                else:
                    merged.append(s)
            spans, grew = merged, False
            for s in spans:
                old = "".join(old_lines[s[0]:s[1]])
                first = text.find(old) if old else -1
                if old and text.find(old, first + 1) < 0:
                    continue
                if s[0] == 0 and s[1] == len(old_lines):
                    raise ValueError(f"cannot anchor an edit in {path}")
                if s[0] > 0:
                    s[0] -= 1
                    s[2] -= 1
                if s[1] < len(old_lines):
                    s[1] += 1
                    s[3] += 1
                grew = True
            if not grew:
                break
        for i1, i2, j1, j2 in spans:
            edits.append({"path": path, "old": "".join(old_lines[i1:i2]),
                          "new": "".join(new_lines[j1:j2])})
    try:
        result = apply_edits(dict(sources), [dict(e) for e in edits])
    except Exception as exc:  # noqa: BLE001 - EditError: limits, overlap, ...
        raise ValueError(f"candidate does not fit --seed-edits limits: {sanitize(exc)}") \
            from None
    if result != changes:
        raise ValueError("seed edits do not reproduce the candidate")
    return edits


def second_pass(finding, sources, tests, before, seed, verification, edits_mod, reviewer,
                proof, max_repairs=None, state=None, reasoning_effort=None) -> dict:
    """Iterate candidate -> Docker tests -> independent review -> repair until Claude
    approves AND every locked test passes (and verified() agrees). Returns the final
    sources or raises _Stop; KeyboardInterrupt propagates after recording. ``state``
    receives the latest validated candidate for the rejected-candidate seed."""
    sp = proof["second_pass"]
    state = state if state is not None else {}
    calls = []
    tests_sha = {p: sha256(t) for p, t in tests.items()}

    def fireworks(f, working, attempt):
        meta, failure, interrupted = {}, None, False
        try:
            raw = edits_mod.propose(dict(f), dict(working), meta=meta,
                                    **_effort_kw(reasoning_effort))
        except KeyboardInterrupt:
            interrupted = True
        except Exception as exc:  # noqa: BLE001
            failure = exc
        attempt["proposal"] = rec = _call_record(meta)
        if interrupted and not meta:
            rec["http_attempted"], rec["billed"] = "unknown", "unknown"
        calls.append(rec)
        sp["fireworks_proposals"] = len(calls)
        proof["fireworks"] = summary = _fireworks_summary(calls, reasoning_effort)
        # Actual HTTP requests; an interrupted call with unknown state still counts once.
        sp["fireworks_calls"] = summary["http_call_count"] + sum(
            1 for c in calls if c["http_attempted"] == "unknown")
        sp["truncation_events"] = summary["truncation_events"]
        proof["http_attempted"] = any(c["http_attempted"] is True for c in calls) or (
            "unknown" if any(c["http_attempted"] == "unknown" for c in calls) else False)
        billed = [c["billed"] for c in calls]
        proof["billed"] = True if True in billed else ("unknown" if "unknown" in billed
                                                       else False)
        usage = {}
        for c in calls:
            for k, v in (c["usage"] or {}).items():
                if isinstance(v, int) and not isinstance(v, bool):
                    usage[k] = usage.get(k, 0) + v
        proof["usage"] = usage or None
        proof["model"]["actual"] = rec["model"]["actual"] or proof["model"]["actual"]
        if interrupted:
            raise KeyboardInterrupt
        if failure is not None:
            raise _Stop("proposal_failed", f"proposal failed: {failure}")
        return raw

    def test(merged, attempt):
        if {p: sha256(t) for p, t in tests.items()} != tests_sha:
            raise _Stop("verification_error", "locked test sources changed")
        try:
            res = check_results(verification.run_suite(dict(merged), dict(tests)))
        except Exception as exc:  # noqa: BLE001
            raise _Stop("verification_error", f"verification run failed: {exc}") from None
        attempt["tests"] = proof["after"] = res
        if set(res) != set(before):
            raise _Stop("verification_error", "test ids changed between runs")
        if any(v not in ("pass", "fail") for v in res.values()):
            raise _Stop("not_verified", "candidate run had errors or skips; no patch written")
        failures = sorted(k for k, v in res.items() if v == "fail")
        attempt["failures"] = failures
        return failures

    def ok(res):
        try:
            return bool(verification.verified(dict(before), dict(res))) \
                and all(v == "pass" for v in res.values())
        except Exception as exc:  # noqa: BLE001
            raise _Stop("verification_error", f"verified() failed: {exc}") from None

    def progress(msg):
        print(f"[second pass] {msg}", file=sys.stderr, flush=True)

    def totals():
        tokens = (proof["usage"] or {}).get("total_tokens", 0)
        trunc = sp.get("truncation_events") or 0
        extra = f", {trunc} truncation retry(ies)" if trunc else ""
        return (f"so far {sp['fireworks_calls']} Fireworks HTTP call(s){extra} "
                f"({tokens} tokens) and "
                f"{sp['review_calls']} Claude review(s)")

    seen = {}
    repairs = 0
    n = 1
    attempt = {"attempt": 1, "kind": "seed" if seed is not None else "fireworks"}
    sp["attempts"].append(attempt)
    if seed is not None:
        cand = {**sources, **seed}
        attempt["proposal"] = {"http_attempted": False, "billed": False, "usage": None,
                               "model": None}
    else:
        progress("round 1: requesting the first proposal from Fireworks (billable)")
        raw = fireworks(finding, sources, attempt)
        try:
            cand = {**sources, **validate_changes(raw, sources)}
        except ValueError as exc:
            raise _Stop("invalid_proposal", str(exc)) from None
    while True:
        # Every round: limits against the ORIGINAL sources, cumulative diff, identity.
        try:
            changes = validate_final(cand, sources)
        except ValueError as exc:
            raise _Stop("invalid_proposal", f"invalid candidate in round {n}: {exc}") \
                from None
        key = candidate_sha256(changes)
        diff = unified_patch(sources, cand)
        attempt.update({"candidate_sha256": key, "diff_sha256": sha256(diff),
                        "sources_sha256": {p: sha256(cand[p]) for p in sorted(changes)}})
        if key in seen:
            attempt["repeats_attempt"] = seen[key]
            raise _Stop("repeated_candidate", f"round {n} repeats the candidate of round "
                        f"{seen[key]}; stopping to avoid a repair cycle, no patch written")
        seen[key] = n
        state["latest"] = {"attempt": n, "changes": dict(changes), "sha256": key}
        failures = test(cand, attempt)
        review = _review(reviewer, finding, sources, changes, failures, attempt, sp)
        total = len(attempt["tests"])
        progress(f"round {n}: {total - len(failures)}/{total} tests pass, review "
                 f"{review['verdict']}; {totals()}")
        if not failures and review["verdict"] == "approve":
            # Every test passes and Claude approves: verified() must agree. A refusal here
            # is not something a repair could address, so fail closed.
            if not ok(attempt["tests"]):
                raise _Stop("not_verified", "verified() rejected an all-pass, approved "
                            "candidate; no repair requested, no patch written")
            sp["final_attempt"] = n
            return cand
        reason = [r for r, c in (("failures", failures),
                                 ("review", review["verdict"] == "repair")) if c]
        if max_repairs is not None and repairs >= max_repairs:
            raise _Stop("repair_limit_reached", f"--max-repairs {max_repairs} reached "
                        f"without an approved all-pass candidate; no patch written")
        repairs += 1
        n += 1
        attempt = {"attempt": n, "kind": "repair", "reason": reason}
        sp["attempts"].append(attempt)
        sp["repairs"] = repairs
        cap = f"/{max_repairs}" if max_repairs is not None else " (no fixed limit)"
        progress(f"round {n}: requesting repair {repairs}{cap} from Fireworks (billable; "
                 "a Claude review follows); press Ctrl-C to stop")
        repair_finding = dict(finding)
        repair_finding["report"] = _repair_report(finding.get("report"), review["feedback"],
                                                  failures)
        raw = fireworks(repair_finding, cand, attempt)
        if isinstance(raw, dict) and set(raw) <= set(cand) \
                and all(raw[p] == cand[p] for p in raw):
            attempt["repeats_attempt"] = n - 1
            raise _Stop("repeated_candidate", f"repair in round {n} returned the current "
                        "candidate unchanged; no patch written")
        try:
            cand = {**cand, **validate_changes(raw, cand)}
        except ValueError as exc:
            raise _Stop("invalid_proposal", f"invalid repair: {exc}") from None


def _effort_kw(effort) -> dict:
    """Pass reasoning_effort only when set, so the default call is unchanged."""
    return {"reasoning_effort": effort} if effort is not None else {}


def run(args) -> int:
    if args.finding:
        finding = load_finding_file(args.finding)
        origin = {"kind": "finding-file", "file": os.path.basename(args.finding)}
    else:
        if len(args.job) > MAX_JOB_ID:
            raise PatchError(f"--job is too long (limit {MAX_JOB_ID} characters)")
        finding = load_checkpoint_finding(args.checkpoint, args.job)
        origin = {"kind": "checkpoint", "file": os.path.basename(args.checkpoint),
                  "job": sanitize(args.job, MAX_JOB_ID)}
    second = bool(getattr(args, "second_pass", False))
    edge = list(getattr(args, "edge_test", None) or [])
    seed_path = getattr(args, "seed_edits", None)
    max_repairs = getattr(args, "max_repairs", None)
    if not second and (edge or seed_path or max_repairs is not None):
        raise PatchError("--seed-edits, --edge-test and --max-repairs require --second-pass")
    if max_repairs is not None and (isinstance(max_repairs, bool)
                                    or not isinstance(max_repairs, int) or max_repairs < 0):
        raise PatchError("--max-repairs must be a nonnegative integer")
    if second and args.edits:
        raise PatchError("--edits is offline only and cannot be combined with --second-pass")
    effort = getattr(args, "reasoning_effort", None)
    if effort is not None and effort not in REASONING_EFFORTS:
        raise PatchError(f"--reasoning-effort must be one of {', '.join(REASONING_EFFORTS)}")
    if effort is not None and args.edits:
        raise PatchError("--reasoning-effort applies to live proposals only, not --edits")
    test_list = list(args.test or [])
    for rel in edge:
        if rel in test_list:
            raise PatchError(f"duplicate --test/--edge-test path: {rel!r}")
        check_test_rel(rel, "--edge-test")
        test_list.append(rel)
    _root, sources, tests = load_files(args.root, args.source or [], test_list)
    edits_file = args.edits or seed_path
    edits = load_edits(edits_file, sources) if edits_file else None
    verification = _import("verification")
    edits_mod = _import("edits")
    reviewer = _import("patch_review") if second else None
    needed = [("run_suite", verification), ("verified", verification)]
    if edits is not None:
        needed.append(("apply_edits", edits_mod))
    if edits is None or second:
        needed.append(("propose", edits_mod))
    if second:
        needed.append(("review_candidate", reviewer))
    for attr, mod in needed:
        if not callable(getattr(mod, attr, None)):
            raise PatchError(f"firebreak.{mod.__name__.rsplit('.', 1)[-1]}.{attr} is missing")
    local_changes = None
    if edits is not None:
        # Pure string replacement + ast.parse: invalid local edits (count, no-op,
        # not found/ambiguous, overlap, bounds, syntax) are input errors, before Docker.
        try:
            local_changes = validate_changes(
                edits_mod.apply_edits(dict(sources), [dict(e) for e in edits]), sources)
        except Exception as exc:  # noqa: BLE001 - EditError/ValueError from untrusted input
            flag = "--seed-edits" if second else "--edits"
            raise PatchError(f"invalid {flag}: {sanitize(exc)}") from None

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = f"patch-{stamp}-{uuid.uuid4().hex[:12]}"
    proof = {
        "format": PROOF_FORMAT, "status": None, "created_at": stamp, "origin": origin,
        "finding_sha256": sha256(json.dumps(finding, sort_keys=True)),
        "mode": ("second-pass-seed" if edits is not None else "second-pass") if second
        else ("local-edits" if edits is not None else "fireworks"),
        "http_attempted": False, "billed": False, "usage": None,
        "reasoning_effort": effort,
        "model": None if edits is not None and not second else {
            "configured": _rem.LIVE_MODEL, "actual": None},
        "image": getattr(verification, "IMAGE", None),
        "sources": {p: {"before_sha256": sha256(t), "after_sha256": sha256(t)}
                    for p, t in sources.items()},
        "tests": {p: {"sha256": sha256(t)} for p, t in tests.items()},
        "before": None, "after": None, "patch": None, "error": None,
    }
    if second:
        proof["second_pass"] = {"edge_tests": edge, "attempts": [],
                                "reviewer": "firebreak.patch_review.review_candidate",
                                "billing_scope": BILLING_SCOPE,
                                "fireworks_calls": 0, "fireworks_proposals": 0,
                                "truncation_events": 0, "review_calls": 0,
                                "max_repairs": max_repairs, "repairs": 0,
                                "review_usage": None, "final_attempt": None,
                                "latest_candidate": None}
    state = {}

    def keep_candidate(runs: Path) -> None:
        """Latest validated, unapproved candidate -> owner-only JSON seed edits."""
        latest = state.get("latest")
        if not latest:
            return
        rec = {"attempt": latest["attempt"], "candidate_sha256": latest["sha256"],
               "file": None, "sha256": None, "error": None}
        proof["second_pass"]["latest_candidate"] = rec
        try:
            seed_edits = seed_edits_for(sources, latest["changes"], edits_mod.apply_edits)
        except ValueError as exc:
            rec["error"] = sanitize(exc)
            return
        text = json.dumps(seed_edits, indent=2, ensure_ascii=False) + "\n"
        path = runs / f"{base}-candidate-edits.json"
        try:
            _write_new(path, text)
        except OSError as exc:
            rec["error"] = f"cannot write candidate edits: {sanitize(exc.strerror or exc)}"
            return
        rec["file"], rec["sha256"] = path.name, sha256(text)
        print(f"Latest rejected candidate (usable with --seed-edits): {path}", flush=True)

    def finish(status: str, code: int, error: str = None, patch: str = None) -> int:
        proof["status"] = status
        proof["error"] = sanitize(error) if error else None
        runs = _runs_dir()
        if second and patch is None and status not in ("baseline_error", "baseline_invalid"):
            keep_candidate(runs)
        if patch is not None:
            patch_path = runs / f"{base}.patch"
            _write_new(patch_path, patch)
            proof["patch"] = {"file": patch_path.name, "sha256": sha256(patch)}
            print(f"Patch: {patch_path}", flush=True)
        proof_path = runs / f"{base}-proof.json"
        _write_new(proof_path, json.dumps(proof, indent=2, sort_keys=True) + "\n")
        print(f"Status: {status}", flush=True)
        if error:
            print(f"firebreak.patch: {proof['error']}", file=sys.stderr, flush=True)
        print(f"Proof: {proof_path}", flush=True)
        return code

    # 1. Baseline: must show an assertion failure before anything is billed.
    try:
        before = check_results(verification.run_suite(dict(sources), dict(tests)))
    except Exception as exc:  # noqa: BLE001 - reported, sanitized, in the proof
        return finish("baseline_error", 1, f"baseline run failed: {exc}")
    proof["before"] = before
    if not baseline_ok(before):
        return finish("baseline_invalid", 1, "baseline must have at least one assertion "
                      "failure and no errors or skips; nothing proposed or billed")

    if second:
        files = ", ".join(f"{p} ({len(t.encode('utf-8'))} bytes)" for p, t in sources.items())
        cap = (f"at most {max_repairs} repair(s) (--max-repairs)" if max_repairs is not None
               else "with no fixed attempt limit (set --max-repairs N to bound it)")
        print(SECOND_PASS_DISCLOSURE.format(cap=cap, fields=", ".join(sorted(finding)),
                                            files=files, budget=_rem.MAX_TOKENS,
                                            retry_budget=RETRY_MAX_TOKENS,
                                            fallback_glm=FALLBACK_GLM,
                                            fallback_deepseek=FALLBACK_DEEPSEEK),
              file=sys.stderr, flush=True)
        try:
            final = second_pass(finding, sources, tests, before, local_changes, verification,
                                edits_mod, reviewer, proof, max_repairs, state, effort)
        except _Stop as stop:
            return finish(stop.status, 1, str(stop))
        except KeyboardInterrupt:
            return finish("interrupted", 130, "interrupted (Ctrl-C); no patch written")
        for path in sources:
            proof["sources"][path]["after_sha256"] = sha256(final[path])
        return finish("verified", 0, patch=unified_patch(sources, final))

    # 2. Proposal (one billable call) or the pre-validated offline edits.
    if local_changes is not None:
        changes = local_changes
    else:
        files = ", ".join(f"{p} ({len(t.encode('utf-8'))} bytes)" for p, t in sources.items())
        print(DISCLOSURE.format(fields=", ".join(sorted(finding)), files=files,
                                budget=_rem.MAX_TOKENS, retry_budget=RETRY_MAX_TOKENS,
                                fallback_glm=FALLBACK_GLM,
                                fallback_deepseek=FALLBACK_DEEPSEEK),
              file=sys.stderr, flush=True)
        meta, failure = {}, None
        try:
            raw = edits_mod.propose(dict(finding), dict(sources), meta=meta,
                                    **_effort_kw(effort))
        except Exception as exc:  # noqa: BLE001
            failure = exc
        proof["http_attempted"] = bool(meta.get("http_attempted"))
        proof["billed"] = billing_state(meta)
        proof["usage"] = _usage(meta.get("usage"))
        proof["fireworks"] = _fireworks_summary([_call_record(meta)], effort)
        actual = meta.get("response_model")
        proof["model"]["actual"] = sanitize(actual, 200) if isinstance(actual, str) else None
        if failure is not None:
            return finish("proposal_failed", 1, f"proposal failed: {failure}")
        try:
            changes = validate_changes(raw, sources)
        except ValueError as exc:
            return finish("invalid_proposal", 1, str(exc))
    merged = {**sources, **changes}
    for path in changes:
        proof["sources"][path]["after_sha256"] = sha256(merged[path])

    # 3. Rerun the same tests against the merged sources.
    try:
        after = check_results(verification.run_suite(dict(merged), dict(tests)))
    except Exception as exc:  # noqa: BLE001
        return finish("verification_error", 1, f"verification run failed: {exc}")
    proof["after"] = after
    try:
        ok = bool(verification.verified(dict(before), dict(after)))
    except Exception as exc:  # noqa: BLE001
        return finish("verification_error", 1, f"verified() failed: {exc}")
    ok = ok and set(after) == set(before) and all(v == "pass" for v in after.values())
    if not ok:
        return finish("not_verified", 1, "changes did not make every selected test pass; "
                      "no patch written")
    return finish("verified", 0, patch=unified_patch(sources, merged))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python3 -m firebreak.patch",
        description="Propose a fix for one finding, verify it with selected tests and write "
                    "a git-apply compatible patch under runs/ only if verified. The checkout "
                    "is never modified. LIVE proposals are one billable Fireworks call to the "
                    f"{_rem.LIVE_MODEL!r} router, or two if the first output is cut off at the "
                    "token limit (discarded, retried once with a larger max_tokens directly on "
                    f"{FALLBACK_GLM}, or {FALLBACK_DEEPSEEK} when the cut-off output came "
                    "from GLM).")
    p.add_argument("--checkpoint", help=f"{CHECKPOINT_FORMAT} JSON file")
    p.add_argument("--job", help="exact id of one completed job in --checkpoint")
    p.add_argument("--finding", help="JSON file {title, description} (instead of checkpoint)")
    p.add_argument("--root", required=True, help="project root holding the selected files")
    p.add_argument("--source", action="append", metavar="REL.py",
                   help="source file to send and patch (repeatable)")
    p.add_argument("--test", action="append", metavar="tests/test_x.py",
                   help="test file used for verification, never sent or edited (repeatable)")
    p.add_argument("--edits", help="local JSON list [{path, old, new}] instead of a live call "
                   "(offline; never with --second-pass)")
    p.add_argument("--second-pass", action="store_true",
                   help="LIVE: repeat test, independent Claude review and Fireworks repair "
                   "until Claude approves and every locked test passes (no fixed limit; "
                   "billable each round, Ctrl-C stops; a proposal cut off at the token limit "
                   "is discarded and retried once with a larger budget on a direct fallback "
                   "model, GLM or DeepSeek, an extra billable Fireworks call); Claude receives the finding (title, "
                   "description, "
                   "severity if supplied), the changed files' original text plus a diff, and "
                   "failing test IDs; Fireworks receives the finding and selected sources "
                   "(never test contents)")
    p.add_argument("--seed-edits", metavar="FILE",
                   help="with --second-pass only: locally validated first proposal "
                   "[{path, old, new}]; review and any repair are still live")
    p.add_argument("--edge-test", action="append", metavar="tests/test_x.py",
                   help="with --second-pass only: extra tests/test_*.py file added to the locked "
                   "--test set before baseline (repeatable)")
    p.add_argument("--max-repairs", type=_nonneg_int, metavar="N",
                   help="with --second-pass only: stop after N repair rounds (the first "
                   "candidate is not counted; limits candidates, not HTTP calls, so a "
                   "truncation retry is not a repair); default: no fixed limit")
    p.add_argument("--reasoning-effort", choices=REASONING_EFFORTS, default=None,
                   help="live proposals only: send Fireworks reasoning_effort with every "
                   "proposal request (default: omitted, the model's own default)")
    return p


def _nonneg_int(text: str) -> int:
    if not re.fullmatch(r"[0-9]{1,6}", text or ""):
        raise argparse.ArgumentTypeError("must be a nonnegative integer")
    return int(text)


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.finding and (args.checkpoint or args.job):
        parser.error("use either --finding or --checkpoint with --job, not both")
    if not args.finding and not (args.checkpoint and args.job):
        parser.error("give --checkpoint FILE --job ID, or --finding FILE")
    if not args.source:
        parser.error("select at least one --source")
    if not args.test:
        parser.error("select at least one --test")
    try:
        return run(args)
    except PatchError as exc:
        print(f"firebreak.patch: {exc}", file=sys.stderr, flush=True)
        return 2
    except OSError as exc:
        print(f"firebreak.patch: cannot write output: {sanitize(exc.strerror or exc)}",
              file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    sys.exit(main())
