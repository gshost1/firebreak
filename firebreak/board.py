"""In-memory job board for remediation reports.

The board only ever passes the user-supplied finding text (title,
description, severity) to ``firebreak.remediation.generate``. It never reads
repositories, runs commands or performs discovery.
"""

from __future__ import annotations

import copy
import re
import threading
import time
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Callable, Optional

SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("queued", "running", "done", "failed")
FINISHED = ("done", "failed")

MAX_CONCURRENT = 4          # jobs generating at once
MAX_PENDING = 32            # queued + running jobs accepted at once
MAX_HISTORY = 100           # jobs kept in memory, oldest finished evicted first
MAX_TITLE = 200
MAX_DESCRIPTION = 8_000  # Match remediation.MAX_DESCRIPTION_CHARS before queueing.
MAX_REPORT = 200_000
MAX_MODEL = 200
ALLOWED_FIELDS = frozenset({"title", "description", "severity", "live"})

Generator = Callable[..., dict]


class ValidationError(ValueError):
    """Client input was rejected; the message is safe to show."""


class BoardFull(RuntimeError):
    """Too many jobs in progress; the message is safe to show."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _has_control_chars(text: str, allow_newlines: bool) -> bool:
    for ch in text:
        code = ord(ch)
        if allow_newlines and ch in "\n\r\t":
            continue
        if code < 32 or code == 127 or 0x80 <= code <= 0x9F:
            return True
        if ch in "\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069":
            return True
    return False


def validate_submission(payload) -> dict:
    """Return a clean ``{title, description, severity, live}`` dict or raise."""
    if not isinstance(payload, dict):
        raise ValidationError("request body must be a JSON object")
    unknown = set(payload) - ALLOWED_FIELDS
    if unknown:
        raise ValidationError("unknown field(s): " + ", ".join(sorted(unknown))[:200])

    title = payload.get("title")
    if not isinstance(title, str):
        raise ValidationError("title must be a string")
    title = title.strip()
    if not title:
        raise ValidationError("title is required")
    if len(title) > MAX_TITLE:
        raise ValidationError(f"title must be at most {MAX_TITLE} characters")
    if _has_control_chars(title, allow_newlines=False):
        raise ValidationError("title contains control characters")

    description = payload.get("description")
    if not isinstance(description, str):
        raise ValidationError("description must be a string")
    description = description.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not description:
        raise ValidationError("description is required")
    if len(description) > MAX_DESCRIPTION:
        raise ValidationError(f"description must be at most {MAX_DESCRIPTION} characters")
    if _has_control_chars(description, allow_newlines=True):
        raise ValidationError("description contains control characters")

    severity = payload.get("severity")
    if not isinstance(severity, str) or severity.strip().lower() not in SEVERITIES:
        raise ValidationError("severity must be one of: " + ", ".join(SEVERITIES))
    severity = severity.strip().lower()

    live = payload.get("live", False)
    if not isinstance(live, bool):
        raise ValidationError("live must be a boolean")

    return {"title": title, "description": description, "severity": severity, "live": live}


def _remediation():
    # Imported lazily so the board (and its tests) work without the module.
    from . import remediation  # noqa: PLC0415
    return remediation


def default_live_available() -> bool:
    try:
        return bool(_remediation().live_available())
    except Exception:  # missing module, missing key, anything: just "not live"
        return False


def default_generate(title: str, description: str, severity: str, live: bool = False) -> dict:
    return _remediation().generate(title, description, severity, live=live)


def _safe_error(exc: BaseException) -> str:
    # Never echo exception text: it may contain keys, URLs or prompt content.
    return f"report generation failed ({type(exc).__name__})"


class Board:
    def __init__(
        self,
        generator: Optional[Generator] = None,
        live_check: Optional[Callable[[], bool]] = None,
        max_concurrent: int = MAX_CONCURRENT,
        max_pending: int = MAX_PENDING,
        max_history: int = MAX_HISTORY,
    ) -> None:
        self._generate = generator or default_generate
        self._live_check = live_check or default_live_available
        self._max_pending = max_pending
        self._max_history = max_history
        self._jobs: "OrderedDict[str, dict]" = OrderedDict()
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=max_concurrent,
                                            thread_name_prefix="firebreak-job")

    # -- queries ---------------------------------------------------------
    def live_available(self) -> bool:
        try:
            return bool(self._live_check())
        except Exception:
            return False

    def snapshot(self) -> dict:
        with self._lock:
            jobs = [copy.deepcopy(j) for j in reversed(self._jobs.values())]
        return {"jobs": jobs, "live_available": self.live_available()}

    def get(self, job_id: str) -> Optional[dict]:
        with self._lock:
            job = self._jobs.get(job_id)
            return copy.deepcopy(job) if job is not None else None

    # -- commands --------------------------------------------------------
    def submit(self, payload) -> dict:
        clean = validate_submission(payload)
        if clean["live"] and not self.live_available():
            raise ValidationError("live mode is not available")
        now = _now()
        job = {
            "id": uuid.uuid4().hex,
            "title": clean["title"],
            "description": clean["description"],
            "severity": clean["severity"],
            "live": clean["live"],
            "status": "queued",
            "created_at": now,
            "updated_at": now,
            "report": "",
            "error": "",
            "model": "",
            "tokens": 0,
            "elapsed_ms": 0,
        }
        with self._lock:
            active = sum(1 for j in self._jobs.values() if j["status"] not in FINISHED)
            if active >= self._max_pending:
                raise BoardFull("too many jobs in progress; try again shortly")
            self._jobs[job["id"]] = job
            self._evict_locked()
            result = copy.deepcopy(job)
        try:
            self._executor.submit(self._run, job["id"])
        except RuntimeError:  # executor shut down
            self._finish(job["id"], error="board is shutting down")
            return self.get(job["id"]) or result
        return result

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    # -- internals -------------------------------------------------------
    def _evict_locked(self) -> None:
        if len(self._jobs) <= self._max_history:
            return
        for job_id in [k for k, j in self._jobs.items() if j["status"] in FINISHED]:
            if len(self._jobs) <= self._max_history:
                break
            del self._jobs[job_id]

    def _run(self, job_id: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job["status"] = "running"
            job["updated_at"] = _now()
            args = (job["title"], job["description"], job["severity"])
            live = job["live"]
        started = time.monotonic()
        try:
            result = self._generate(*args, live=live)
            fields = self._check_result(result)
        except Exception as exc:
            self._finish(job_id, error=_safe_error(exc), started=started)
            return
        self._finish(job_id, started=started, **fields)

    @staticmethod
    def _check_result(result) -> dict:
        if not isinstance(result, dict):
            raise TypeError("generator returned a non-dict")
        report = result.get("report")
        if not isinstance(report, str) or not report.strip():
            raise ValueError("generator returned no report")
        model = result.get("model", "")
        model = model[:MAX_MODEL] if isinstance(model, str) else ""
        tokens = result.get("tokens", 0)
        if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens < 0:
            tokens = 0
        return {"report": report[:MAX_REPORT], "model": model, "tokens": tokens}

    def _finish(self, job_id: str, error: str = "", started: Optional[float] = None,
                report: str = "", model: str = "", tokens: int = 0) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job["status"] = "failed" if error else "done"
            job["error"] = error
            job["report"] = report
            job["model"] = model
            job["tokens"] = tokens
            if started is not None:
                job["elapsed_ms"] = max(0, int((time.monotonic() - started) * 1000))
            job["updated_at"] = _now()


def _one_line(text: str) -> str:
    return " ".join(text.split())


_SUPPLIED_HEADING_RE = re.compile(r"^## Finding as supplied\s*$")
_FENCE_OPEN_RE = re.compile(r"^(`{3,})[^\n]*$")


def _strip_supplied_section(report: str) -> str:
    """Remove a duplicate '## Finding as supplied' fenced block if present."""
    lines = report.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    i = 0
    while i < len(lines):
        if not _SUPPLIED_HEADING_RE.match(lines[i]):
            i += 1
            continue
        j = i + 1
        while j < len(lines) and not lines[j].strip():
            j += 1
        open_match = _FENCE_OPEN_RE.match(lines[j]) if j < len(lines) else None
        if not open_match:
            i += 1
            continue
        fence = open_match.group(1)
        close_re = re.compile(r"^" + re.escape(fence) + r"`*\s*$")
        k = j + 1
        while k < len(lines) and not close_re.match(lines[k]):
            k += 1
        if k >= len(lines):
            i += 1
            continue
        end = k + 1
        while end < len(lines) and not lines[end].strip():
            end += 1
        start = i
        while start > 0 and not lines[start - 1].strip():
            start -= 1
        kept = lines[:start]
        if kept and end < len(lines):
            kept.append("")
        kept.extend(lines[end:])
        return "\n".join(kept)
    return report


def report_markdown(job: dict) -> str:
    """Render a finished job as a standalone Markdown document."""
    body = _strip_supplied_section(job["report"]).rstrip()
    lines = [
        f"# Firebreak remediation: {_one_line(job['title'])}",
        "",
        f"- Severity: {job['severity']}",
        f"- Status: {job['status']}",
        f"- Mode: {'live' if job['live'] else 'offline'}",
        f"- Model: {_one_line(job['model']) or 'n/a'}",
        f"- Tokens: {job['tokens']}",
        f"- Elapsed: {job['elapsed_ms']} ms",
        f"- Created: {job['created_at']}",
        f"- Updated: {job['updated_at']}",
        f"- Job ID: {job['id']}",
        "",
        "## Finding (as submitted)",
        "",
    ]
    lines += ["    " + line if line else "" for line in job["description"].split("\n")]
    lines += ["", "## Remediation", "", body, ""]
    return "\n".join(lines)
