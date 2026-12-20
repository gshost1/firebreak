"""Entry point: ``python3 -m firebreak [--port N] [--import-semgrep REPORT [--offline] [--batch]]``."""

import argparse
import json
import os
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .board import MAX_CONCURRENT, MAX_HISTORY, MAX_PENDING, FINISHED, Board, BoardFull, \
    ValidationError
from .server import DEFAULT_PORT, HOST, serve

RUNS_DIR = Path(__file__).resolve().parent.parent / "runs"   # git-ignored
JOB_DEADLINE_S = 3600        # overall wait for imported jobs before they count as failed
REVIEW_TIMEOUT_S = 1800      # wait for consolidation before giving up
POLL_S = 0.2

LIVE_DISCLOSURE = (
    "LIVE MODE (default for --import-semgrep): each imported finding's text (rule id, "
    "path, line, severity, message) is sent to the Fireworks API, up to "
    f"{MAX_CONCURRENT} at a time, and the completed live reports are sent to Claude "
    "for consolidation. Both are external services and are billed to your keys. "
    "Nothing is scanned and no repository is read. Use --offline for local templates "
    "with no external calls."
)


def _port(value: str) -> int:
    try:
        port = int(value, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("port must be an integer") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


# --------------------------------------------------------------------------- #
# Small wrappers (patched in tests)
# --------------------------------------------------------------------------- #

def _live_key_available() -> bool:
    from . import remediation  # noqa: PLC0415
    return bool(remediation.live_available())


def _review_ready() -> bool:
    try:
        from . import review  # noqa: PLC0415
    except ImportError:
        return False
    return callable(getattr(review, "review_batch", None))


def _claude_available() -> bool:
    """True if the reviewer's ``claude`` executable is on PATH (nothing is run)."""
    from . import review  # noqa: PLC0415
    return bool(review.claude_available())


def review_batch(jobs: list):
    """Consolidate terminal imported jobs (firebreak.review, lazy).

    Returns a ``review.BatchReview`` (Markdown plus structured review status).
    """
    from .review import review_batch_result  # noqa: PLC0415
    return review_batch_result(jobs)


def _cancel_review() -> None:
    """Kill any reviewer process still running (best effort)."""
    try:
        from .review import cancel_running  # noqa: PLC0415
    except ImportError:
        return
    try:
        cancel_running()
    except Exception:  # noqa: BLE001 - cleanup must never raise
        pass


# --------------------------------------------------------------------------- #
# Import, wait, consolidate
# --------------------------------------------------------------------------- #

def import_into_board(board: Board, findings: list, live: bool = False) -> tuple:
    """Queue imported findings; returns (job ids, how many the board refused)."""
    ids, refused = [], 0
    # Submit least severe first so the board (newest first) lists most severe on top.
    for finding in reversed(findings):
        try:
            ids.append(board.submit({**finding, "live": live})["id"])
        except (ValidationError, BoardFull):
            refused += 1
    ids.reverse()  # most severe first, matching the report order
    return ids, refused


def wait_for_jobs(board: Board, ids: list, deadline_s: float = None,
                  stop: threading.Event = None) -> list:
    """Wait until every imported job is terminal; return their final snapshots.

    A job still unfinished at the deadline, or evicted before it was seen
    finished, is returned as failed. Snapshots are cached as soon as a job is
    terminal, so later board activity cannot lose or change them.
    """
    deadline = time.monotonic() + (JOB_DEADLINE_S if deadline_s is None else deadline_s)
    final: dict = {}
    last: dict = {}
    while True:
        for job_id in ids:
            if job_id in final:
                continue
            job = board.get(job_id)
            if job is None:
                gone = dict(last.get(job_id) or {"id": job_id})
                gone.update(status="failed", error="job no longer on the board")
                final[job_id] = gone
            elif job["status"] in FINISHED:
                final[job_id] = job
            else:
                last[job_id] = job
        if len(final) == len(ids):
            break
        if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
            for job_id in ids:
                if job_id not in final:
                    late = dict(last.get(job_id) or {"id": job_id})
                    late.update(status="failed", error="timed out waiting for the job")
                    final[job_id] = late
            break
        time.sleep(POLL_S)
    return [final[i] for i in ids]


def _run_review(jobs: list, timeout_s: float):
    """Call review_batch in a daemon thread so a hang cannot block us forever."""
    box: dict = {}

    def target():
        try:
            box["md"] = review_batch(jobs)
        except BaseException as exc:  # noqa: BLE001 - reported by type only
            box["error"] = type(exc).__name__

    thread = threading.Thread(target=target, name="firebreak-review", daemon=True)
    thread.start()
    try:
        thread.join(timeout_s)
    except BaseException:
        _cancel_review()  # Ctrl-C: do not leave a reviewer running or billing
        raise
    if thread.is_alive():
        _cancel_review()
        return None, "timed out"
    if "error" in box:
        return None, box["error"]
    result = box.get("md")
    md = getattr(result, "markdown", None)
    if not isinstance(md, str) or not md.strip() or not isinstance(getattr(result, "status", None), str):
        return None, "no Markdown returned"
    return result, ""


# Only these job fields are persisted; nothing else (e.g. keys) can leak in.
CHECKPOINT_FIELDS = ("id", "title", "description", "severity", "status", "live", "model",
                     "tokens", "report", "error", "created_at", "updated_at", "elapsed_ms")


def _runs_dir(runs_dir) -> Path:
    if runs_dir is None:
        runs_dir = os.environ.get("FIREBREAK_RUNS_DIR") or RUNS_DIR
    runs_dir = Path(runs_dir)
    runs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    return runs_dir


def _write_new(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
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


def save_checkpoint(jobs: list, runs_dir: Path = None):
    """Persist terminal *live* (paid) jobs to a new owner-only JSON file.

    Returns the path, or None when there is nothing paid to protect (offline
    jobs are never written). Called before the reviewer runs so an interrupt,
    reviewer timeout or Markdown write error cannot lose billed proposals.
    """
    paid = [{k: job.get(k) for k in CHECKPOINT_FIELDS}
            for job in jobs if isinstance(job, dict) and job.get("live") is True
            and job.get("status") in FINISHED]
    if not paid:
        return None
    runs_dir = _runs_dir(runs_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = runs_dir / f"semgrep-import-{stamp}-{uuid.uuid4().hex[:12]}-jobs.json"
    _write_new(path, json.dumps({"format": "firebreak-jobs-checkpoint/1", "jobs": paid},
                                indent=2, ensure_ascii=False) + "\n")
    return path


def save_markdown(markdown: str, runs_dir: Path = None) -> Path:
    """Write a new owner-only file under runs/ (never overwrites)."""
    runs_dir = _runs_dir(runs_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = runs_dir / f"semgrep-import-{stamp}-{uuid.uuid4().hex[:12]}.md"
    _write_new(path, markdown)
    return path


def _err(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def consolidate(board: Board, ids: list, deadline_s: float = None,
                stop: threading.Event = None, state: dict = None) -> bool:
    """Wait, checkpoint, consolidate imported jobs once, save Markdown.

    True only if every job succeeded, the job checkpoint (live) was written,
    the frontier review covered every live proposal and the Markdown was
    saved. Prints only counts, job positions, labels, paths and sanitized
    error text: never finding contents, reports or secrets. ``state`` (if
    given) receives ``checkpoint`` as soon as it is written.
    """
    state = {} if state is None else state
    jobs = wait_for_jobs(board, ids, deadline_s=deadline_s, stop=stop)
    failed = [(n, j) for n, j in enumerate(jobs, 1) if j.get("status") != "done"]
    print(f"Imported jobs finished: {len(jobs) - len(failed)} done, {len(failed)} failed.",
          flush=True)
    for n, job in failed:
        print(f"  failed: imported job {n} of {len(jobs)} "
              f"[{job.get('severity', '?')}]: {job.get('error') or 'unknown error'}", flush=True)
    if stop is not None and stop.is_set():
        print("Stopped before imported jobs finished; no consolidated report saved.",
              flush=True)
        return False
    ok = not failed
    try:
        checkpoint = save_checkpoint(jobs)
    except OSError as exc:
        checkpoint, ok = None, False
        _err("firebreak: cannot save job checkpoint: "
             f"{exc.strerror or type(exc).__name__}; continuing without it")
    if checkpoint is not None:
        state["checkpoint"] = checkpoint
        print(f"Live job proposals checkpointed to {checkpoint}", flush=True)
    result, error = _run_review(jobs, REVIEW_TIMEOUT_S)
    hint = f"; live proposals are preserved in {checkpoint}" if checkpoint else ""
    if result is None:
        _err(f"firebreak: consolidation failed ({error}); no consolidated report saved{hint}.")
        return False
    if result.status in ("partial", "unavailable"):
        ok = False
        unreviewed = ", ".join(result.unreviewed) or "none"
        _err(f"firebreak: frontier review {result.status.upper()}: "
             f"{len(result.reviewed)} of {result.eligible} live proposals reviewed; "
             f"UNREVIEWED: {unreviewed}. See the report for the reason.")
    elif result.status == "completed":
        print(f"Frontier review completed for {result.eligible} live proposal(s) "
              "(advisory only, not validation).", flush=True)
    try:
        path = save_markdown(result.markdown)
    except OSError as exc:
        _err(f"firebreak: cannot save consolidated report: "
             f"{exc.strerror or type(exc).__name__}{hint}")
        return False
    print(f"Consolidated report saved to {path}", flush=True)
    return ok


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="firebreak",
        description="Local Firebreak board (binds to 127.0.0.1 only).",
        epilog=LIVE_DISCLOSURE,
    )
    parser.add_argument("--port", type=_port, default=DEFAULT_PORT,
                        help=f"port to listen on (default {DEFAULT_PORT})")
    parser.add_argument("--import-semgrep", metavar="REPORT",
                        help="queue remediation jobs from an existing Semgrep JSON or SARIF "
                             "report file (only parsed, never acted on). LIVE BY DEFAULT: "
                             "sends findings to Fireworks and Claude (external, billed)")
    parser.add_argument("--offline", action="store_true",
                        help="with --import-semgrep: local templates only, no external calls")
    parser.add_argument("--batch", action="store_true",
                        help="with --import-semgrep: no board; process the report, save the "
                             "consolidated Markdown and exit (nonzero if any job failed)")
    args = parser.parse_args(argv)

    if args.import_semgrep is None:
        if args.offline or args.batch:
            parser.error("--offline and --batch require --import-semgrep")
        try:
            serve(port=args.port)  # ordinary launch, unchanged
        except OSError as exc:
            print(f"firebreak: cannot listen on {HOST}:{args.port}: {exc.strerror or exc}",
                  file=sys.stderr)
            return 1
        return 0

    live = not args.offline
    from . import semgrep_import  # noqa: PLC0415
    try:
        result = semgrep_import.load_report(args.import_semgrep,
                                            limit=min(MAX_PENDING, MAX_HISTORY))
    except semgrep_import.ImportFailed as exc:
        print(f"firebreak: cannot import Semgrep report: {exc}", file=sys.stderr)
        return 2

    if live:  # fail fast, before anything is billed; never fall back to offline
        if not _live_key_available():
            print("firebreak: live import needs a Fireworks API key "
                  "(~/.config/firebreak/fireworks.key or FIREWORKS_API_KEY); "
                  "rerun with --offline for local templates", file=sys.stderr)
            return 2
        if not _review_ready():
            print("firebreak: live import needs the Claude consolidation module "
                  "(firebreak.review), which is not available", file=sys.stderr)
            return 2
        if not _claude_available():
            print("firebreak: live import needs the `claude` CLI on PATH for the frontier "
                  "review; install it and sign in (check with `claude --version`), or rerun "
                  "with --offline", file=sys.stderr)
            return 2

    for line in semgrep_import.summary_lines(result, live=live):
        print(line, flush=True)
    if not result.findings:
        print("Nothing to process.", flush=True)
        if args.batch:
            return 0
    if live:
        print(LIVE_DISCLOSURE, flush=True)

    board = Board()
    ids: list = []
    refused = 0

    def start_jobs():
        nonlocal ids, refused
        ids, refused = import_into_board(board, result.findings, live=live)
        if refused:
            print(f"warning: board refused {refused} imported finding(s)", flush=True)

    if args.batch:
        state: dict = {}
        try:
            start_jobs()
            ok = consolidate(board, ids, state=state) if ids else False
        except KeyboardInterrupt:
            _cancel_review()
            kept = state.get("checkpoint")
            print("Interrupted; no consolidated report saved"
                  + (f"; live proposals are preserved in {kept}." if kept else "."),
                  file=sys.stderr)
            return 130
        finally:
            board.shutdown()
        return 0 if ok and not refused else 1

    stop = threading.Event()
    done = threading.Event()

    def watcher():
        try:
            consolidate(board, ids, stop=stop)
        finally:
            done.set()

    def on_ready(_httpd):  # runs only after the board is bound
        start_jobs()
        if ids:
            threading.Thread(target=watcher, name="firebreak-consolidate",
                             daemon=True).start()
        else:
            done.set()

    try:
        serve(port=args.port, board=board, on_ready=on_ready)
    except OSError as exc:
        print(f"firebreak: cannot listen on {HOST}:{args.port}: {exc.strerror or exc}",
              file=sys.stderr)
        board.shutdown()
        return 1
    finally:
        stop.set()
    if result.findings and ids and not done.wait(2):
        _cancel_review()
        print("Board stopped before imported jobs were consolidated; "
              "no consolidated report saved.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
