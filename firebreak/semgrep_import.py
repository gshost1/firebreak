"""Import findings from an already-generated Semgrep JSON or SARIF report.

This only parses a file the user supplies. It never runs, installs or
configures Semgrep, never opens the paths or URIs named inside the report,
follows no references (external property files, help URIs, uriBaseIds) and
makes no network calls. Raw code snippets (``extra.lines``, ``region.snippet``)
and rule metadata are deliberately dropped; only rule id, path, line, the
reported severity and the message text are kept.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .board import MAX_DESCRIPTION, MAX_TITLE

MAX_REPORT_BYTES = 20 * 1024 * 1024
MAX_MESSAGE = 4000
MAX_FIELD = 500

_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SEMGREP_SEVERITY = {
    "critical": "critical", "error": "high", "high": "high",
    "warning": "medium", "medium": "medium",
    "info": "low", "inventory": "low", "experiment": "low", "low": "low",
}
_SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "low"}

# Same set board.validate_submission rejects (C0/C1 controls, bidi overrides).
_BAD_CHARS = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x80-\x9f"
    "\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)


class ImportFailed(ValueError):
    """The report could not be read; the message is safe to show."""


@dataclass
class ImportResult:
    fmt: str
    findings: list = field(default_factory=list)   # board submissions, most severe first
    dropped: list = field(default_factory=list)    # (severity, rule, location) over the limit
    counts: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _text(value, limit: int = MAX_FIELD, one_line: bool = True) -> str:
    if not isinstance(value, str):
        return ""
    text = value.replace("\r\n", "\n").replace("\r", "\n")
    text = _BAD_CHARS.sub("", text)
    text = " ".join(text.split()) if one_line else text.replace("\t", "    ").strip()
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def _line(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _reject_constant(name):
    raise ValueError(f"invalid JSON constant {name}")


def _security_severity(props) -> str:
    """GitHub-style numeric ``security-severity`` on a rule, if present."""
    if not isinstance(props, dict):
        return ""
    raw = props.get("security-severity")
    try:
        score = float(raw) if isinstance(raw, (str, int, float)) and not isinstance(raw, bool) else None
    except ValueError:
        score = None
    if score is None or not 0 <= score <= 10:
        return ""
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


# --------------------------------------------------------------------------- #
# Format parsers -> raw entries {rule, path, line, message, severity, reported}
# --------------------------------------------------------------------------- #

def _semgrep(doc: dict, counts: dict, warnings: list) -> list:
    results = doc.get("results")
    errors = doc.get("errors")
    if isinstance(errors, list) and errors:
        warnings.append(f"report lists {len(errors)} Semgrep error(s); "
                        "some files or rules may not have been scanned")
    entries = []
    for item in results:
        counts["results"] += 1
        if not isinstance(item, dict):
            counts["invalid"] += 1
            continue
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        if extra.get("is_ignored") is True:
            counts["suppressed"] += 1
            continue
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        reported = _text(extra.get("severity"), 40)
        entries.append({
            "rule": _text(item.get("check_id")),
            "path": _text(item.get("path")),
            "line": _line(start.get("line")),
            "message": _text(extra.get("message"), MAX_MESSAGE, one_line=False),
            "reported": reported,
            "severity": _SEMGREP_SEVERITY.get(reported.lower(), ""),
        })
    return entries


def _sarif_rules(run: dict) -> dict:
    tool = run.get("tool") if isinstance(run.get("tool"), dict) else {}
    driver = tool.get("driver") if isinstance(tool.get("driver"), dict) else {}
    rules = driver.get("rules") if isinstance(driver.get("rules"), list) else []
    by_id = {}
    for rule in rules[:10_000]:
        if isinstance(rule, dict) and isinstance(rule.get("id"), str):
            by_id.setdefault(rule["id"], rule)
    return by_id


def _sarif_suppressed(result: dict) -> bool:
    supps = result.get("suppressions")
    if not isinstance(supps, list):
        return False
    # SARIF: a suppression with no status, or status "accepted", is in effect.
    return any(isinstance(s, dict) and s.get("status", "accepted") == "accepted" for s in supps)


def _sarif(doc: dict, counts: dict, warnings: list) -> list:
    entries = []
    for run in doc.get("runs"):
        if not isinstance(run, dict):
            warnings.append("skipped a SARIF run that is not an object")
            continue
        invocations = run.get("invocations")
        if isinstance(invocations, list) and any(
                isinstance(i, dict) and i.get("executionSuccessful") is False for i in invocations):
            warnings.append("a SARIF run reports executionSuccessful=false; results may be incomplete")
        rules = _sarif_rules(run)
        results = run.get("results")
        if results is None:
            continue
        if not isinstance(results, list):
            warnings.append("skipped a SARIF run whose results is not a list")
            continue
        for item in results:
            counts["results"] += 1
            if not isinstance(item, dict):
                counts["invalid"] += 1
                continue
            if _sarif_suppressed(item):
                counts["suppressed"] += 1
                continue
            if item.get("baselineState") == "absent":
                counts["suppressed"] += 1
                continue
            rule_id = item.get("ruleId")
            if not isinstance(rule_id, str) and isinstance(item.get("rule"), dict):
                rule_id = item["rule"].get("id")
            rule_id = _text(rule_id)
            rule = rules.get(rule_id, {})
            path, line = "", None
            locs = item.get("locations")
            if isinstance(locs, list) and locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation")
                phys = phys if isinstance(phys, dict) else {}
                art = phys.get("artifactLocation")
                if isinstance(art, dict):
                    path = _text(art.get("uri"))  # kept as text only, never opened
                region = phys.get("region")
                if isinstance(region, dict):
                    line = _line(region.get("startLine"))
            message = item.get("message")
            message = _text(message.get("text"), MAX_MESSAGE, one_line=False) \
                if isinstance(message, dict) else ""
            level = item.get("level")
            if not isinstance(level, str):
                cfg = rule.get("defaultConfiguration")
                level = cfg.get("level") if isinstance(cfg, dict) else None
            level = _text(level, 40) or "warning"  # SARIF default level
            severity = _security_severity(rule.get("properties")) or \
                _SARIF_LEVEL.get(level.lower(), "")
            entries.append({"rule": rule_id, "path": path, "line": line, "message": message,
                            "reported": f"level {level}", "severity": severity})
    return entries


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def _location(entry: dict) -> str:
    path = entry["path"] or "(path not supplied)"
    return f"{path}:{entry['line']}" if entry["line"] else path


def _submission(entry: dict, fmt_label: str) -> dict:
    rule = entry["rule"] or "(rule id not supplied)"
    location = _location(entry)
    title = _text(f"Semgrep {rule} at {location}", MAX_TITLE)
    header = (
        f"Imported from a {fmt_label} report supplied by the user. "
        "Not re-scanned or verified by Firebreak.\n"
        f"Rule: {rule}\n"
        f"Location: {location}\n"
        f"Reported severity: {entry['reported'] or 'not supplied'}\n"
        "Message:\n"
    )
    message = entry["message"] or "(no message text supplied)"
    room = MAX_DESCRIPTION - len(header)
    if len(message) > room:
        message = message[: room - 1].rstrip() + "…"
    return {"title": title, "description": header + message,
            "severity": entry["severity"], "live": False}


def parse_report(data: bytes, limit: int) -> ImportResult:
    """Parse report bytes into at most ``limit`` board submissions (offline by default;
    the CLI decides whether they run live)."""
    if len(data) > MAX_REPORT_BYTES:
        raise ImportFailed(f"report is larger than {MAX_REPORT_BYTES // (1024 * 1024)} MiB")
    if not data.strip():
        raise ImportFailed("report file is empty")
    try:
        doc = json.loads(data.decode("utf-8-sig"), parse_constant=_reject_constant)
    except UnicodeDecodeError:
        raise ImportFailed("report is not UTF-8 text") from None
    except (ValueError, RecursionError):
        raise ImportFailed("report is not valid JSON") from None

    counts = {"results": 0, "imported": 0, "suppressed": 0, "duplicates": 0,
              "invalid": 0, "over_limit": 0}
    warnings: list = []
    if isinstance(doc, dict) and isinstance(doc.get("runs"), list):
        fmt, label, entries = "sarif", "SARIF", _sarif(doc, counts, warnings)
    elif isinstance(doc, dict) and isinstance(doc.get("results"), list):
        fmt, label, entries = "semgrep-json", "Semgrep JSON", _semgrep(doc, counts, warnings)
    else:
        raise ImportFailed("not a Semgrep JSON report (top-level 'results' list) "
                           "or SARIF log (top-level 'runs' list)")

    unique, seen = [], set()
    unknown_severity = 0
    for entry in entries:
        key = (entry["rule"], entry["path"], entry["line"], entry["message"])
        if key in seen:
            counts["duplicates"] += 1
            continue
        seen.add(key)
        if not entry["severity"]:
            unknown_severity += 1
            entry["severity"] = "medium"
        unique.append(entry)
    if unknown_severity:
        warnings.append(f"{unknown_severity} finding(s) had no recognised severity; imported as medium")
    missing = sum(1 for e in unique if not e["rule"] or not e["path"])
    if missing:
        warnings.append(f"{missing} finding(s) lack a rule id or path; imported with placeholders")
    if counts["invalid"]:
        warnings.append(f"skipped {counts['invalid']} result(s) that are not JSON objects")

    unique.sort(key=lambda e: _RANK[e["severity"]])  # stable: report order within a severity
    kept, over = unique[:max(0, limit)], unique[max(0, limit):]
    result = ImportResult(fmt=fmt, counts=counts, warnings=warnings)
    result.findings = [_submission(e, label) for e in kept]
    result.dropped = [(e["severity"], e["rule"] or "(no rule)", _location(e)) for e in over]
    counts["imported"] = len(kept)
    counts["over_limit"] = len(over)
    if over:
        warnings.append(f"{len(over)} finding(s) not imported: board holds at most {limit} "
                        "pending jobs; least severe were left out (listed below)")
    return result


def load_report(path, limit: int) -> ImportResult:
    """Read a report file (bounded) and parse it. Raises ImportFailed."""
    p = Path(path)
    try:
        if not p.is_file():
            raise ImportFailed(f"report not found or not a regular file: {p}")
        with p.open("rb") as fh:
            data = fh.read(MAX_REPORT_BYTES + 1)
    except OSError as exc:
        raise ImportFailed(f"cannot read report: {exc.strerror or type(exc).__name__}") from None
    return parse_report(data, limit)


def summary_lines(result: ImportResult, max_dropped: int = 20, live: bool = False) -> list:
    c = result.counts
    label = "SARIF" if result.fmt == "sarif" else "Semgrep JSON"
    lines = [
        f"Imported {c['imported']} finding(s) from {label} report "
        f"({c['results']} result(s); {c['suppressed']} suppressed, "
        f"{c['duplicates']} duplicate(s), {c['invalid']} invalid, "
        f"{c['over_limit']} over limit). "
        + ("Imported jobs run live (Fireworks, billed)." if live
           else "Imported jobs run offline only."),
    ]
    lines += [f"warning: {w}" for w in result.warnings]
    for sev, rule, loc in result.dropped[:max_dropped]:
        lines.append(f"  not imported: [{sev}] {rule} at {loc}")
    if len(result.dropped) > max_dropped:
        lines.append(f"  ... and {len(result.dropped) - max_dropped} more not imported")
    return lines
