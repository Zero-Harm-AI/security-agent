"""Compare a run's findings with an earlier report.

Teams that run the agent on a schedule want to hear only about what changed.
Each finding gets a stable fingerprint, and the reporting phase marks every
finding as ``new`` or ``still_present`` and lists the earlier findings that
are gone.

The fingerprint is a hash of the finding's phase, target and title, after the
redaction that the report applies, with run-to-run counts taken out of the
title ("3 of 12 response(s) failed" and "5 URL(s)" become "# of # response(s)
failed" and "# URL(s)"). Port numbers, rule IDs and names are kept, so two
different open ports stay two findings.

Run summaries (``Finding.summary``, such as "Discovery scan completed: 4 open
port(s)") are left out of the comparison: they are kept in the report but get
no status and are never new, still present or fixed. Reports written before
that flag existed are read with a title rule instead (``<check> completed:``).

An earlier finding is only called ``fixed`` when the check that found it ran
to the end this time. It is listed under ``not_rechecked`` instead when:

- its phase produced nothing in this run (a tool was missing, the step was not
  approved, the phase was not configured); or
- the check that produces it stopped early or did not run (for example nuclei
  hit its request limit, or garak was not installed). Components report this
  with ``Component.mark_incomplete``: a regular expression matched against the
  titles of the findings the check produces, optionally one target, and a
  reason. The reason is copied onto each such finding in ``not_rechecked``.

Each run writes its report to a new file named for the UTC time it was
written, ``report-<YYYYMMDDTHHMMSSZ>.json`` (``report-20261218T170930Z.json``),
so earlier reports are never overwritten. Without ``--baseline`` a run is
compared with the most recent of those files already in the evidence
directory (:func:`latest_report`).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

#: Confidence levels in decreasing order of weight, for ``--fail-on-new``.
LEVELS = ("confirmed", "lead", "inconclusive")

_COUNT_PATTERNS = (
    # "3 of 12", "0 of 4"
    (re.compile(r"\b\d+ of \d+\b"), "# of #"),
    # "5 URL(s)", "2 open port(s)", "4 request target(s)", "3 time(s)"
    (re.compile(r"\b\d+((?: [\w-]+){1,3}\(\w+\))"), r"#\1"),
    # "used 120 requests", "in 4.2s"
    (re.compile(r"\b\d+(?:\.\d+)?s\b"), "#s"),
)


#: strftime format of the timestamp in a report's file name (UTC).
REPORT_TIME_FORMAT = "%Y%m%dT%H%M%SZ"
#: Report file names: the UTC timestamp, and a ``-<n>`` suffix when two runs
#: finish in the same second.
_REPORT_FILE = re.compile(r"^report-(\d{8}T\d{6}Z)(?:-(\d+))?\.json$")
#: Report name used before reports were timestamped; still read as a baseline.
LEGACY_REPORT_NAME = "report.json"


def report_filename(when: datetime, seq: int = 0) -> str:
    """File name for a report written at ``when`` (converted to UTC)."""
    stamp = when.astimezone(timezone.utc).strftime(REPORT_TIME_FORMAT)
    return f"report-{stamp}{f'-{seq}' if seq else ''}.json"


def timestamped_reports(directory: str | Path) -> list[Path]:
    """The timestamped reports in ``directory``, oldest first."""
    found: list[tuple[str, int, Path]] = []
    try:
        entries = list(Path(directory).iterdir())
    except OSError:
        return []
    for entry in entries:
        match = _REPORT_FILE.match(entry.name)
        if match and entry.is_file():
            found.append((match.group(1), int(match.group(2) or 0), entry))
    return [path for _, _, path in sorted(found, key=lambda t: (t[0], t[1]))]


def latest_report(directory: str | Path) -> Path | None:
    """The most recent timestamped report in ``directory``.

    Falls back to a ``report.json`` left by a version that did not timestamp
    reports, so the first run after upgrading is still compared.
    """
    reports = timestamped_reports(directory)
    if reports:
        return reports[-1]
    legacy = Path(directory) / LEGACY_REPORT_NAME
    return legacy if legacy.is_file() else None


def normalize_title(title: str) -> str:
    for pattern, repl in _COUNT_PATTERNS:
        title = pattern.sub(repl, title)
    return " ".join(title.split())


def fingerprint(record: dict[str, Any]) -> str:
    """Stable ID for a (redacted) finding record."""
    key = "\x1f".join((
        str(record.get("phase", "")),
        str(record.get("target", "")),
        normalize_title(str(record.get("title", ""))),
    ))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _ref(record: dict[str, Any]) -> dict[str, Any]:
    return {k: record.get(k) for k in ("fingerprint", "phase", "target", "title", "confidence")}


def load_baseline(path: Path) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Findings records of an earlier report, or ``(None, problem)``."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, "not found"
    except (OSError, ValueError) as exc:
        return None, f"could not be read: {exc}"
    findings = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(findings, dict):
        return None, "is not a security-agent report (no findings)"
    records: list[dict[str, Any]] = []
    for group in findings.values():
        if isinstance(group, list):
            records.extend(r for r in group if isinstance(r, dict))
    for r in records:
        r.setdefault("fingerprint", fingerprint(r))
    return records, None


#: Run-summary titles in reports written before findings had a ``summary``
#: flag: every one says "<check> completed: <counts>".
_LEGACY_SUMMARY = re.compile(r".* completed: ")


def is_summary(record: dict[str, Any]) -> bool:
    """Whether ``record`` is a check's run summary rather than a finding about the target."""
    if "summary" in record:
        return bool(record["summary"])
    return bool(_LEGACY_SUMMARY.match(str(record.get("title", ""))))


def incomplete_reason(record: dict[str, Any], incomplete: Iterable[dict[str, Any]]) -> str | None:
    """Why the check that produces ``record`` did not look again, if it did not.

    ``incomplete`` holds entries from ``EvidenceStore.mark_incomplete``: phase,
    ``titles`` (a regular expression matched at the start of the title),
    optional ``target`` and ``reason``.
    """
    title = str(record.get("title", ""))
    for entry in incomplete:
        if entry.get("phase") != record.get("phase"):
            continue
        if entry.get("target") is not None and entry["target"] != record.get("target"):
            continue
        if re.match(entry.get("titles") or "", title):
            return str(entry.get("reason") or "the check did not finish")
    return None


def compare(
    current: Iterable[dict[str, Any]],
    baseline: list[dict[str, Any]] | None,
    *,
    baseline_path: Path | None,
    problem: str | None = None,
    incomplete: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Mark each current record's ``status`` and return the comparison section.

    Records must already carry a ``fingerprint``. With no baseline, records
    get no ``status`` and the section says why. ``incomplete`` lists the checks
    of this run that stopped early or did not run (see ``incomplete_reason``);
    earlier findings they would have produced are ``not_rechecked``, not
    ``fixed``. Run summaries, in this run and the baseline, are not compared.
    """
    incomplete = list(incomplete)
    current = list(current)
    # Run summaries stay in the report but are not compared (see is_summary)
    # and get no status. They still count for "did this phase produce
    # anything" below.
    phases_now = {r.get("phase") for r in current}
    current = [r for r in current if not is_summary(r)]
    section: dict[str, Any] = {"baseline": str(baseline_path) if baseline_path else None}
    if baseline is None:
        section["compared"] = False
        section["reason"] = problem or "no earlier report"
        return section
    before = {r["fingerprint"]: r for r in baseline if not is_summary(r)}
    now = {r["fingerprint"] for r in current}
    new, still = [], 0
    for r in current:
        if r["fingerprint"] in before:
            r["status"] = "still_present"
            still += 1
        else:
            r["status"] = "new"
            new.append(_ref(r))
    fixed, not_rechecked = [], []
    for fp, r in before.items():
        if fp in now:
            continue
        if r.get("phase") not in phases_now:
            not_rechecked.append({**_ref(r), "reason": f"the {r.get('phase')} phase produced no findings"})
            continue
        reason = incomplete_reason(r, incomplete)
        if reason is None:
            fixed.append(_ref(r))
        else:
            not_rechecked.append({**_ref(r), "reason": reason})
    section.update({
        "compared": True,
        "counts": {"new": len(new), "still_present": still, "fixed": len(fixed),
                   "not_rechecked": len(not_rechecked)},
        "new": new,
        "fixed": fixed,
        "not_rechecked": not_rechecked,
    })
    return section


def new_at_or_above(comparison: dict[str, Any] | None, level: str) -> list[dict[str, Any]]:
    """New findings whose confidence is ``level`` or weightier."""
    if not comparison or not comparison.get("compared"):
        return []
    allowed = set(LEVELS[: LEVELS.index(level) + 1])
    return [r for r in comparison.get("new", []) if r.get("confidence") in allowed]
