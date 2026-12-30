"""Report file names and finding fingerprints.

zhai-probe does not compare runs. Each run writes its own report, and whoever
deploys zhai-probe compares reports with their own tools (see "Comparing
runs" in docs/UNATTENDED-RUNS.md). This module gives them what they need to
do that reliably:

- File names: each run writes to a new file named for the UTC time it was
  written, ``report-<YYYYMMDDTHHMMSSZ>.json`` (``report-20261218T170930Z.json``),
  with a ``-<n>`` suffix when two runs finish in the same second, so earlier
  reports are never overwritten and sort in run order.
- Fingerprints: each finding carries a stable ``fingerprint``, a hash of its
  phase, target and title, after the redaction that the report applies, with
  run-to-run counts taken out of the title ("3 of 12 response(s) failed" and
  "5 URL(s)" become "# of # response(s) failed" and "# URL(s)"). Port
  numbers, rule IDs and names are kept, so two different open ports stay two
  findings. The same finding in two runs has the same fingerprint.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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
