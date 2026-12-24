"""Evidence store: collect findings and write a redacted report.

Findings are recorded in memory as each phase runs, then serialized by the
reporting phase. Redaction has two layers:

1. Key-name masking: values stored under a key whose name looks sensitive
   (``password``, ``access_token``, ``Set-Cookie``, ``x-api-key``, ...) are
   fully masked, even when their value matches no known pattern.
2. Content scanning: free-text string values are run through the
   ``zero-harm-ai-detectors`` library (heuristic mode), which redacts PII and
   secrets embedded in text such as scan output, URLs, or headers.
   Person names are redacted only at confidence 0.3 or above (the library's
   ``min_confidence`` option, 0.2.11+). That skips its low-confidence "bare"
   matches (any two capitalized words, such as "Cross-Site Scripting" or
   "Tool Poisoning", confidence 0.2): in security tool output they are almost
   always technical terms, and redacting them made finding titles unreadable.
   Names the library finds with a title ("Dr. Jane Doe") or a label
   ("Contact: Jane Doe") are still redacted, as is every other PII and secret
   type at any confidence.

   Known-vulnerability reference data is not content-scanned: in ``vulnscan``
   findings, the title and the evidence keys in ``REFERENCE_KEYS`` (CVE lists,
   CWE IDs, template names, descriptions, references) come from local NVD data
   and nuclei templates, not from the target, and the detector mistook parts
   of CVE IDs for phone numbers (``CVE-2024-4439`` became
   ``CVE-2[REDACTED_PHONE]``). Key-name masking still applies to them. What
   the target sent (matched URLs, extracted values, banners, tool stderr, user
   names) is still scanned.

If the detector library cannot be imported, layer 2 is unavailable. The agent's
preflight refuses to run in that state unless the engagement sets
``reporting.allow_unscanned_report: true``, and the report records
``"content_scanning": false``.

Each run writes a new report named for the UTC time it was written,
``report-<YYYYMMDDTHHMMSSZ>.json``; earlier reports are kept. The report groups
findings by confidence and also indexes them by AI risk taxonomy ID
(``Finding.taxonomy``; see ``security_agent.taxonomy``). Each finding carries a
stable ``fingerprint``, and the report compares the run with the most recent
earlier report in the evidence directory or a given baseline: see
``security_agent.report_diff``. It also lists the high-impact
steps the engagement pre-approved (``unattended_approvals``) and every time
one was used without a human prompt.

Raw tool output (e.g. nmap XML) is saved next to the report as an artifact. It
is evidence and is kept verbatim; treat the evidence directory as sensitive.
"""

from __future__ import annotations

import inspect
import json
import os
import re
from dataclasses import asdict
from datetime import datetime, timezone
from logging import Logger
from pathlib import Path
from typing import Any

from .report_diff import compare, fingerprint, latest_report, load_baseline, report_filename
from .taxonomy import describe, framework_of

# --- Optional content-scanning backend: zero-harm-ai-detectors ---------------
try:
    from zero_harm_ai_detectors import detect as _zhd_detect  # type: ignore
except ImportError:  # library not installed in this environment
    _zhd_detect = None  # type: ignore
    _ZHD_TARGETS: Any = None
    _ZHD_THRESHOLDS = False
else:
    # Per-type redaction thresholds arrived in 0.2.11 (pyproject requires 0.2.12).
    # If an older copy is installed anyway, call without them: that redacts
    # more than needed, never less.
    try:
        _ZHD_THRESHOLDS = "min_confidence" in inspect.signature(_zhd_detect).parameters
    except (TypeError, ValueError):  # pragma: no cover - not introspectable
        _ZHD_THRESHOLDS = False
    try:
        from zero_harm_ai_detectors import DetectTarget as _DetectTarget  # type: ignore

        _ZHD_TARGETS = _DetectTarget.PII | _DetectTarget.SECRET
    except (ImportError, AttributeError):  # pragma: no cover - attribute shape may vary
        _ZHD_TARGETS = None
_DETECTORS_AVAILABLE = _zhd_detect is not None

# Key names whose values are redacted wholesale when redaction is enabled.
# Matched as a substring of the lowercased key, so "access_token",
# "client_secret", "X-Api-Key" and "Set-Cookie" are all caught.
_SENSITIVE_KEY_RE = re.compile(
    r"passw|passwd|secret|token|api[-_]?key|authoriz|auth[-_]?header|cookie|session"
    r"|credential|private[-_]?key|bearer"
)
_SENSITIVE_EXACT = {"key", "auth", "pwd"}
_REDACTED = "***REDACTED***"
# zero-harm-ai-detectors person-name tiers: "titled" (Mr./Dr. ...), "context"
# ("Name:", "From:" ...; 0.45) and "bare" (two capitalized words; 0.2). Only
# the bare tier falls below this; see the module docstring.
PERSON_MIN_CONFIDENCE = 0.3
#: Phases whose titles and ``REFERENCE_KEYS`` evidence come from local reference data.
REFERENCE_PHASES = frozenset({"vulnscan"})
#: Evidence keys holding NVD / nuclei-template data, not target content.
REFERENCE_KEYS = frozenset({
    "cves", "cve", "cwe", "cpe", "cvss_score", "epss_score", "highest_cvss", "highest_severity",
    "severity", "name", "description", "references", "remediation", "tags", "template_id", "product",
})
_CONFIDENCE_ORDER = ("confirmed", "lead", "inconclusive")


def is_sensitive_key(key: Any) -> bool:
    name = str(key).lower()
    return name in _SENSITIVE_EXACT or bool(_SENSITIVE_KEY_RE.search(name))


def detectors_available() -> bool:
    return _DETECTORS_AVAILABLE


class EvidenceStore:
    def __init__(
        self,
        evidence_dir: str = "evidence",
        redact_secrets: bool = True,
        logger: Logger | None = None,
    ) -> None:
        self._dir = Path(evidence_dir)
        self._redact = redact_secrets
        self._logger = logger
        self._findings: list[Any] = []
        self._unattended_used: list[dict[str, Any]] = []
        self._incomplete: list[dict[str, Any]] = []
        #: Comparison section of the last report written (see report_diff).
        self.comparison: dict[str, Any] | None = None
        #: Path of the report the last write_report() call wrote.
        self.report_path: Path | None = None

    @property
    def directory(self) -> Path:
        return self._dir

    def record(self, finding: Any) -> None:
        self._findings.append(finding)

    @property
    def findings(self) -> list[Any]:
        return list(self._findings)

    @property
    def content_scanning_enabled(self) -> bool:
        return self._redact and _DETECTORS_AVAILABLE

    def scan_text(self, text: str) -> str:
        """Redact PII/secrets inside a free-text value via zero-harm-ai-detectors."""
        if not self.content_scanning_enabled or _zhd_detect is None:
            return text
        kwargs: dict[str, Any] = {"redaction_strategy": "token"}
        if _ZHD_TARGETS is not None:
            kwargs["targets"] = _ZHD_TARGETS
        if _ZHD_THRESHOLDS:
            kwargs["min_confidence"] = {"PERSON": PERSON_MIN_CONFIDENCE}
        try:
            return _zhd_detect(text, **kwargs).redacted_text
        except Exception as exc:  # never let redaction crash reporting
            if self._logger:
                self._logger.warning("evidence: content scan failed (%s); leaving value", exc)
            return text

    def _redact_value(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if self._redact and is_sensitive_key(k):
                    out[k] = _REDACTED
                else:
                    out[k] = self._redact_value(v)
            return out
        if isinstance(obj, (list, tuple)):
            return [self._redact_value(v) for v in obj]
        if isinstance(obj, str):
            return self.scan_text(obj)
        return obj

    def _mask_only(self, obj: Any) -> Any:
        """Key-name masking without content scanning (for local reference data)."""
        if isinstance(obj, dict):
            return {k: _REDACTED if self._redact and is_sensitive_key(k) else self._mask_only(v)
                    for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self._mask_only(v) for v in obj]
        return obj

    def _redact_finding(self, record: dict[str, Any]) -> dict[str, Any]:
        if record.get("phase") not in REFERENCE_PHASES:
            return self._redact_value(record)
        out = self._redact_value({k: v for k, v in record.items() if k not in ("title", "evidence")})
        out["title"] = self._mask_only(record.get("title"))
        evidence = record.get("evidence")
        if isinstance(evidence, dict):
            out["evidence"] = {
                k: _REDACTED if self._redact and is_sensitive_key(k)
                else self._mask_only(v) if k in REFERENCE_KEYS else self._redact_value(v)
                for k, v in evidence.items()
            }
        else:
            out["evidence"] = self._redact_value(evidence)
        return {k: out[k] for k in record}

    def to_dicts(self) -> list[dict[str, Any]]:
        return [self._redact_finding(asdict(f)) for f in self._findings]

    def counts(self) -> dict[str, int]:
        counts = dict.fromkeys(_CONFIDENCE_ORDER, 0)
        for f in self._findings:
            confidence = getattr(f, "confidence", "lead")
            counts[confidence] = counts.get(confidence, 0) + 1
        return counts

    def save_artifact(self, name: str, content: str) -> Path:
        """Save raw tool output under <evidence_dir>/artifacts/ and return its path."""
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "artifact"
        directory = self._dir / "artifacts"
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / safe
        _write_private(path, content)
        return path

    def record_unattended_approval(self, entry: dict[str, Any]) -> None:
        """Note that a pre-approved high-impact step ran without a prompt."""
        self._unattended_used.append(dict(entry))

    def mark_incomplete(self, phase: str, titles: str, reason: str, *, target: str | None = None) -> None:
        """Note that a check stopped early or did not run.

        ``titles`` is a regular expression matched at the start of the titles
        of the findings the check produces (``re.escape("nuclei ")``), and
        ``target`` limits it to one target. When this run's report is compared
        with an earlier one, earlier findings it matches that this run did not
        find again are listed as ``not_rechecked`` with ``reason``, never as
        ``fixed``: the check did not look for them again.
        """
        re.compile(titles)  # fail at the call site, not while writing the report
        entry = {"phase": phase, "titles": titles, "reason": reason, "target": target}
        if entry not in self._incomplete:
            self._incomplete.append(entry)

    @property
    def incomplete_checks(self) -> list[dict[str, Any]]:
        return [dict(e) for e in self._incomplete]

    @property
    def unattended_approvals_used(self) -> list[dict[str, Any]]:
        return [dict(e) for e in self._unattended_used]

    def write_report(
        self,
        *,
        baseline: str | Path | None = None,
        unattended_allowed: list[str] | tuple[str, ...] = (),
    ) -> Path:
        """Write findings to a new <evidence_dir>/report-<UTC time>.json and return its path.

        The findings are compared with ``baseline`` when given, otherwise with
        the most recent earlier report in the evidence directory. Earlier
        reports are never overwritten. The result is also on ``self.comparison``
        and the path on ``self.report_path``.
        """
        self._dir.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc)
        baseline_path: Path | None
        if baseline is not None:
            baseline_path = Path(baseline)
            previous, problem = load_baseline(baseline_path)
        else:
            baseline_path = latest_report(self._dir)
            if baseline_path is None:
                previous, problem = None, "no earlier report"
            else:
                previous, problem = load_baseline(baseline_path)
                if previous is None:
                    problem = f"{baseline_path.name} {problem}"
        if previous is None and problem and baseline_path is not None and self._logger:
            self._logger.warning("reporting: baseline %s %s; not compared", baseline_path, problem)
        records = self.to_dicts()
        for r in records:
            r["fingerprint"] = fingerprint(r)
        # The title patterns are written by the agent, not taken from the target,
        # and must stay as they are to match; reasons and targets are redacted
        # like the findings they are compared with.
        incomplete = [{**self._redact_value(e), "titles": e["titles"]} for e in self._incomplete]
        self.comparison = compare(records, previous, baseline_path=baseline_path, problem=problem,
                                  incomplete=incomplete)
        by_confidence: dict[str, list[dict[str, Any]]] = {k: [] for k in _CONFIDENCE_ORDER}
        for r in records:
            by_confidence.setdefault(r.get("confidence", "lead"), []).append(r)
        report = {
            "generated_at": now.isoformat(timespec="seconds"),
            "total": len(records),
            "counts": {k: len(v) for k, v in by_confidence.items()},
            "content_scanning": self.content_scanning_enabled,
            "findings": by_confidence,
            "taxonomy": group_by_taxonomy(records),
            "comparison": self.comparison,
            "incomplete_checks": incomplete,
            "unattended_approvals": {
                "allowed": list(unattended_allowed),
                "used": self._redact_value(self._unattended_used),
            },
        }
        path = _write_new_report(self._dir, now, json.dumps(report, indent=2, sort_keys=True, default=str))
        self.report_path = path
        return path


def group_by_taxonomy(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Index redacted finding records by taxonomy ID for the report.

    Each entry names the framework and (when known) the risk, and lists a short
    reference to every finding tagged with it. A finding with several IDs
    appears under each; findings without a taxonomy are not listed here.
    """
    groups: dict[str, dict[str, Any]] = {}
    for r in records:
        for tax_id in r.get("taxonomy") or []:
            group = groups.setdefault(str(tax_id), {
                "framework": framework_of(str(tax_id)),
                "name": describe(str(tax_id)),
                "findings": [],
            })
            group["findings"].append({k: r.get(k) for k in ("phase", "target", "title", "confidence")})
    for group in groups.values():
        group["count"] = len(group["findings"])
    return dict(sorted(groups.items()))


def _write_new_report(directory: Path, when: datetime, content: str) -> Path:
    """Write a report to a file that did not exist yet, named for ``when``.

    Two runs finishing in the same second get ``-1``, ``-2``, ... suffixes, so
    no report is ever overwritten.
    """
    seq = 0
    while True:
        path = directory / report_filename(when, seq)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            seq += 1
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path


def _write_private(path: Path, content: str) -> None:
    """Write a file readable only by the owner (where the OS supports it)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
