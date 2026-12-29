"""Severity of a finding: how bad it would be if it is real.

Severity is separate from confidence. Confidence says how sure the check is
(``confirmed``, ``lead``, ``inconclusive``); severity says how much harm the
problem allows. A ``lead`` can be ``critical`` (an unconfirmed Apache path
traversal) and a ``confirmed`` finding can be ``low`` (a self-signed
certificate).

Where it comes from:

- The agent's own checks (API access checks, leaked credentials, TLS, MCP
  metadata, garak, Schemathesis, CMS logins, open ports) set
  ``Finding.severity`` themselves. Each rating and its reason is listed in
  docs/SEVERITY.md.
- Findings from tools that rate their results (nuclei, ZAP, promptfoo,
  mcp-scanner, the CVE version check from NVD data, the CMS page checks)
  carry that rating in their evidence (``severity``, ``highest_severity``,
  ``risk``) or title (``[High]``); :func:`tool_severity` reads it.

The report gives every finding a ``severity`` (``null`` when nobody rated
it, as for inconclusive results and check summaries) and a
``severity_source`` (``zhai-probe``, or the tool that gave it). Severity is
not part of the fingerprint, so changing a rating never makes a finding
look new.
"""

from __future__ import annotations

import re
from typing import Any

#: From worst to least.
SEVERITIES = ("critical", "high", "medium", "low", "info")
#: ``severity_source`` of the agent's own ratings.
AGENT = "zhai-probe"

_ALIASES = {"informational": "info", "information": "info", "moderate": "medium"}
_TITLE = re.compile(
    r"\[(critical|high|medium|low|info|informational)\]|\((CRITICAL|HIGH|MEDIUM|LOW)\)", re.IGNORECASE)


def normalize(value: Any) -> str | None:
    """``"HIGH"`` -> ``"high"``, ``"Informational"`` -> ``"info"``; anything else -> None."""
    if not isinstance(value, str):
        return None
    sev = value.strip().lower()
    sev = _ALIASES.get(sev, sev)
    return sev if sev in SEVERITIES else None


def worst(values: list[Any]) -> str | None:
    ranked = [s for s in (normalize(v) for v in values) if s]
    return min(ranked, key=SEVERITIES.index) if ranked else None


def tool_severity(record: dict[str, Any]) -> str | None:
    """The rating a tool gave a finding, read from its evidence or title."""
    evidence = record.get("evidence")
    if isinstance(evidence, dict):
        for key in ("severity", "highest_severity", "risk"):
            sev = normalize(evidence.get(key))
            if sev:
                return sev
        cves = evidence.get("cves")
        if isinstance(cves, list):
            sev = worst([c.get("severity") for c in cves if isinstance(c, dict)])
            if sev:
                return sev
    match = _TITLE.search(str(record.get("title", "")))
    return normalize(match.group(1) or match.group(2)) if match else None


def rate(record: dict[str, Any]) -> tuple[str | None, str | None]:
    """``(severity, severity_source)`` for a finding record (a dict of ``Finding`` fields)."""
    own = normalize(record.get("severity"))
    if own:
        return own, AGENT
    sev = tool_severity(record)
    if sev is None:
        return None, None
    evidence = record.get("evidence")
    tool = evidence.get("tool") if isinstance(evidence, dict) else None
    return sev, str(tool) if isinstance(tool, str) and tool else "tool"
