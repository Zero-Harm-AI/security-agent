"""Finding severity: zhai-probe's own ratings, tool ratings, and the report fields."""

from __future__ import annotations

import json

import pytest

from tests._helpers import report_file
from zero_harm_ai_probe.components.base import Finding
from zero_harm_ai_probe.evidence import EvidenceStore
from zero_harm_ai_probe.severity import AGENT, normalize, rate, tool_severity, worst

T = "staging.example.com"


def test_finding_accepts_only_known_severities():
    assert Finding("webapp", T, "x", severity="critical").severity == "critical"
    assert Finding("webapp", T, "x").severity is None
    for bad in ("severe", "High", ""):
        with pytest.raises(ValueError, match="severity"):
            Finding("webapp", T, "x", severity=bad)


def test_normalize_and_worst():
    assert normalize("HIGH") == "high" and normalize("Informational") == "info"
    assert normalize("unknown") is None and normalize(3) is None
    assert worst(["low", None, "CRITICAL", "medium"]) == "critical" and worst([]) is None


def test_rate_prefers_the_agents_own_rating():
    own = {"title": "x", "severity": "high", "evidence": {"severity": "low", "tool": "nuclei"}}
    assert rate(own) == ("high", AGENT)
    tool = {"title": "nuclei CVE-1 [critical]: x", "severity": None, "evidence": {"tool": "nuclei"}}
    assert rate(tool) == ("critical", "nuclei")
    assert rate({"title": "ZAP passive [Low] x", "evidence": {}}) == ("low", "tool")
    assert rate({"title": "Open port 22/tcp", "evidence": {}}) == (None, None)
    assert tool_severity({"title": "x", "evidence": {"cves": [{"severity": "medium"}, {"severity": "high"}]}}) == "high"


def test_report_carries_severity_and_source_without_changing_fingerprints(tmp_path):
    def write(directory, own):
        store = EvidenceStore(str(tmp_path / directory), redact_secrets=False)
        store.record(Finding("webapp", T, "lab-api: BOLA: bob can read /orders/alice", "confirmed",
                             severity=own))
        store.record(Finding("vulnscan", T, "nuclei CVE-2021-41773 [high]: Apache", "lead",
                             evidence={"severity": "high", "tool": "nuclei"}))
        store.record(Finding("discovery", T, "Discovery scan completed: 1 open port(s)", summary=True))
        store.write_report()
        report = json.loads(report_file(tmp_path / directory).read_text())
        return {r["title"]: r for group in report["findings"].values() for r in group}

    rated, unrated = write("a", "high"), write("b", None)
    bola = rated["lab-api: BOLA: bob can read /orders/alice"]
    assert (bola["severity"], bola["severity_source"]) == ("high", "zhai-probe")
    nuclei = rated["nuclei CVE-2021-41773 [high]: Apache"]
    assert (nuclei["severity"], nuclei["severity_source"]) == ("high", "nuclei")
    summary = rated["Discovery scan completed: 1 open port(s)"]
    assert summary["severity"] is None and summary["severity_source"] is None
    # Rating a finding never changes its fingerprint.
    for title in rated:
        assert rated[title]["fingerprint"] == unrated[title]["fingerprint"]
