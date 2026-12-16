"""Comparing a run with an earlier report.json (new / still present / fixed)."""

from __future__ import annotations

import json

import pytest

from security_agent import agent as agent_mod
from security_agent.agent import EXIT_NEW_FINDINGS, main
from security_agent.components.base import Finding
from security_agent.evidence import EvidenceStore
from security_agent.report_diff import fingerprint, new_at_or_above, normalize_title

T = "staging.example.com"


def _store(tmp_path, *findings):
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=False)
    for f in findings:
        store.record(f)
    return store


def _report(store, **kw):
    return json.loads(store.write_report(**kw).read_text())


@pytest.mark.parametrize(("a", "b"), [
    ("garak x on ep: 3 of 12 response(s) failed (det)", "garak x on ep: 0 of 40 response(s) failed (det)"),
    ("Passive web scan completed: 12 response(s), 3 alert type(s)",
     "Passive web scan completed: 80 response(s), 1 alert type(s)"),
    ("ZAP Alert [High] SQLi: 5 URL(s)", "ZAP Alert [High] SQLi: 1 URL(s)"),
])
def test_counts_do_not_change_the_fingerprint(a, b):
    assert normalize_title(a) == normalize_title(b)


def test_different_ports_stay_different_findings():
    a = {"phase": "discovery", "target": T, "title": "Open port 10.0.5.10:22/tcp (ssh)"}
    b = {"phase": "discovery", "target": T, "title": "Open port 10.0.5.10:2222/tcp (ssh)"}
    assert fingerprint(a) != fingerprint(b)
    assert fingerprint(a) != fingerprint({**a, "target": "other"})


def test_first_run_is_not_compared(tmp_path):
    report = _report(_store(tmp_path, Finding("discovery", T, "Open port 1")))
    assert report["comparison"] == {"baseline": None, "compared": False, "reason": "no earlier report"}
    assert "status" not in report["findings"]["lead"][0]
    assert report["findings"]["lead"][0]["fingerprint"]


def test_second_run_marks_new_still_present_and_fixed(tmp_path):
    _report(_store(tmp_path,
                   Finding("discovery", T, "Open port 10.0.5.10:22/tcp (ssh)"),
                   Finding("discovery", T, "Open port 10.0.5.10:23/tcp (telnet)"),
                   Finding("webapp", T, "ZAP Alert [High] SQLi: 4 URL(s)", "confirmed")))
    store = _store(tmp_path,
                   Finding("discovery", T, "Open port 10.0.5.10:22/tcp (ssh)"),
                   Finding("discovery", T, "Open port 10.0.5.10:8080/tcp (http)", "confirmed"))
    report = _report(store)
    cmp_ = report["comparison"]
    assert cmp_["compared"] and cmp_["baseline"].endswith("report.previous.json")
    assert cmp_["counts"] == {"new": 1, "still_present": 1, "fixed": 1, "not_rechecked": 1}
    assert [r["title"] for r in cmp_["new"]] == ["Open port 10.0.5.10:8080/tcp (http)"]
    assert [r["title"] for r in cmp_["fixed"]] == ["Open port 10.0.5.10:23/tcp (telnet)"]
    # The webapp phase produced nothing this time, so its finding was not looked at again.
    assert [r["title"] for r in cmp_["not_rechecked"]] == ["ZAP Alert [High] SQLi: 4 URL(s)"]
    statuses = {r["title"]: r["status"] for g in report["findings"].values() for r in g}
    assert statuses == {"Open port 10.0.5.10:22/tcp (ssh)": "still_present",
                        "Open port 10.0.5.10:8080/tcp (http)": "new"}
    assert (tmp_path / "ev" / "report.previous.json").exists()
    assert [r["title"] for r in new_at_or_above(cmp_, "confirmed")] == ["Open port 10.0.5.10:8080/tcp (http)"]
    assert new_at_or_above(cmp_, "lead") == new_at_or_above(cmp_, "confirmed")


def test_explicit_baseline(tmp_path):
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"findings": {"lead": [{"phase": "discovery", "target": T, "title": "x"}]}}))
    report = _report(_store(tmp_path, Finding("discovery", T, "x")), baseline=base)
    assert report["comparison"]["counts"]["still_present"] == 1
    assert report["comparison"]["baseline"] == str(base)
    assert not (tmp_path / "ev" / "report.previous.json").exists()


@pytest.mark.parametrize(("content", "reason"), [(None, "not found"), ("{nope", "could not be read"),
                                                 ("[]", "not a security-agent report")])
def test_bad_baseline_is_reported_not_fatal(tmp_path, content, reason):
    base = tmp_path / "base.json"
    if content is not None:
        base.write_text(content)
    report = _report(_store(tmp_path, Finding("discovery", T, "x")), baseline=base)
    assert report["comparison"]["compared"] is False and reason in report["comparison"]["reason"]


def _write_config(tmp_path):
    path = tmp_path / "e.yaml"
    path.write_text(
        "engagement: {name: t, authorized_by: o, authorization_ref: r}\n"
        "scope: {domains: [staging.example.com]}\n"
        f"reporting: {{evidence_dir: {tmp_path / 'evidence'}, allow_unscanned_report: true}}\n"
    )
    return path


def test_cli_fail_on_new_exit_code(tmp_path, monkeypatch, capsys):

    def fake_run(self, now=None):
        self.evidence.record(Finding("discovery", T, "Open port 10.0.5.10:22/tcp (ssh)", "confirmed"))
        self.reporting.run([])
        return []

    monkeypatch.setattr(agent_mod.Agent, "run", fake_run)
    monkeypatch.setattr(agent_mod.Agent, "preflight", lambda self, strict=False: ([], []))
    cfg = str(_write_config(tmp_path))
    # First run: nothing to compare with, so nothing is "new".
    assert main(["--config", cfg, "--fail-on-new", "lead"]) == 0
    # Same finding again: still present, not new.
    assert main(["--config", cfg, "--fail-on-new", "lead"]) == 0
    # Against an empty baseline it is new.
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"findings": {}}))
    assert main(["--config", cfg, "--baseline", str(empty), "--fail-on-new", "confirmed"]) == EXIT_NEW_FINDINGS
    assert "1 new finding(s) at confirmed or above" in capsys.readouterr().err
    # Without --fail-on-new the exit code does not change.
    assert main(["--config", cfg, "--baseline", str(empty)]) == 0
