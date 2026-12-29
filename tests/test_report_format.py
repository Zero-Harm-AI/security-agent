"""Timestamped reports, and the report fields other tools compare runs on.

The agent does not compare runs itself (no baseline, no new/fixed status, no
exit code for new findings): each report carries what a tool needs to do it.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from zero_harm_ai_probe.agent import main
from zero_harm_ai_probe.components.base import Finding
from zero_harm_ai_probe.evidence import EvidenceStore
from zero_harm_ai_probe.report_format import (
    fingerprint,
    normalize_title,
    report_filename,
    timestamped_reports,
)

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


def test_same_finding_has_the_same_fingerprint_in_two_runs(tmp_path):
    first = _report(_store(tmp_path, Finding("webapp", T, "ZAP Alert [High] SQLi: 4 URL(s)", "confirmed")))
    second = _report(_store(tmp_path, Finding("webapp", T, "ZAP Alert [High] SQLi: 9 URL(s)", "confirmed")))
    [a], [b] = first["findings"]["confirmed"], second["findings"]["confirmed"]
    assert a["fingerprint"] == b["fingerprint"] == fingerprint(a)


def test_report_has_no_comparison_with_earlier_runs(tmp_path):
    _report(_store(tmp_path, Finding("discovery", T, "Open port 1")))
    report = _report(_store(tmp_path, Finding("discovery", T, "Open port 1")))
    assert "comparison" not in report
    [record] = report["findings"]["lead"]
    assert "status" not in record and record["fingerprint"]


@pytest.mark.parametrize("option", [["--baseline", "x.json"], ["--fail-on-new", "lead"], ["--status-web"]])
def test_removed_cli_options_are_rejected(option, capsys):
    with pytest.raises(SystemExit) as exc:
        main(option)
    assert exc.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_report_file_name_has_the_utc_timestamp(tmp_path):
    store = _store(tmp_path, Finding("discovery", T, "x"))
    path = store.write_report()
    assert path == store.report_path
    assert re.fullmatch(r"report-\d{8}T\d{6}Z(-\d+)?\.json", path.name)
    generated = datetime.fromisoformat(json.loads(path.read_text())["generated_at"])
    assert path.name.startswith(f"report-{generated.strftime('%Y%m%dT%H%M%SZ')}")
    assert not (tmp_path / "ev" / "report.json").exists()


def test_report_filename_converts_to_utc():
    when = datetime(2026, 12, 18, 9, 5, 7, tzinfo=timezone(timedelta(hours=-8)))
    assert report_filename(when) == "report-20261218T170507Z.json"
    assert report_filename(when, 2) == "report-20261218T170507Z-2.json"


def test_runs_never_overwrite_earlier_reports(tmp_path):
    paths = [_store(tmp_path, Finding("discovery", T, f"run {i}")).write_report() for i in range(3)]
    assert len(set(paths)) == 3 and all(p.exists() for p in paths)
    assert timestamped_reports(tmp_path / "ev") == paths


def test_timestamped_reports_order_by_timestamp_then_suffix(tmp_path):
    for name in ("report-20261217T235959Z.json", "report-20261218T170507Z.json",
                 "report-20261218T170507Z-2.json", "report-20261218T170507Z-10.json",
                 "report.json", "report-latest.json", "notes.txt"):
        (tmp_path / name).write_text("{}")
    (tmp_path / "report-20991231T000000Z.json").mkdir()  # not a file
    assert [p.name for p in timestamped_reports(tmp_path)] == [
        "report-20261217T235959Z.json", "report-20261218T170507Z.json",
        "report-20261218T170507Z-2.json", "report-20261218T170507Z-10.json"]
    assert timestamped_reports(tmp_path / "missing") == []


# --- Checks that stopped early -----------------------------------------------------

def test_incomplete_checks_are_listed_in_the_report(tmp_path):
    store = _store(tmp_path, Finding("vulnscan", "127.0.0.1", "nuclei CVE-2021-42013 [critical]: x"))
    reason = "Known-vulnerability scan stopped early (request budget used or time window closed)"
    store.mark_incomplete("vulnscan", re.escape("nuclei "), reason, target="127.0.0.1")
    store.mark_incomplete("vulnscan", re.escape("nuclei "), reason, target="127.0.0.1")  # once only
    report = _report(store)
    assert report["incomplete_checks"] == [{"phase": "vulnscan", "titles": re.escape("nuclei "),
                                            "reason": reason, "target": "127.0.0.1"}]


def test_finished_run_has_no_incomplete_checks(tmp_path):
    assert _report(_store(tmp_path, Finding("discovery", T, "x")))["incomplete_checks"] == []


def test_bad_title_pattern_fails_when_marked(tmp_path):
    with pytest.raises(re.error):
        _store(tmp_path).mark_incomplete("vulnscan", "nuclei (", "x")


# --- Run summaries ------------------------------------------------------------------

def test_run_summaries_are_flagged_in_the_report(tmp_path):
    summary = Finding("discovery", T, "Discovery scan completed: 4 open port(s)", summary=True)
    report = _report(_store(tmp_path, summary, Finding("discovery", T, "Open port 10.0.5.10:22/tcp (ssh)")))
    flags = {r["title"]: r["summary"] for g in report["findings"].values() for r in g}
    assert flags == {summary.title: True, "Open port 10.0.5.10:22/tcp (ssh)": False}
