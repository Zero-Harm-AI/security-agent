"""The readable HTML report (``--html``, ``--html-from``).

Report text comes partly from the scanned targets and from chatbot answers,
so most of these tests feed hostile text through every part of the page and
check that it only ever comes out as plain text.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from html.parser import HTMLParser

import pytest

from tests._helpers import report_file
from zero_harm_ai_probe import agent as agent_mod
from zero_harm_ai_probe.agent import main
from zero_harm_ai_probe.components.base import Finding
from zero_harm_ai_probe.evidence import EvidenceStore
from zero_harm_ai_probe.html_report import (
    MAX_LIST_ITEMS,
    MAX_TEXT,
    ReportError,
    html_path_for,
    load_report,
    render_html,
    severity_of,
    write_html_report,
)

EVIL = '<!-- c -->"><script>alert(1)</script><img src=x onerror=alert(2)><a href="javascript:alert(3)">x</a>'
#: Every tag and attribute the page itself uses; anything else came from the report.
ALLOWED_TAGS = {
    "html", "head", "meta", "title", "style", "body", "main", "h1", "h2", "h3", "p", "div", "span", "b",
    "code", "table", "tr", "th", "td", "section", "details", "summary", "dl", "dt", "dd", "pre", "ul", "li",
    "a", "footer",
}
ALLOWED_ATTRS = {"lang", "charset", "http-equiv", "content", "name", "class", "id", "href", "open"}


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, list[tuple[str, str | None]]]] = []
        self.styles: list[str] = []
        self._in_style = False

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, attrs))
        self._in_style = tag == "style"

    def handle_endtag(self, tag):
        self._in_style = False

    def handle_data(self, data):
        if self._in_style:
            self.styles.append(data)


def _parse(page: str) -> _Collector:
    collector = _Collector()
    collector.feed(page)
    return collector


def _record(title="Open port 22/tcp (ssh)", confidence="lead", **kw):
    return {"phase": "discovery", "target": "staging.example.com", "title": title, "confidence": confidence,
            "evidence": {}, "taxonomy": [], "summary": False, "fingerprint": "0123456789abcdef", **kw}


def _report(*records, **kw):
    findings: dict[str, list] = {"confirmed": [], "lead": [], "inconclusive": []}
    for r in records:
        findings[r["confidence"]].append(r)
    base = {"generated_at": "2026-12-29T04:34:56+00:00", "total": len(records), "content_scanning": True,
            "findings": findings, "taxonomy": {}, "incomplete_checks": [],
            "unattended_approvals": {"allowed": [], "used": []}}
    return {**base, **kw}


def _hostile_report():
    record = _record(
        title=f"Title {EVIL}", confidence="confirmed", phase=f"phase{EVIL}", target=f"t{EVIL}",
        taxonomy=[f"OWASP-LLM01{EVIL}"], fingerprint=EVIL, severity="high", severity_source=EVIL,
        evidence={
            f"key{EVIL}": f"value{EVIL}", "note": f"note {EVIL}", "advice": f"advice {EVIL}",
            "multi": f"line one\n{EVIL}\nline three", "json_body": '{"a": "' + EVIL + '"}\n',
            "list": [EVIL, EVIL], "rows": [{f"col{EVIL}": EVIL, "n": 1}],
            "nested": {"deeper": {"deepest": {"bottom": {"x": EVIL}}}},
            "severity": EVIL,
        },
    )
    summary = _record(title=f"Check completed: {EVIL}", summary=True, evidence={"command": [EVIL]})
    return _report(
        record, summary, generated_at=EVIL,
        taxonomy={f"ID{EVIL}": {"framework": EVIL, "name": EVIL, "count": EVIL, "findings": []}},
        incomplete_checks=[{"phase": EVIL, "target": EVIL, "titles": EVIL, "reason": EVIL}],
        unattended_approvals={"allowed": [EVIL], "used": [
            {"step": EVIL, "approved_at": EVIL, "description": EVIL, "phase": EVIL, "target": EVIL}]},
    )


def test_hostile_text_is_only_ever_text():
    page = render_html(_hostile_report(), source=f"report{EVIL}.json")
    parsed = _parse(page)
    for tag, attrs in parsed.tags:
        assert tag in ALLOWED_TAGS, tag
        for name, value in attrs:
            assert name in ALLOWED_ATTRS, (tag, name)
            if name == "href":
                assert re.fullmatch(r"#f\d+", value or ""), value
            if name in ("class", "id"):
                assert re.fullmatch(r"[a-z0-9 -]+", value or ""), value
    lowered = page.lower()
    assert "<script" not in lowered and "<img" not in lowered and 'href="javascript' not in lowered
    assert "<!--" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    # The hostile severity is not used as a class name.
    assert "sev-&" not in page and 'class="sev sev-"' not in page


def test_page_loads_nothing_and_allows_no_scripts():
    page = render_html(_hostile_report())
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1)
    assert "default-src 'none'" in csp and "script-src" not in csp  # scripts fall back to 'none'
    assert "unsafe-inline" not in csp and "base-uri 'none'" in csp and "form-action 'none'" in csp
    # The style hash matches the page's own stylesheet, so only it applies.
    styles = _parse(page).styles
    assert len(styles) == 1
    digest = base64.b64encode(hashlib.sha256(styles[0].encode()).digest()).decode()
    assert f"style-src 'sha256-{digest}'" in csp
    assert not re.search(r"(src|href)=\"(https?:)?//", page)
    assert "@import" not in styles[0] and "url(" not in styles[0]


def test_direction_controls_and_control_characters_are_shown_escaped():
    title = "invoice\u202egnp.exe and \u2066hidden\u2069 \x1b[31mred"
    page = render_html(_report(_record(title=title)))
    assert "\u202e" not in page and "\u2066" not in page and "\x1b" not in page
    assert "invoice\\u202egnp.exe" in page and "\\x1b[31mred" in page


@pytest.mark.parametrize(("record", "expected"), [
    (_record(evidence={"severity": "critical"}), "critical"),
    (_record(evidence={"severity": "HIGH"}), "high"),
    (_record(evidence={"risk": "Informational"}), "info"),
    (_record(evidence={"highest_severity": "medium"}), "medium"),
    (_record(evidence={"cves": [{"severity": "medium"}, {"severity": "critical"}, {"severity": None}]}),
     "critical"),
    (_record(title="ZAP passive [Medium] CSP Header Not Set: 3 URL(s)"), "medium"),
    (_record(title="nuclei CVE-2021-41773 [high]: Apache 2.4.49"), "high"),
    (_record(title="MCP tool 'x' on s flagged: PROMPT INJECTION (HIGH)"), "high"),
    (_record(evidence={"severity": "unknown"}), None),
    (_record(evidence={"severity": 5}), None),
    (_record(), None),
    # The report's own field wins; older reports fall back to the tool's rating.
    (_record(severity="high", severity_source="zhai-probe", evidence={"severity": "low"}), "high"),
    (_record(severity=None, evidence={"severity": "low"}), "low"),
])
def test_severity_from_the_report_or_the_tool(record, expected):
    assert severity_of(record) == expected


def test_layout_order_severity_and_summaries():
    report = _report(
        _record("Open port 22/tcp (ssh)"),
        _record("Low thing", evidence={"severity": "low"}),
        _record("Critical thing", evidence={"severity": "critical"}),
        _record("BOLA: a can read b", confidence="confirmed"),
        _record("TLS check not run", confidence="inconclusive"),
        _record("Discovery scan completed: 1 open port(s)", summary=True),
    )
    page = render_html(report)
    # Confirmed first, then leads by severity (unrated last), then inconclusive.
    order = [page.index(t) for t in ("BOLA: a can read b", "Critical thing", "Low thing",
                                     "Open port 22/tcp", "TLS check not run")]
    assert order == sorted(order)
    # Summaries are not counted as findings; they are listed under "Checks that ran".
    assert '<div class="tile"><b>5</b>findings</div>' in page
    assert page.index("Checks that ran") < page.index("Discovery scan completed")
    assert page.count('<section class="finding"') == 5
    # Confirmed evidence is open, the rest closed.
    page = render_html(_report(_record("X", confidence="confirmed", evidence={"status": 200}),
                               _record("Y", evidence={"status": 200})))
    assert page.count("<details open>") == 1 and page.count("<details>") == 1


def test_prose_fields_are_shown_first_and_not_repeated():
    page = render_html(_report(_record(evidence={
        "remediation": "Upgrade to 2.4.51.", "solution": "Other fix.", "note": "Check the version.", "port": 22,
    })))
    assert "<b>What to do:</b> Upgrade to 2.4.51." in page and "<b>Note:</b> Check the version." in page
    # The second "what to do" text stays in the details; the first is not repeated there.
    assert page.count("Upgrade to 2.4.51.") == 1 and "<dt>Solution</dt>" in page


def test_long_lists_and_text_are_cut_with_a_note():
    rows = [{"id": f"CVE-2024-{i:04d}", "cvss": 9.8, "cwe": ["CWE-22", "CWE-787"]} for i in range(50)]
    page = render_html(_report(_record(evidence={"cves": rows, "body": "x" * (MAX_TEXT + 500)})))
    assert "CVE-2024-0019" in page and "CVE-2024-0020" not in page
    assert f"{50 - MAX_LIST_ITEMS} more in the JSON report" in page
    assert "500 more characters in the JSON report" in page
    # A list of records becomes a table, with short lists inline.
    assert "<th>CVSS</th><th>CWE</th>" in page.replace("<th>ID</th>", "") and "CWE-22, CWE-787" in page


def test_card_says_who_rated_the_severity():
    page = render_html(_report(
        _record("Own check", severity="high", severity_source="zhai-probe"),
        _record("Tool check", severity="medium", severity_source="nuclei"),
        _record("Unrated", severity=None, severity_source=None)))
    assert "severity rated by zhai-probe" in page and "severity from nuclei" in page
    assert page.count("severity rated by") + page.count("severity from") == 2


def test_unscanned_report_carries_a_warning():
    assert "Not scanned for secrets" in render_html(_report(_record(), content_scanning=False))
    assert "Not scanned for secrets" not in render_html(_report(_record()))


def test_incomplete_checks_taxonomy_and_approvals_sections():
    report = _report(
        _record(taxonomy=["OWASP-LLM01"]),
        taxonomy={"OWASP-LLM01": {"framework": "OWASP Top 10 for LLM Applications 2025",
                                  "name": "Prompt Injection", "count": 1, "findings": []}},
        incomplete_checks=[{"phase": "vulnscan", "target": "10.0.5.10", "titles": "nuclei ",
                            "reason": "request budget reached"}],
        unattended_approvals={"allowed": ["zap_active_scan"], "used": [
            {"step": "zap_active_scan", "approved_at": "2026-12-29T04:26:22+00:00",
             "description": "Active web scan", "phase": "webapp", "target": "10.0.5.10"}]},
    )
    page = render_html(report)
    assert "Checks that stopped early" in page and "request budget reached" in page
    assert "Prompt Injection" in page and "Active web scan" in page
    empty = render_html(_report(_record()))
    for heading in ("Checks that stopped early", "Risk lists", "High-impact steps"):
        assert heading not in empty


def test_load_report_rejects_other_files(tmp_path):
    bad_json = tmp_path / "a.json"
    bad_json.write_text("{nope")
    other = tmp_path / "b.json"
    other.write_text(json.dumps({"hello": 1}))
    for path in (bad_json, other):
        with pytest.raises(ReportError):
            load_report(path)


def test_write_html_report_next_to_the_json(tmp_path):
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=False)
    store.record(Finding("discovery", "staging.example.com", "Open port 22/tcp (ssh)", "lead"))
    report = store.write_report()
    out = write_html_report(report)
    assert out == html_path_for(report) == report.with_suffix(".html")
    page = out.read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>") and "Open port 22/tcp (ssh)" in page
    assert report.name in page
    if sys.platform != "win32":
        assert (out.stat().st_mode & 0o777) == 0o600
    # Writing again replaces the page; the JSON is never the output.
    assert write_html_report(report) == out
    with pytest.raises(ReportError):
        write_html_report(report, out_path=report)


def test_html_uses_the_redacted_report(tmp_path):
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    store.record(Finding("webapp", "staging.example.com", "Login form", "lead",
                         evidence={"password": "hunter2-very-secret"}))
    page = write_html_report(store.write_report()).read_text(encoding="utf-8")
    assert "hunter2-very-secret" not in page and "***REDACTED***" in page


def test_cli_html_from(tmp_path, capsys):
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=False)
    store.record(Finding("discovery", "staging.example.com", "Open port 22/tcp (ssh)", "lead"))
    report = store.write_report()
    missing = tmp_path / "missing.json"
    assert main(["--html-from", str(report)]) == 0
    assert f"HTML report: {report.with_suffix('.html')}" in capsys.readouterr().out
    assert main(["--html-from", str(missing), "--html-from", str(report)]) == 1
    captured = capsys.readouterr()
    assert f"Could not convert {missing}" in captured.err and "HTML report:" in captured.out


VALID_YAML = """\
engagement: {name: cli, authorized_by: Owner, authorization_ref: T-1}
scope: {domains: [staging.example.com]}
reporting: {evidence_dir: "%s", allow_unscanned_report: true}
"""


def _fake_run(self, now=None):
    self.evidence.record(Finding("discovery", "staging.example.com", "Open port 22/tcp (ssh)", "lead"))
    self.reporting.run([])
    return []


def test_cli_html_writes_the_page_after_a_run(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(agent_mod.Agent, "run", _fake_run)
    monkeypatch.setattr(agent_mod.Agent, "preflight", lambda self, strict=False: ([], []))
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "ev"))
    assert main(["--config", str(path), "--html"]) == 0
    report = report_file(tmp_path / "ev")
    html_file = report.with_suffix(".html")
    assert html_file.exists() and "Open port 22/tcp (ssh)" in html_file.read_text(encoding="utf-8")
    assert f"HTML report: {html_file}" in capsys.readouterr().out
    # Without --html, no page.
    assert main(["--config", str(path)]) == 0
    assert not report_file(tmp_path / "ev").with_suffix(".html").exists()


def test_cli_html_failure_keeps_the_exit_code(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(agent_mod.Agent, "run", _fake_run)
    monkeypatch.setattr(agent_mod.Agent, "preflight", lambda self, strict=False: ([], []))

    def fail(_report):
        raise OSError("disk full")

    monkeypatch.setattr(agent_mod, "write_html_report", fail)
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "ev"))
    assert main(["--config", str(path), "--html"]) == 0
    captured = capsys.readouterr()
    assert "could not write the HTML report: disk full" in captured.err
    assert "Report: " in captured.out and "Audit log: " in captured.out

