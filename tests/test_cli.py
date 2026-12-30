"""Probe preflight, wiring, abort handling, audit log, and the CLI."""

import json
import os
import stat
from datetime import datetime, timezone

import pytest

from tests._helpers import fake_resolver, make_config, report_file, timestamped_reports
from zero_harm_ai_probe import cli as cli_mod
from zero_harm_ai_probe import evidence as evidence_mod
from zero_harm_ai_probe.cli import Probe, main
from zero_harm_ai_probe.components.base import Finding
from zero_harm_ai_probe.config import EngagementConfig
from zero_harm_ai_probe.scope import ScopeError


def _probe(tmp_path, **kw) -> Probe:
    return Probe(make_config(tmp_path, **kw), resolver=fake_resolver())


def test_preflight_passes_for_valid_config(tmp_path):
    problems, _warnings = _probe(tmp_path).preflight()
    assert problems == []


def test_all_phases_are_wired(tmp_path):
    phases = {c.phase for c in _probe(tmp_path).components}
    assert phases == {"surface", "discovery", "infrastructure", "vulnscan", "webapp", "reporting"}


def test_run_completes_and_writes_report(tmp_path, monkeypatch):
    # Phases with nothing to do are skipped; reporting still writes a report.
    monkeypatch.setattr("sys.stdin", None)  # No human: discovery is denied.
    _probe(tmp_path).run()
    report = report_file(tmp_path / "evidence")
    assert report.exists()
    assert "findings" in json.loads(report.read_text())


def test_phases_turned_off_in_config_log_why_they_are_skipped(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr("sys.stdin", None)
    a = _probe(tmp_path)
    a.logger.addHandler(caplog.handler)  # The audit logger does not propagate.
    try:
        a.run()
    finally:
        a.logger.removeHandler(caplog.handler)
    messages = [r.getMessage() for r in caplog.records]
    assert "surface: skipping, turned off in the config (surface_discovery.enabled is false)" in messages
    assert "vulnscan: skipping, turned off in the config (vuln_scan.enabled is false)" in messages
    assert any(m.startswith("webapp: skipping, nothing configured") for m in messages)
    assert not any("not implemented" in m for m in messages)


def test_preflight_blocks_outside_time_window(tmp_path):
    a = _probe(tmp_path, time_windows=["2026-11-01T00:00Z/2026-11-03T00:00Z"])
    problems, _ = a.preflight(now=datetime(2026, 12, 1, tzinfo=timezone.utc))
    assert any("time window" in p for p in problems)


def test_run_aborts_outside_time_window_but_writes_report(tmp_path):
    a = _probe(tmp_path, time_windows=["2026-11-01T00:00Z/2026-11-03T00:00Z"])
    with pytest.raises(ScopeError):
        a.run(now=datetime(2026, 12, 1, tzinfo=timezone.utc))
    assert report_file(tmp_path / "evidence").exists()


def test_report_written_when_a_phase_hits_scope_error(tmp_path):
    a = _probe(tmp_path)

    def boom(targets):
        a.evidence.record(Finding("discovery", "10.0.5.9", "found before abort"))
        raise ScopeError("derived target out of scope")

    a.components[0].run = boom
    with pytest.raises(ScopeError):
        a.run()
    report = json.loads(report_file(tmp_path / "evidence").read_text())
    assert report["total"] == 1


def test_preflight_blocks_without_content_scanning(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence_mod, "_DETECTORS_AVAILABLE", False)
    monkeypatch.setattr(cli_mod, "detectors_available", lambda: False)
    cfg = make_config(tmp_path)
    cfg.reporting["allow_unscanned_report"] = False
    problems, _ = Probe(cfg, resolver=fake_resolver()).preflight()
    assert any("Content scanning is unavailable" in p for p in problems)

    cfg.reporting["allow_unscanned_report"] = True
    problems, warnings = Probe(cfg, resolver=fake_resolver()).preflight()
    assert problems == [] and any("Content scanning" in w for w in warnings)


def test_preflight_blocks_domain_resolving_to_excluded_ip(tmp_path):
    cfg = make_config(tmp_path, excluded=["10.0.5.1"])
    a = Probe(cfg, resolver=fake_resolver({"staging.example.com": ["10.0.5.1"]}))
    problems, _ = a.preflight()
    assert any("excluded" in p for p in problems)


def test_audit_log_follows_evidence_dir(tmp_path):
    _probe(tmp_path / "one")
    second = _probe(tmp_path / "two")
    second.logger.info("hello from two")
    assert "hello from two" in (tmp_path / "two" / "evidence" / "audit.log").read_text()
    assert "hello from two" not in (tmp_path / "one" / "evidence" / "audit.log").read_text()


def test_audit_log_is_redacted(tmp_path):
    pytest.importorskip("zero_harm_ai_detectors")
    a = _probe(tmp_path)
    a.logger.info("contact %s", "john@example.com")
    assert "john@example.com" not in (tmp_path / "evidence" / "audit.log").read_text()


# --- CLI ---------------------------------------------------------------------

VALID_YAML = """\
engagement: {name: cli, authorized_by: Owner, authorization_ref: T-1}
scope: {domains: [staging.example.com]}
reporting: {evidence_dir: "%s", allow_unscanned_report: true}
"""


def test_cli_missing_config(tmp_path):
    assert main(["--config", str(tmp_path / "nope.yaml")]) == 2


def test_cli_invalid_config(tmp_path, capsys):
    path = tmp_path / "e.yaml"
    path.write_text("scope: {domain: [x]}\n")
    assert main(["--config", str(path)]) == 1
    assert "Invalid config" in capsys.readouterr().err


def test_cli_preflight_failure(tmp_path, capsys):
    path = tmp_path / "e.yaml"
    path.write_text("scope: {domains: [staging.example.com]}\n")
    assert main(["--config", str(path)]) == 1
    assert "Refusing to run" in capsys.readouterr().err


def test_cli_dry_run(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(
        cli_mod.ScopeGuard, "resolution_problems", lambda self, resolver: ([], [])
    )
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "ev"))
    assert main(["--config", str(path), "--dry-run"]) == 0
    assert "Preflight OK" in capsys.readouterr().out


def _fake_run(self, now=None):
    self.evidence.record(Finding("discovery", "staging.example.com", "Open port 22/tcp (ssh)", "lead"))
    self.reporting.run([])
    return []


def test_cli_prints_report_and_audit_log_paths(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli_mod.Probe, "run", _fake_run)
    monkeypatch.setattr(cli_mod.Probe, "preflight", lambda self, strict=False: ([], []))
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "ev"))
    assert main(["--config", str(path)]) == 0
    out = capsys.readouterr().out
    report = report_file(tmp_path / "ev")
    assert f"Report: {report}" in out
    assert f"Audit log: {tmp_path / 'ev' / 'audit.log'}" in out


def test_cli_evidence_dir_overrides_config(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli_mod.Probe, "run", _fake_run)
    monkeypatch.setattr(cli_mod.Probe, "preflight", lambda self, strict=False: ([], []))
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "from-config"))
    other = tmp_path / "from-cli"
    assert main(["--config", str(path), "--evidence-dir", str(other)]) == 0
    report = report_file(other)
    assert report.exists() and (other / "audit.log").exists()
    assert not (tmp_path / "from-config").exists()
    assert f"Report: {report}" in capsys.readouterr().out
    # A second run in the same folder gets its own report; the first is kept.
    assert main(["--config", str(path), "--evidence-dir", str(other)]) == 0
    reports = timestamped_reports(other)
    assert len(reports) == 2 and reports[0] == report


def test_cli_rejects_empty_evidence_dir(tmp_path, capsys):
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "ev"))
    assert main(["--config", str(path), "--evidence-dir", " "]) == 1
    assert "Invalid --evidence-dir" in capsys.readouterr().err


def test_init_writes_starter_config_that_loads(tmp_path, capsys):
    target = tmp_path / "new" / "engagement.yaml"
    assert main(["--init", "--config", str(target)]) == 0
    assert target.read_text(encoding="utf-8") == cli_mod.starter_config()
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
    cfg = EngagementConfig.load(target)
    assert cfg.permissions.active_scanning is False
    assert cfg.scope.domains == []
    assert f"--config {target} --dry-run" in capsys.readouterr().out


def test_init_never_overwrites(tmp_path, capsys):
    target = tmp_path / "engagement.yaml"
    target.write_text("mine", encoding="utf-8")
    assert main(["--init", "--config", str(target)]) == 1
    assert target.read_text(encoding="utf-8") == "mine"
    assert "Not overwriting" in capsys.readouterr().err


def test_missing_config_points_to_init(tmp_path, capsys):
    assert main(["--config", str(tmp_path / "nope.yaml")]) == 2
    assert "zhai-probe --init" in capsys.readouterr().err



def test_version_matches_package_metadata(capsys):
    from importlib.metadata import version

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"zhai-probe {version('zero-harm-ai-probe')}"


def _denied_run(self, now=None):
    from zero_harm_ai_probe.approval import ActionRequest
    self.approval.request(ActionRequest("discovery", "staging.example.com", "scan"))
    self.reporting.run([])
    return []


def test_cli_exits_3_and_warns_when_nothing_was_scanned(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", None)  # like `< /dev/null`: nobody can answer
    monkeypatch.setattr(cli_mod.Probe, "run", _denied_run)
    monkeypatch.setattr(cli_mod.Probe, "preflight", lambda self, strict=False: ([], []))
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "ev"))
    assert main(["--config", str(path)]) == 3
    err = capsys.readouterr().err
    assert "stdin is not a terminal" in err
    assert "Nothing was scanned: all 1 step(s) that asked for approval were refused" in err
    audit = (tmp_path / "ev" / "audit.log").read_text()
    assert "(no terminal to ask; denied)" in audit and "Nothing was scanned" in audit
    assert report_file(tmp_path / "ev").exists()  # the report is still written


def test_cli_exits_0_when_some_steps_ran(tmp_path, capsys, monkeypatch):
    answers = iter(["n", "y"])

    def run(self, now=None):
        from zero_harm_ai_probe.approval import ActionRequest
        self.approval._prompt_fn = lambda _b: next(answers)  # a person says no, then yes
        for _ in range(2):
            self.approval.request(ActionRequest("discovery", "staging.example.com", "scan"))
        self.reporting.run([])
        return []

    monkeypatch.setattr(cli_mod.Probe, "run", run)
    monkeypatch.setattr(cli_mod.Probe, "preflight", lambda self, strict=False: ([], []))
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "ev"))
    assert main(["--config", str(path)]) == 0
    assert "Nothing was scanned" not in capsys.readouterr().err
