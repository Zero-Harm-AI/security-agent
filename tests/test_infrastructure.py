"""Infrastructure phase: consumes discovery's open ports, version-detects them."""

import logging
import subprocess

import pytest

from security_agent.components import infrastructure
from security_agent.components.base import Finding
from security_agent.components.infrastructure import InfrastructureComponent
from security_agent.scope import ScopeError
from tests._helpers import make_config, make_deps

# nmap -sV output: 22 is identified (product+version), 443 is open but unidentified.
NMAP_SV_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.5.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
    </ports>
  </host>
</nmaprun>
"""


@pytest.fixture
def fake_nmap(monkeypatch):
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=NMAP_SV_XML, stderr="")

    monkeypatch.setattr(infrastructure.shutil, "which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr(infrastructure.subprocess, "run", run)
    return calls


def _seed_discovery(evidence, target, ports):
    """Record the kind of findings discovery leaves behind: one summary + one per port."""
    evidence.record(Finding(
        phase="discovery", target=target,
        title=f"Discovery scan completed: {len(ports)} open port(s)",
        evidence={"open_ports": len(ports)},  # summary: no "port" key
    ))
    for p in ports:
        evidence.record(Finding(
            phase="discovery", target=target, title=f"Open port 10.0.5.10:{p}/tcp",
            evidence={"host": "10.0.5.10", "port": p, "protocol": "tcp"},
        ))


def test_no_discovery_ports_is_a_noop(tmp_path, fake_nmap):
    cfg = make_config(tmp_path, active_scanning=True, require_approval=False)
    findings = InfrastructureComponent(*make_deps(cfg)).run(["10.0.5.0/24"])
    assert findings == []
    assert fake_nmap == []  # nothing to fingerprint, so nmap never runs


def test_version_scan_targets_only_discovered_ports(tmp_path, fake_nmap):
    cfg = make_config(tmp_path, active_scanning=True, require_approval=False)
    deps = make_deps(cfg)
    _seed_discovery(deps[4], "10.0.5.0/24", [443, 22])  # unsorted on purpose
    findings = InfrastructureComponent(*deps).run(["10.0.5.0/24"])

    assert len(fake_nmap) == 1
    cmd = fake_nmap[0]
    assert "-sV" in cmd
    assert cmd[cmd.index("-p") + 1] == "22,443"   # sorted, only the open ports
    assert cmd[-1] == "10.0.5.0/24"
    summary = findings[0]
    assert summary.title.startswith("Service detection completed: 1 service(s) identified")
    services = [f for f in findings if f.title.startswith("Service ")]
    assert "Service 10.0.5.10:22/tcp: ssh OpenSSH 9.6" in [f.title for f in services]


def test_services_are_logged(tmp_path, fake_nmap):
    cfg = make_config(tmp_path, active_scanning=True, require_approval=False)
    deps = make_deps(cfg)
    _seed_discovery(deps[4], "10.0.5.0/24", [22, 443])
    messages: list[str] = []

    class _Capture(logging.Handler):
        def emit(self, record):
            messages.append(record.getMessage())

    deps[3].addHandler(_Capture())
    InfrastructureComponent(*deps).run(["10.0.5.0/24"])
    text = "\n".join(messages)
    assert "identified 1 of 2 service(s)" in text
    assert "Service 10.0.5.10:22/tcp: ssh OpenSSH 9.6" in text


def test_unapproved_scan_is_skipped(tmp_path, fake_nmap):
    cfg = make_config(tmp_path, active_scanning=False, require_approval=True)
    deps = make_deps(cfg, auto_yes=False)  # no human => fail closed
    _seed_discovery(deps[4], "10.0.5.0/24", [22])
    findings = InfrastructureComponent(*deps).run(["10.0.5.0/24"])
    assert findings == []
    assert fake_nmap == []


def test_option_like_target_is_refused(tmp_path):
    comp = InfrastructureComponent(*make_deps(make_config(tmp_path)))
    with pytest.raises(ValueError):
        comp.build_command("-oG/tmp/x", [22])


def test_out_of_scope_target_aborts(tmp_path, fake_nmap):
    cfg = make_config(tmp_path, active_scanning=True, require_approval=False)
    deps = make_deps(cfg)
    _seed_discovery(deps[4], "8.8.8.8", [22])  # not in scope
    with pytest.raises(ScopeError):
        InfrastructureComponent(*deps).run(["8.8.8.8"])


def test_nmap_missing_records_inconclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(infrastructure.shutil, "which", lambda _name: None)
    cfg = make_config(tmp_path, active_scanning=True, require_approval=False)
    deps = make_deps(cfg)
    _seed_discovery(deps[4], "10.0.5.0/24", [22])
    findings = InfrastructureComponent(*deps).run(["10.0.5.0/24"])
    assert findings[0].confidence == "inconclusive"
    assert findings[0].evidence["planned_command"][0] == "nmap"
