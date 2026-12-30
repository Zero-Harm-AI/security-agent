"""Infrastructure phase: consumes discovery's open ports, version-detects them."""

import logging
import subprocess

import pytest

from tests._helpers import make_config, make_deps
from zero_harm_ai_probe.components import infrastructure
from zero_harm_ai_probe.components.base import Finding
from zero_harm_ai_probe.components.infrastructure import InfrastructureComponent
from zero_harm_ai_probe.scope import ScopeError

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
    assert [f.title for f in findings] == ["Service detection not run: not approved"]
    [entry] = deps[4].incomplete_checks
    assert entry["reason"] == "Service detection not approved" and entry["target"] == "10.0.5.0/24"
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


# --- Hosts in scan output must belong to the scanned target -----------------------

def _sv_xml(*hosts: str) -> str:
    """nmap -sV output naming each host with an identified ssh service on 22."""
    body = "".join(
        f'<host><address addr="{h}" addrtype="{"ipv6" if ":" in h else "ipv4"}"/><ports>'
        '<port protocol="tcp" portid="22"><state state="open"/>'
        '<service name="ssh" product="OpenSSH" version="9.6"/></port>'
        "</ports></host>"
        for h in hosts
    )
    return f'<?xml version="1.0"?><nmaprun>{body}</nmaprun>'


@pytest.fixture
def nmap_output(monkeypatch):
    """Lets a test choose what nmap "returns"; records each command."""
    state = {"xml": NMAP_SV_XML, "calls": []}

    def run(cmd, **kwargs):
        state["calls"].append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=state["xml"], stderr="")

    monkeypatch.setattr(infrastructure.shutil, "which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr(infrastructure.subprocess, "run", run)
    return state


def _run_with_output(tmp_path, nmap_output, target, xml, *, excluded=None):
    nmap_output["xml"] = xml
    cfg = make_config(tmp_path, active_scanning=True, require_approval=False, excluded=excluded)
    deps = make_deps(cfg)
    _seed_discovery(deps[4], target, [22])
    warnings: list[str] = []

    class _Capture(logging.Handler):
        def emit(self, record):
            if record.levelno >= logging.WARNING:
                warnings.append(record.getMessage())

    deps[3].addHandler(_Capture())
    findings = InfrastructureComponent(*deps).run([target])
    services = [f for f in findings if "port" in f.evidence]  # per-service findings only
    return findings, services, warnings, deps[4]


@pytest.mark.parametrize(
    ("target", "xml_hosts", "excluded", "kept", "dropped"),
    [
        # CIDR target: an address outside the range is not ours.
        ("10.0.5.0/24", ["10.0.5.10", "192.168.1.5"], None, "10.0.5.10", "192.168.1.5"),
        # CIDR target: inside the range but excluded by the engagement.
        ("10.0.5.0/24", ["10.0.5.10", "10.0.5.99"], ["10.0.5.99"], "10.0.5.10", "10.0.5.99"),
        # Single-IP target: a neighbour in the same authorized range is still another host.
        ("10.0.5.10", ["10.0.5.10", "10.0.5.11"], None, "10.0.5.10", "10.0.5.11"),
        # Domain target: only the pinned address counts, even if another is in scope.
        ("staging.example.com", ["10.0.5.10", "10.0.5.11"], None, "10.0.5.10", "10.0.5.11"),
        # Domain target: cloud metadata address claimed by the output.
        ("staging.example.com", ["10.0.5.10", "169.254.169.254"], None, "10.0.5.10", "169.254.169.254"),
    ],
)
def test_out_of_scope_host_in_output_is_dropped(
    tmp_path, nmap_output, target, xml_hosts, excluded, kept, dropped
):
    findings, services, warnings, evidence = _run_with_output(
        tmp_path, nmap_output, target, _sv_xml(*xml_hosts), excluded=excluded
    )

    assert [f.evidence["host"] for f in services] == [kept]
    assert all(f.target == target for f in findings)  # findings keep the domain
    summary = findings[0]
    assert summary.title == "Service detection completed: 1 service(s) identified"
    assert summary.evidence["services"] == 1
    assert summary.evidence["out_of_scope_hosts"] == [f"{dropped}:22/tcp"]
    assert any(dropped in w and "out-of-scope" in w for w in warnings)
    # Nothing about the dropped host reaches the shared evidence store as a service.
    recorded = [f for f in evidence.findings if f.phase == "infrastructure"]
    assert not any(dropped in f.title for f in recorded)
    assert not any(
        isinstance(f.evidence, dict) and f.evidence.get("host") == dropped for f in recorded
    )


def test_in_scope_output_has_no_out_of_scope_key(tmp_path, nmap_output):
    findings, services, warnings, _ = _run_with_output(
        tmp_path, nmap_output, "10.0.5.0/24", _sv_xml("10.0.5.10", "10.0.5.20")
    )
    assert sorted(f.evidence["host"] for f in services) == ["10.0.5.10", "10.0.5.20"]
    assert "out_of_scope_hosts" not in findings[0].evidence
    assert warnings == []


def test_output_with_only_out_of_scope_hosts_records_no_services(tmp_path, nmap_output):
    findings, services, _, _ = _run_with_output(
        tmp_path, nmap_output, "staging.example.com", _sv_xml("10.0.5.11", "127.0.0.1")
    )
    assert services == []
    assert findings[0].title == "Service detection completed: 0 service(s) identified"
    assert findings[0].evidence["out_of_scope_hosts"] == ["10.0.5.11:22/tcp", "127.0.0.1:22/tcp"]


def test_unparseable_host_address_is_dropped(tmp_path, nmap_output):
    """A non-IP "address" in hostile output is never treated as a host."""
    xml = _sv_xml("10.0.5.10").replace(
        "</nmaprun>",
        '<host><address addr="evil.example.net" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>'
        "</ports></host></nmaprun>",
    )
    findings, services, _, _ = _run_with_output(tmp_path, nmap_output, "10.0.5.0/24", xml)
    assert [f.evidence["host"] for f in services] == ["10.0.5.10"]
    assert findings[0].evidence["out_of_scope_hosts"] == ["evil.example.net:22/tcp"]
