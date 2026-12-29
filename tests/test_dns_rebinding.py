"""DNS rebinding between the scope check and the scan.

A domain's owner controls its DNS. A rebinding server answers each lookup
differently (zero TTL): an in-scope address when the agent checks, then
127.0.0.1, 169.254.169.254, or a 10.x host when the scanner looks the name up
again. These tests use a resolver that changes its answer on every call and
assert that nmap only ever receives addresses that were checked, never the
name, and that the domain name is kept in findings and the report.
"""

from __future__ import annotations

import ipaddress
import subprocess

import pytest

from tests._helpers import STAGING_IP, fake_resolver, make_config, make_deps, report_file, sequence_resolver
from zero_harm_ai_probe.agent import Agent
from zero_harm_ai_probe.components import discovery, infrastructure
from zero_harm_ai_probe.components.base import Finding
from zero_harm_ai_probe.components.discovery import DiscoveryComponent
from zero_harm_ai_probe.components.infrastructure import InfrastructureComponent
from zero_harm_ai_probe.config import Scope
from zero_harm_ai_probe.scope import ScopeGuard

DOMAIN = "staging.example.com"
# Answers a rebinding server might switch to: loopback, cloud metadata, a private
# host outside the IP scope, "any", and their IPv6 counterparts.
EVIL = [
    "127.0.0.1", "169.254.169.254", "10.9.9.9",
    "0.0.0.0",  # noqa: S104 (a DNS answer here, not a bind address)
    "::1", "fe80::1", "fd00::1",
]
PUBLIC_V4 = "93.184.216.34"         # Globally routable, outside the configured ranges.
PUBLIC_V6 = "2606:4700:4700::1111"


def _xml_for(host: str, port: int = 443) -> str:
    kind = "ipv6" if ":" in host else "ipv4"
    return (
        f'<?xml version="1.0"?><nmaprun><host><address addr="{host}" addrtype="{kind}"/>'
        f'<ports><port protocol="tcp" portid="{port}"><state state="open"/>'
        f'<service name="https" product="nginx" version="1.25"/></port></ports></host></nmaprun>'
    )


@pytest.fixture
def nmap(monkeypatch):
    """Fake nmap for both phases. It reports an open port on each address it was
    given (or on STAGING_IP for a CIDR), and records every argv."""
    calls: list[list[str]] = []

    def run(cmd, **_kwargs):
        calls.append(list(cmd))
        last = cmd[-1]
        host = STAGING_IP if "/" in last else last
        return subprocess.CompletedProcess(cmd, 0, stdout=_xml_for(host), stderr="")

    for module in (discovery, infrastructure):
        monkeypatch.setattr(module.shutil, "which", lambda _name: "/usr/bin/nmap")
        monkeypatch.setattr(module.subprocess, "run", run)
    return calls


def _cfg(tmp_path, **kw):
    return make_config(tmp_path, active_scanning=True, require_approval=False, **kw)


def _assert_only_checked_addresses(calls: list[list[str]], allowed: set[str]) -> None:
    for cmd in calls:
        assert DOMAIN not in " ".join(cmd), cmd  # nmap never gets the name to resolve
        assert "-n" in cmd, cmd                  # ...and does no reverse DNS either
        for word in cmd:
            try:
                addr = ipaddress.ip_address(word)
            except ValueError:
                continue
            assert str(addr) in allowed, cmd


# --- ScopeGuard.pin -----------------------------------------------------------


def _guard(resolver, **scope):
    base = {"domains": [DOMAIN], "ip_ranges": ["10.0.5.0/24"], "excluded": ["10.0.5.1"]}
    base.update(scope)
    return ScopeGuard(Scope(**base), resolver=resolver)


def test_ip_and_cidr_targets_are_not_resolved():
    def no_dns(_name):
        raise AssertionError("an IP target must not trigger a DNS lookup")

    guard = _guard(no_dns)
    assert guard.pin("10.0.5.0/24").addresses == ("10.0.5.0/24",)
    assert guard.pin("10.0.5.7").addresses == ("10.0.5.7",)


@pytest.mark.parametrize("evil", [*EVIL, "10.0.5.1"])
def test_internal_or_excluded_answers_are_refused(evil):
    pinned = _guard(fake_resolver({DOMAIN: [evil]})).pin(DOMAIN)
    assert pinned.addresses == ()
    assert [addr for addr, _reason in pinned.refused] == [evil]


def test_each_record_is_checked_on_its_own():
    answers = [STAGING_IP, "169.254.169.254", PUBLIC_V4, "10.0.5.1", "127.0.0.1"]
    pinned = _guard(fake_resolver({DOMAIN: answers})).pin(DOMAIN)
    assert set(pinned.addresses) == {STAGING_IP, PUBLIC_V4}
    assert {a for a, _ in pinned.refused} == {"169.254.169.254", "10.0.5.1", "127.0.0.1"}
    assert set(pinned.resolved) == set(answers)


def test_internal_address_is_allowed_when_the_ip_scope_covers_it():
    # A lab engagement that authorizes loopback explicitly may scan a name for it.
    guard = _guard(fake_resolver({DOMAIN: ["127.0.0.1"]}), ip_ranges=["127.0.0.1"], excluded=[])
    assert guard.pin(DOMAIN).addresses == ("127.0.0.1",)


def test_resolution_failure_pins_nothing():
    pinned = _guard(fake_resolver()).pin(DOMAIN)
    assert pinned.addresses == () and pinned.error


# --- Discovery ------------------------------------------------------------------


def test_build_command_refuses_a_bare_hostname(tmp_path):
    comp = DiscoveryComponent(*make_deps(_cfg(tmp_path)))
    with pytest.raises(ValueError):
        comp.build_command(DOMAIN)
    with pytest.raises(ValueError):
        comp.build_command(DOMAIN, addresses=[DOMAIN])
    with pytest.raises(ValueError):
        comp.build_command(DOMAIN, addresses=[STAGING_IP, PUBLIC_V6])  # one family per run


def test_safe_check_then_internal_answer_is_never_scanned(tmp_path, nmap):
    """The rebinding attack: preflight sees a safe address, the scan-time
    lookup returns loopback. Nothing is scanned."""
    resolver = sequence_resolver([STAGING_IP], ["127.0.0.1"])
    deps = make_deps(_cfg(tmp_path), resolver=resolver)
    blocking, _warnings = deps[0].resolution_problems()  # preflight: looks fine
    assert blocking == []

    findings = DiscoveryComponent(*deps).run([DOMAIN])
    assert nmap == []
    titles = [f.title for f in findings]
    assert f"Resolved address refused: {DOMAIN} -> 127.0.0.1 (not scanned)" in titles
    assert any(t.startswith("Discovery not run:") for t in titles)
    assert all(f.confidence == "inconclusive" and "port" not in f.evidence for f in findings)


def test_scan_uses_the_checked_address_even_if_dns_changes_later(tmp_path, nmap):
    """The scan-time lookup is safe; the next one would be hostile. nmap gets
    the checked IP, so a later answer has nowhere to go."""
    resolver = sequence_resolver([STAGING_IP], *[[e] for e in EVIL])
    findings = DiscoveryComponent(*make_deps(_cfg(tmp_path), resolver=resolver)).run([DOMAIN])

    assert resolver.calls == [DOMAIN]  # resolved exactly once for the whole phase
    assert len(nmap) == 1 and nmap[0][-1] == STAGING_IP
    _assert_only_checked_addresses(nmap, {STAGING_IP})
    # The report still names the authorized domain.
    assert {f.target for f in findings} == {DOMAIN}
    assert findings[0].evidence["scanned_addresses"] == [STAGING_IP]
    assert "Open port 10.0.5.10:443/tcp (https nginx 1.25)" in [f.title for f in findings]


def test_only_records_that_pass_are_scanned(tmp_path, nmap):
    answers = [STAGING_IP, "169.254.169.254", "10.0.5.11", "10.0.5.1"]
    deps = make_deps(_cfg(tmp_path, excluded=["10.0.5.1"]), resolver=fake_resolver({DOMAIN: answers}))
    findings = DiscoveryComponent(*deps).run([DOMAIN])

    assert len(nmap) == 1
    assert nmap[0][-2:] == ["10.0.5.10", "10.0.5.11"]
    _assert_only_checked_addresses(nmap, {"10.0.5.10", "10.0.5.11"})
    refused = {f.evidence["refused_address"] for f in findings if f.title.startswith("Resolved address")}
    assert refused == {"169.254.169.254", "10.0.5.1"}


def test_ipv4_and_ipv6_records_get_one_scan_each(tmp_path, nmap):
    deps = make_deps(_cfg(tmp_path), resolver=fake_resolver({DOMAIN: [PUBLIC_V6, STAGING_IP]}))
    findings = DiscoveryComponent(*deps).run([DOMAIN])

    assert [cmd[-1] for cmd in nmap] == [STAGING_IP, PUBLIC_V6]
    assert "-6" not in nmap[0] and "-6" in nmap[1]
    artifacts = {f.evidence["artifact"] for f in findings if "artifact" in f.evidence}
    assert len(artifacts) == 2 and any("-ipv6-" in a for a in artifacts)


def test_output_host_outside_the_pinned_set_is_not_acted_on(tmp_path, monkeypatch):
    """nmap was given 10.0.5.10 only; output claiming 10.0.5.20 is a claim, even
    though 10.0.5.20 is in the IP scope."""
    monkeypatch.setattr(discovery.shutil, "which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr(
        discovery.subprocess, "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout=_xml_for("10.0.5.20"), stderr=""),
    )
    findings = DiscoveryComponent(*make_deps(_cfg(tmp_path))).run([DOMAIN])
    flagged = [f for f in findings if f.title.startswith("Out-of-scope host")]
    assert [f.evidence["candidate_host"] for f in flagged] == ["10.0.5.20"]
    assert not any("port" in f.evidence for f in flagged)


# --- Infrastructure ---------------------------------------------------------------


def _seed(evidence, port=443):
    evidence.record(Finding(
        phase="discovery", target=DOMAIN, title=f"Open port {STAGING_IP}:{port}/tcp",
        evidence={"host": STAGING_IP, "port": port, "protocol": "tcp"},
    ))


def test_infrastructure_repins_and_refuses_a_rebound_name(tmp_path, nmap):
    """Discovery scanned a safe address; by the time infrastructure runs the
    name points at cloud metadata. Infrastructure checks its own lookup."""
    deps = make_deps(_cfg(tmp_path), resolver=fake_resolver({DOMAIN: ["169.254.169.254"]}))
    _seed(deps[4])
    findings = InfrastructureComponent(*deps).run([DOMAIN])
    assert nmap == []
    assert any(f.title == f"Resolved address refused: {DOMAIN} -> 169.254.169.254 (not scanned)"
               for f in findings)


def test_infrastructure_scans_the_pinned_address(tmp_path, nmap):
    resolver = sequence_resolver([STAGING_IP], ["127.0.0.1"])
    deps = make_deps(_cfg(tmp_path), resolver=resolver)
    _seed(deps[4])
    findings = InfrastructureComponent(*deps).run([DOMAIN])

    assert len(nmap) == 1
    cmd = nmap[0]
    assert "-sV" in cmd and cmd[cmd.index("-p") + 1] == "443" and cmd[-1] == STAGING_IP
    _assert_only_checked_addresses(nmap, {STAGING_IP})
    assert findings[0].target == DOMAIN
    assert findings[0].evidence["scanned_addresses"] == [STAGING_IP]


# --- Whole pipeline -------------------------------------------------------------


def test_rebinding_after_preflight_never_reaches_nmap(tmp_path, monkeypatch, nmap):
    """End to end: preflight and discovery get a safe answer, infrastructure's
    lookup gets loopback. The domain is fingerprinted by nobody, nmap never sees
    127.0.0.1, and the report keeps the domain name."""
    monkeypatch.setattr("sys.stdin", None)
    resolver = sequence_resolver([STAGING_IP], [STAGING_IP], ["127.0.0.1"])
    agent = Agent(_cfg(tmp_path), resolver=resolver)
    problems, _warnings = agent.preflight()
    assert problems == []
    agent.run()

    _assert_only_checked_addresses(nmap, {STAGING_IP})
    assert resolver.calls == [DOMAIN, DOMAIN, DOMAIN]  # preflight, discovery, infrastructure
    sv_args = [cmd[-1] for cmd in nmap if "-sV" in cmd and "--top-ports" not in cmd]
    assert sv_args == ["10.0.5.0/24"]  # the domain's -sV scan was refused
    report = report_file(tmp_path / "evidence").read_text()
    assert f"Resolved address refused: {DOMAIN} -> 127.0.0.1 (not scanned)" in report
