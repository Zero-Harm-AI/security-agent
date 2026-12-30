"""Asset discovery and mapping.

Implements a conservative Nmap-based discovery pass. Every target is checked
against the ScopeGuard first, and excluded addresses inside a range are passed
to nmap as ``--exclude``. A port scan is active scanning, so it runs only when
the engagement permits ``active_scanning`` or a human approves it.

Nmap writes XML to stdout. The raw XML is saved as an evidence artifact and
parsed into one summary finding plus one ``lead`` per open port, so later
phases can consume structured results. The nmap command is built here so it
can be inspected and tested without executing anything.

Domain targets are resolved once and nmap is given the checked IP addresses,
never the name (see ``build_command`` and ``ScopeGuard.pin``).
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Collection, Iterable
from datetime import datetime, timezone
from typing import Any

from ..approval import ActionRequest
from ..config import parse_network
from .base import Component, Finding

_SCAN_TIMEOUT_SECONDS = 300


def _valid_port(value: str | None) -> int | None:
    """Return ``value`` as a TCP/UDP port number, or None if it is not one."""
    try:
        port = int(value or "")
    except ValueError:
        return None
    return port if 1 <= port <= 65535 else None


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    """Return one dict per open port in nmap ``-oX`` output.

    Ports whose ``portid`` is not a number from 1 to 65535 are skipped, so text
    in the output can never become part of a later ``-p`` argument.

    Raises ``ET.ParseError`` if the output is not XML.
    """
    root = ET.fromstring(xml_text)
    ports: list[dict[str, Any]] = []
    for host in root.iter("host"):
        address = next(
            (a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")),
            None,
        )
        hostname_el = host.find("hostnames/hostname")
        hostname = hostname_el.get("name") if hostname_el is not None else None
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = _valid_port(port.get("portid"))
            if portid is None:
                continue
            service = port.find("service")
            svc = service.attrib if service is not None else {}
            ports.append({
                "host": address,
                "hostname": hostname,
                "port": portid,
                "protocol": port.get("protocol"),
                "service": svc.get("name"),
                "product": svc.get("product"),
                "version": svc.get("version"),
                # Free text such as "(Unix) OpenSSL/1.0.2k PHP/7.4.3": the version check reads it.
                "extrainfo": svc.get("extrainfo"),
                "tunnel": svc.get("tunnel"),
            })
    return ports


def address_groups(addresses: Iterable[str]) -> list[list[str]]:
    """Split pinned scan addresses by IP version, IPv4 first.

    One nmap run scans one address family (IPv6 needs ``-6``), so a domain
    with both A and AAAA records becomes two scans.
    """
    groups: dict[int, list[str]] = {}
    for addr in addresses:
        net = parse_network(addr)
        if net is None:
            raise ValueError(f"Not an IP or CIDR: {addr!r}")
        groups.setdefault(net.version, []).append(addr)
    return [groups[v] for v in sorted(groups)]


def nmap_scan_args(target: str, addresses: list[str] | None) -> list[str]:
    """Return the flags and target arguments that end an nmap argv.

    DNS rebinding: when the target is a domain, ``ScopeGuard.require`` approved
    the *name*, and ``ScopeGuard.pin`` resolved it and checked each address.
    If nmap were given the name it would resolve it again on its own, and a
    hostile DNS server (short TTL, answer changes per query) could hand it
    127.0.0.1, 169.254.169.254, or a 10.x address on that second lookup: the
    check and the scan would see different hosts. So nmap only ever receives
    the literal addresses that were checked; a bare hostname is refused here.

    ``-n`` turns off nmap's reverse-DNS lookups too. With literal IPs nmap has
    no reason to touch DNS at all, and PTR answers are target-controlled text
    (the A2 tests use a PTR of ``metadata.google.internal``) plus DNS traffic
    that the scan's rate limit does not cover. The domain name the tester
    authorized is kept in the finding's ``target`` instead.
    """
    if target.startswith("-"):
        # Config validation rejects these too; never let a target become an option.
        raise ValueError(f"Refusing option-like target {target!r}")
    scan = list(addresses) if addresses is not None else [target]
    if not scan:
        raise ValueError(f"No addresses to scan for {target!r}")
    groups = address_groups(scan)  # Raises on a hostname: pin it first.
    if len(groups) != 1:
        raise ValueError("One nmap run scans one IP version; split with address_groups()")
    family = ["-6"] if ":" in scan[0] else []  # Only IPv6 addresses contain a colon.
    return ["-n", *family, *scan]


class DiscoveryComponent(Component):
    phase = "discovery"
    required_tools = ("nmap",)

    def host_in_target(
        self, target: str, host: str | None, pinned: Collection[str] | None = None
    ) -> bool:
        """True if a host reported in scan output belongs to the scanned target.

        Scan output is target content (rule 4 of the plan-then-execute design in
        docs/HOW-IT-WORKS.md): an address it names is only a candidate.

        - IP or CIDR target: the address must fall inside the target and pass
          the ScopeGuard.
        - Domain target scanned through ``pinned`` addresses: the host must be
          one of them. nmap was only given those, so any other address in the
          output is a claim, not a result.
        - Domain target without ``pinned`` (older callers): the address is
          refused if excluded, or if it is a loopback, link-local, or
          unspecified address the IP scope does not explicitly cover.
        """
        if host is None:
            return True
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        net = parse_network(target)
        if net is not None:
            return addr.version == net.version and addr in net and self.scope.is_in_scope(host)
        if pinned is not None:
            return addr in {ipaddress.ip_address(p) for p in pinned}
        if self.scope.excluded_within(host):
            return False
        if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
            return self.scope.is_in_scope(host)
        return True

    def build_command(
        self, target: str, exclude: list[str] | None = None, addresses: list[str] | None = None
    ) -> list[str]:
        """Build a conservative nmap command for one target.

        Defaults to a quiet, host-friendly scan. Version detection is added
        only when the engagement explicitly permits active scanning.

        ``addresses`` are the pinned IPs to scan (from ``ScopeGuard.pin``);
        without them ``target`` must itself be an IP or CIDR. A domain name
        never reaches nmap, which is what closes DNS rebinding between the
        scope check and the scan (see ``nmap_scan_args``).
        """
        scan_args = nmap_scan_args(target, addresses)
        rate = max(1, int(self.config.scope.rate_limit_rps))
        cmd = [
            "nmap",
            "-Pn",                       # Don't ping; many hosts block it.
            "-T2",                       # Polite timing.
            "--top-ports", "100",
            "--max-rate", str(rate),
            "-oX", "-",                  # Structured XML on stdout.
        ]
        if self.config.permissions.active_scanning:
            cmd += ["-sV", "--version-light"]
        if exclude:
            cmd += ["--exclude", ",".join(exclude)]
        cmd += scan_args
        return cmd

    def run(self, targets: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        for target in targets:
            # Fail closed: never touch anything outside the authorized scope.
            exclude = self.scope.require(target)
            # Resolve a domain exactly once, here, and scan only the addresses
            # that pass the check. This lookup is the one that counts: the
            # preflight lookup may be stale, and nmap never sees the name, so
            # a rebinding DNS server gets no second chance to change the answer.
            pinned, new = self.pin_target(target)

            for group in address_groups(pinned.addresses):
                cmd = self.build_command(target, exclude, addresses=group)
                request = ActionRequest(
                    phase=self.phase,
                    target=target,
                    description=f"Run discovery scan: {' '.join(cmd)}",
                    high_impact=False,
                    permitted=self.config.permissions.active_scanning,
                )
                if not self.approval.request(request):
                    self.logger.info("discovery: skipped %s (not approved)", target)
                    self.mark_incomplete(re.escape("Open port "), "Discovery scan not approved",
                                         target=target)
                    new.append(Finding(
                        phase=self.phase, target=target,
                        title="Discovery not run: not approved",
                        confidence="inconclusive",
                        evidence={"planned_command": cmd},
                    ))
                    continue

                if shutil.which("nmap") is None:
                    self.logger.warning(
                        "discovery: nmap not installed; recording inconclusive for %s", target
                    )
                    new.append(Finding(
                        phase=self.phase, target=target,
                        title="Discovery not run: nmap unavailable",
                        confidence="inconclusive",
                        evidence={"planned_command": cmd},
                    ))
                else:
                    self.logger.info("discovery: running %s", " ".join(cmd))
                    new += self._run_scan(target, cmd, group if pinned.is_domain else None)
            for finding in new:
                self.evidence.record(finding)
            findings.extend(new)
        return findings

    def _run_scan(self, target: str, cmd: list[str], pinned: list[str] | None = None) -> list[Finding]:
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=_SCAN_TIMEOUT_SECONDS, check=False,
            )
        except subprocess.TimeoutExpired:
            self.logger.error("discovery: scan timed out for %s", target)
            return [Finding(
                phase=self.phase, target=target,
                title="Discovery scan timed out",
                confidence="inconclusive",
                evidence={"command": cmd, "timeout_seconds": _SCAN_TIMEOUT_SECONDS},
            )]
        except OSError as exc:
            self.logger.error("discovery: could not run nmap for %s: %s", target, exc)
            return [Finding(
                phase=self.phase, target=target,
                title="Discovery scan failed to start",
                confidence="inconclusive",
                evidence={"command": cmd, "error": str(exc)},
            )]

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        family = "-ipv6" if "-6" in cmd else ""
        artifact = self.evidence.save_artifact(f"nmap-{target}{family}-{stamp}.xml", proc.stdout)
        self.logger.info("discovery: nmap exited %s; raw output saved to %s", proc.returncode, artifact)
        summary_evidence: dict[str, Any] = {
            "command": cmd,
            "returncode": proc.returncode,
            "artifact": str(artifact),
            "stderr": proc.stderr[:2000],
        }
        if pinned is not None:
            summary_evidence["scanned_addresses"] = list(pinned)
        try:
            open_ports = parse_nmap_xml(proc.stdout)
        except ET.ParseError as exc:
            self.logger.error("discovery: could not parse nmap XML for %s: %s", target, exc)
            summary_evidence["parse_error"] = str(exc)
            return [Finding(
                phase=self.phase, target=target,
                title="Discovery scan output could not be parsed",
                confidence="inconclusive",
                evidence=summary_evidence,
            )]

        summary_evidence["open_ports"] = len(open_ports)
        # Log the result so it reaches the audit log (and the console),
        # not just the report.
        self.logger.info("discovery: %s has %d open port(s)", target, len(open_ports))
        findings = [Finding(
            phase=self.phase, target=target,
            title=f"Discovery scan completed: {len(open_ports)} open port(s)",
            summary=True,
            confidence="lead" if proc.returncode == 0 else "inconclusive",
            evidence=summary_evidence,
        )]
        for p in open_ports:
            label = f"{p['host']}:{p['port']}/{p['protocol']}"
            if not self.host_in_target(target, p["host"], pinned):
                # Recorded for the tester, never acted on: no "port" key, so the
                # infrastructure phase does not pick it up.
                self.logger.warning("discovery: scan output names out-of-scope host %s; not acted on", label)
                findings.append(Finding(
                    phase=self.phase, target=target,
                    title=f"Out-of-scope host in scan output: {label} (not acted on)",
                    confidence="inconclusive",
                    evidence={
                        "candidate_host": p["host"],
                        "candidate_hostname": p["hostname"],
                        "reported_port": p["port"],
                        "reason": "address is outside the scanned target or the authorized scope",
                    },
                ))
                continue
            service = " ".join(x for x in (p["service"], p["product"], p["version"]) if x)
            title = f"Open port {label}" + (f" ({service})" if service else "")
            self.logger.info("discovery: %s", title)
            findings.append(Finding(
                phase=self.phase, target=target,
                title=title,
                confidence="lead",
                severity="info",  # A fact about the target, not a problem by itself.
                evidence=p,
            ))
        return findings
