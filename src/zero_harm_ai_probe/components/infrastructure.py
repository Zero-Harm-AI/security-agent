"""Network and infrastructure exposure.

Step after discovery: fingerprint the service and version behind each open port
discovery already found. Discovery answers "what's open"; this phase answers
"what's running, and which version" -- the input a tester needs before mapping a
service to known weaknesses.

It consumes discovery's open-port findings from the shared evidence store (no
re-scan of every port), then runs a focused nmap version-detection scan
(``-sV``) against only those ports, per in-scope target. Version probing is
active scanning, so each scan goes through the approval gate exactly like
discovery: it runs only when the engagement permits ``active_scanning`` or a
human approves. Results are parsed into one finding per identified service and
logged, so they reach the audit log as the run goes.

Like discovery, a domain target is resolved once at scan time and nmap is given
the checked IP addresses, never the name (see ``discovery.nmap_scan_args``).

Scan output is target content, so every host it reports is checked with the same
rule discovery uses (``DiscoveryComponent.host_in_target``). A host outside the
scanned target is dropped, logged as a warning to the audit log, and listed in
the summary finding's ``out_of_scope_hosts``; no service finding is recorded for it.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from ..approval import ActionRequest
from .base import Component, Finding
from .discovery import DiscoveryComponent, address_groups, nmap_scan_args, parse_nmap_xml

_SCAN_TIMEOUT_SECONDS = 300


class InfrastructureComponent(Component):
    phase = "infrastructure"
    required_tools = ("nmap",)

    # Same in-target check as discovery, so the two phases cannot drift apart.
    host_in_target = DiscoveryComponent.host_in_target

    def open_ports_by_target(self) -> dict[str, list[int]]:
        """Map each discovery target to the TCP ports found open on it.

        Reads the per-port findings discovery recorded in the shared evidence
        store. The discovery summary finding (no ``port`` key) is ignored.
        """
        ports: dict[str, set[int]] = {}
        for finding in self.evidence.findings:
            if getattr(finding, "phase", None) != "discovery":
                continue
            evidence = getattr(finding, "evidence", None) or {}
            port = evidence.get("port")
            target = getattr(finding, "target", None)
            if port is None or target is None:
                continue
            ports.setdefault(target, set()).add(int(port))
        return {target: sorted(found) for target, found in ports.items()}

    def build_command(
        self,
        target: str,
        ports: list[int],
        exclude: list[str] | None = None,
        addresses: list[str] | None = None,
    ) -> list[str]:
        """Build a version-detection nmap command for specific ports of one target.

        ``addresses`` are the pinned IPs for a domain target; nmap is never
        given the name (DNS rebinding, see ``discovery.nmap_scan_args``).
        """
        scan_args = nmap_scan_args(target, addresses)
        rate = max(1, int(self.config.scope.rate_limit_rps))
        cmd = [
            "nmap",
            "-Pn",
            "-T2",
            "-sV",                         # Service/version detection: the point of this phase.
            "--version-light",             # Lower-intensity probes; polite by default.
            "--max-rate", str(rate),
            "-p", ",".join(str(p) for p in ports),
            "-oX", "-",
        ]
        if exclude:
            cmd += ["--exclude", ",".join(exclude)]
        cmd += scan_args
        return cmd

    def run(self, targets: list[str]) -> list[Finding]:
        ports_by_target = self.open_ports_by_target()
        if not ports_by_target:
            self.logger.info("infrastructure: no open ports from discovery; nothing to fingerprint")
            return []

        findings: list[Finding] = []
        for target in targets:
            ports = ports_by_target.get(target)
            if not ports:
                continue
            # Fail closed: re-check scope before touching anything.
            exclude = self.scope.require(target)
            # DNS rebinding: resolve again *now* and check each address,
            # rather than trusting discovery's answer or letting nmap look the
            # name up. Whatever this lookup returns is checked and then passed
            # to nmap as literal IPs, so the name cannot be re-pointed at an
            # internal host between this check and the scan.
            pinned, new = self.pin_target(target)
            for group in address_groups(pinned.addresses):
                cmd = self.build_command(target, ports, exclude, addresses=group)
                request = ActionRequest(
                    phase=self.phase,
                    target=target,
                    description=f"Fingerprint services (version detection): {' '.join(cmd)}",
                    high_impact=False,
                    permitted=self.config.permissions.active_scanning,
                )
                if not self.approval.request(request):
                    self.logger.info("infrastructure: skipped %s (not approved)", target)
                    self.mark_incomplete(re.escape("Service "), "Service detection not approved",
                                         target=target)
                    new.append(Finding(
                        phase=self.phase, target=target,
                        title="Service detection not run: not approved",
                        confidence="inconclusive",
                        evidence={"planned_command": cmd},
                    ))
                    continue

                if shutil.which("nmap") is None:
                    self.logger.warning(
                        "infrastructure: nmap not installed; recording inconclusive for %s", target
                    )
                    new.append(Finding(
                        phase=self.phase, target=target,
                        title="Service detection not run: nmap unavailable",
                        confidence="inconclusive",
                        evidence={"planned_command": cmd},
                    ))
                else:
                    self.logger.info("infrastructure: running %s", " ".join(cmd))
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
            self.logger.error("infrastructure: scan timed out for %s", target)
            return [Finding(
                phase=self.phase, target=target,
                title="Service detection timed out",
                confidence="inconclusive",
                evidence={"command": cmd, "timeout_seconds": _SCAN_TIMEOUT_SECONDS},
            )]
        except OSError as exc:
            self.logger.error("infrastructure: could not run nmap for %s: %s", target, exc)
            return [Finding(
                phase=self.phase, target=target,
                title="Service detection failed to start",
                confidence="inconclusive",
                evidence={"command": cmd, "error": str(exc)},
            )]

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        family = "-ipv6" if "-6" in cmd else ""
        artifact = self.evidence.save_artifact(f"nmap-sv-{target}{family}-{stamp}.xml", proc.stdout)
        self.logger.info(
            "infrastructure: nmap exited %s; raw output saved to %s", proc.returncode, artifact
        )
        summary_evidence: dict[str, Any] = {
            "command": cmd,
            "returncode": proc.returncode,
            "artifact": str(artifact),
            "stderr": proc.stderr[:2000],
        }
        if pinned is not None:
            summary_evidence["scanned_addresses"] = list(pinned)
        try:
            services = parse_nmap_xml(proc.stdout)
        except ET.ParseError as exc:
            self.logger.error("infrastructure: could not parse nmap XML for %s: %s", target, exc)
            summary_evidence["parse_error"] = str(exc)
            return [Finding(
                phase=self.phase, target=target,
                title="Service detection output could not be parsed",
                confidence="inconclusive",
                evidence=summary_evidence,
            )]

        in_target: list[dict[str, Any]] = []
        dropped: list[str] = []
        for s in services:
            if self.host_in_target(target, s["host"], pinned):
                in_target.append(s)
                continue
            label = f"{s['host']}:{s['port']}/{s['protocol']}"
            # Never recorded as a service: the address is a claim in target
            # content, not something this engagement is authorized to test.
            self.logger.warning(
                "infrastructure: scan output names out-of-scope host %s; dropped", label
            )
            dropped.append(label)
        services = in_target

        identified = [s for s in services if s.get("product") or s.get("version")]
        summary_evidence["services"] = len(services)
        summary_evidence["identified"] = len(identified)
        if dropped:
            summary_evidence["out_of_scope_hosts"] = dropped
        self.logger.info(
            "infrastructure: %s — identified %d of %d service(s)", target, len(identified), len(services)
        )
        findings = [Finding(
            phase=self.phase, target=target,
            title=f"Service detection completed: {len(identified)} service(s) identified",
            summary=True,
            confidence="lead" if proc.returncode == 0 else "inconclusive",
            evidence=summary_evidence,
        )]
        for s in services:
            label = f"{s['host']}:{s['port']}/{s['protocol']}"
            descr = " ".join(x for x in (s.get("service"), s.get("product"), s.get("version")) if x)
            title = f"Service {label}" + (f": {descr}" if descr else " (unidentified)")
            self.logger.info("infrastructure: %s", title)
            findings.append(Finding(
                phase=self.phase, target=target,
                title=title,
                confidence="lead",
                severity="info",  # A fact about the target, not a problem by itself.
                evidence=s,
            ))
        return findings
