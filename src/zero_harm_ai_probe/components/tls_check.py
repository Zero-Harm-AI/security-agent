"""TLS checks: nmap's TLS scripts against the in-scope TLS ports (part of the vulnscan phase).

The scoped proxy only carries HTTP, so TLS itself (protocol versions, cipher
suites, the certificate, handshake bugs like Heartbleed) is checked with nmap,
the same way the discovery and infrastructure phases use it:

- **Pinned addresses.** Each host is resolved and checked once
  (``ScopeGuard.pin``); nmap gets only those literal IPs and ``-n``, so it
  never looks a name up. A domain's name is passed as the TLS server name
  (``tls.servername``) so the right certificate is checked.
- **Allowlisted scripts.** Only the scripts in ``config.TLS_SCRIPTS`` can run
  (``vuln_scan.tls_scripts``). ``sslv2-drown`` and other intrusive or DoS
  scripts are not on the list.
- **Approval and rate.** One approval covers all ports (``active_scanning``:
  the scripts make many TLS handshakes, ``ssl-heartbleed`` sends one malformed
  heartbeat and reads at most what the server leaks back). nmap runs with
  ``-T2`` and ``--max-rate`` at the engagement's rate.
- **Target content.** Hosts nmap reports that were not scanned are dropped.
  Certificates are reduced to names, key size, signature and dates (no PEM).

Ports checked: the TLS services the infrastructure phase found (``ssl/``
tunnels, https, imaps, ... and the usual TLS port numbers) and the ports of
``https`` web targets.
"""

from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from ..approval import ActionRequest
from ..config import parse_network
from .base import Finding
from .discovery import address_groups, nmap_scan_args

if TYPE_CHECKING:
    from ..config import VulnScan
    from .vuln_scan import ScanTarget, VulnScanComponent

#: nmap service names (or the part after ``ssl/``) that always speak TLS.
TLS_SERVICES = {"https", "https-alt", "imaps", "pop3s", "smtps", "submissions", "ldaps", "ftps",
                "ftps-data", "telnets", "ircs", "ircs-u", "nntps", "xmpps-client", "sips"}
#: Port numbers checked even when nmap named the service otherwise (nmap's own list, shortened).
TLS_PORT_NUMBERS = {443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 4443, 5061, 6697, 8443, 9443}
#: Scripts that use nmap's vulns library (table with ``state``).
VULN_SCRIPTS = {"ssl-heartbleed", "ssl-ccs-injection", "ssl-poodle", "ssl-dh-params", "tls-ticketbleed"}
OLD_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
#: ssl-enum-ciphers grades: A and B are fine, C and below are weak.
WEAK_GRADES = {"C", "D", "E", "F"}
MIN_RSA_BITS = 2048
WEAK_SIGNATURES = ("md2", "md4", "md5", "sha1")
SCAN_TIMEOUT_SECONDS = 600
MAX_ITEMS = 20
#: Titles of the issue findings this check produces (see ``port_issues``).
TLS_TITLES = re.escape("TLS: ")


def _traffic(scripts: list[str]) -> str:
    """What the chosen scripts send, for the approval prompt."""
    parts = ["many TLS handshakes per port"]
    if "ssl-heartbleed" in scripts:
        parts.append("one malformed heartbeat for Heartbleed")
    return ", ".join(parts)


@dataclass
class TlsPort:
    host: str
    port: int
    sources: list[str] = field(default_factory=list)


def is_tls_service(service: str, tunnel: str | None, port: int) -> bool:
    service = service.lower()
    return (tunnel == "ssl" or service.startswith("ssl") or service.removeprefix("ssl/") in TLS_SERVICES
            or port in TLS_PORT_NUMBERS)


def collect_tls_ports(findings: list[Any], web_targets: list[ScanTarget]) -> list[TlsPort]:
    """TLS ports from infrastructure findings and https web targets, de-duplicated, in a stable order."""
    ports: dict[tuple[str, int], TlsPort] = {}

    def add(host: str, port: int, source: str) -> None:
        entry = ports.setdefault((host, port), TlsPort(host, port))
        if source not in entry.sources:
            entry.sources.append(source)

    for finding in findings:
        if getattr(finding, "phase", None) != "infrastructure":
            continue
        ev = getattr(finding, "evidence", None) or {}
        port = ev.get("port")
        if port is None or ev.get("protocol") not in (None, "tcp"):
            continue
        service = str(ev.get("service") or "")
        if not is_tls_service(service, ev.get("tunnel"), int(port)):
            continue
        target = str(getattr(finding, "target", ""))
        host = ev.get("host") if parse_network(target) is not None else target
        if host:
            add(str(host), int(port), f"infrastructure: {service or 'tcp'} port {port}")
    for t in web_targets:
        if t.endpoint.scheme == "https":
            add(t.host, t.endpoint.port or 443, t.url)
    return list(ports.values())


def build_command(host: str, ports: list[int], addresses: list[str], scripts: list[str],
                  rate: int) -> list[str]:
    cmd = ["nmap", "-Pn", "-T2", "--max-rate", str(max(1, rate)),
           "-p", ",".join(str(p) for p in sorted(ports)), "--script", ",".join(scripts)]
    if parse_network(host) is None:
        cmd += ["--script-args", f"tls.servername={host}"]
    return cmd + ["-oX", "-"] + nmap_scan_args(host, addresses)


def _value(node: ET.Element) -> Any:
    """An NSE ``<table>``/``<script>`` as dicts (keyed children) and lists (unkeyed children)."""
    keyed: dict[str, Any] = {}
    items: list[Any] = []
    for child in node:
        if child.tag not in ("elem", "table"):
            continue
        value = (child.text or "").strip() if child.tag == "elem" else _value(child)
        key = child.get("key")
        if key is None:
            items.append(value)
        else:
            keyed[key] = value
    if keyed and items:
        keyed["_items"] = items
    return keyed if keyed or not items else items


def parse_tls_xml(text: str) -> list[dict[str, Any]]:
    """``[{"host", "port", "scripts": {id: parsed table}}]`` for each open TCP port with script output."""
    root = ET.fromstring(text)  # noqa: S314 - nmap's own XML, read with the stdlib parser (no DTDs).
    out: list[dict[str, Any]] = []
    for host in root.iter("host"):
        addr = next((a.get("addr") for a in host.iter("address") if a.get("addrtype") in ("ipv4", "ipv6")),
                    None)
        if addr is None:
            continue
        for port in host.iter("port"):
            state = port.find("state")
            if port.get("protocol") != "tcp" or state is None or state.get("state") != "open":
                continue
            scripts = {s.get("id", ""): _value(s) for s in port.iter("script")}
            out.append({"host": addr, "port": int(port.get("portid", "0")), "scripts": scripts})
    return out


def _vulns(table: Any) -> list[dict[str, Any]]:
    """The vulns-library entries (a dict with ``title`` and ``state``) anywhere in a script's table."""
    found: list[dict[str, Any]] = []
    if isinstance(table, dict):
        if "state" in table and "title" in table:
            return [table]
        for value in table.values():
            found += _vulns(value)
    elif isinstance(table, list):
        for value in table:
            found += _vulns(value)
    return found


def _texts(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, str)]
    if isinstance(value, dict):
        return _texts(value.get("_items", []))
    return [str(value)] if value else []


def _parse_time(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def certificate_summary(cert: dict[str, Any]) -> dict[str, Any]:
    """Names, key, signature and dates of an ``ssl-cert`` table (never the PEM)."""
    subject = cert.get("subject") or {}
    issuer = cert.get("issuer") or {}
    pubkey = cert.get("pubkey") or {}
    validity = cert.get("validity") or {}
    names = [e.get("value", "") for e in cert.get("extensions") or [] if isinstance(e, dict)
             and e.get("name") == "X509v3 Subject Alternative Name"]
    return {
        "subject": subject.get("commonName", "") if isinstance(subject, dict) else "",
        "issuer": issuer.get("commonName", "") if isinstance(issuer, dict) else "",
        "self_signed": bool(subject) and subject == issuer,
        "alt_names": names[0][:300] if names else "",
        "key_type": pubkey.get("type", "") if isinstance(pubkey, dict) else "",
        "key_bits": pubkey.get("bits", "") if isinstance(pubkey, dict) else "",
        "signature": str(cert.get("sig_algo", "")),
        "not_before": validity.get("notBefore", "") if isinstance(validity, dict) else "",
        "not_after": validity.get("notAfter", "") if isinstance(validity, dict) else "",
    }


def port_issues(scripts: dict[str, Any], now: datetime) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Issues found on one port, and a short description of what was seen there.

    Each issue is ``{"title", "confidence", "severity", "evidence"}``; titles carry no
    counts or grades, so their fingerprints match run to run.
    """
    issues: list[dict[str, Any]] = []
    seen: dict[str, Any] = {"scripts_with_output": sorted(scripts)}

    for script in sorted(VULN_SCRIPTS & scripts.keys()):
        for vuln in _vulns(scripts[script]):
            state = str(vuln.get("state", "")).upper()
            if "VULNERABLE" not in state or state.startswith("NOT"):
                continue
            issues.append({
                "title": f"TLS: {str(vuln.get('title', script))[:120]}",
                "confidence": "lead" if state.startswith("LIKELY") else "confirmed",
                "severity": "high",
                "evidence": {"script": script, "state": state, "ids": _texts(vuln.get("ids"))[:MAX_ITEMS],
                             "description": " ".join(_texts(vuln.get("description")))[:500],
                             "references": _texts(vuln.get("refs"))[:MAX_ITEMS],
                             "check_results": _texts(vuln.get("check_results"))[:MAX_ITEMS]},
            })

    protocols: list[str] = []
    ciphers = scripts.get("ssl-enum-ciphers")
    if isinstance(ciphers, dict):
        protocols = [p for p in ciphers if p.startswith(("SSL", "TLS"))]
        weak: list[str] = []
        warnings: list[str] = []
        for proto in protocols:
            table = ciphers[proto] if isinstance(ciphers[proto], dict) else {}
            for c in table.get("ciphers") or []:
                if isinstance(c, dict) and c.get("strength") in WEAK_GRADES:
                    weak.append(f"{proto} {c.get('name', '?')} ({c.get('strength')})")
            warnings += [w for w in _texts(table.get("warnings")) if w not in warnings]
        seen["protocols"] = protocols
        seen["least_strength"] = ciphers.get("least strength", "")
        if weak:
            issues.append({
                "title": "TLS: weak cipher suites offered",
                "confidence": "confirmed",
                "severity": "medium",
                "evidence": {"least_strength": ciphers.get("least strength", ""),
                             "weak_ciphers": weak[:MAX_ITEMS], "weak_cipher_count": len(weak),
                             "warnings": warnings[:MAX_ITEMS],
                             "note": "Grades from nmap's ssl-enum-ciphers (A best, F worst)."},
            })
    if "sslv2" in scripts:
        protocols = ["SSLv2", *protocols]
        seen["protocols"] = protocols
    old = [p for p in OLD_PROTOCOLS if p in protocols]
    if old:
        issues.append({
            "title": "TLS: outdated protocol versions offered",
            "confidence": "confirmed",
            "severity": "medium",
            "evidence": {"outdated": old, "offered": protocols,
                         "note": "SSLv2, SSLv3, TLS 1.0 and TLS 1.1 are deprecated (RFC 6176, 7568, 8996)."},
        })

    cert = scripts.get("ssl-cert")
    if isinstance(cert, dict):
        info = certificate_summary(cert)
        seen["certificate"] = info
        not_after = _parse_time(info["not_after"])
        if not_after is not None and not_after < now:
            issues.append({"title": "TLS: certificate expired", "confidence": "confirmed",
                           "severity": "medium",
                           "evidence": {"certificate": info}})
        bits = str(info["key_bits"])
        if info["key_type"] == "rsa" and bits.isdigit() and int(bits) < MIN_RSA_BITS:
            issues.append({"title": "TLS: certificate key too small", "confidence": "confirmed",
                           "severity": "medium",
                           "evidence": {"certificate": info, "minimum_rsa_bits": MIN_RSA_BITS}})
        if info["signature"].lower().startswith(WEAK_SIGNATURES):
            issues.append({"title": "TLS: certificate signed with a weak hash", "confidence": "confirmed",
                           "severity": "medium",
                           "evidence": {"certificate": info}})
        if info["self_signed"]:
            note = "Fine for internal or test services; clients cannot verify it."
            issues.append({"title": "TLS: self-signed certificate", "confidence": "lead", "severity": "low",
                           "evidence": {"certificate": info, "note": note}})
    return issues, seen


class TlsCheck:
    """Run nmap's TLS scripts on each in-scope TLS port, one nmap run per host and address family."""

    what = "TLS check"

    def __init__(self, component: VulnScanComponent, vs: VulnScan, targets: list[ScanTarget]) -> None:
        self.c = component
        self.vs = vs
        self.targets = targets

    def _ports(self) -> tuple[dict[str, list[TlsPort]], list[str]]:
        by_host: dict[str, list[TlsPort]] = {}
        dropped: list[str] = []
        for p in collect_tls_ports(self.c.evidence.findings, self.targets):
            if not self.c.scope.is_in_scope(p.host):
                self.c.logger.warning("vulnscan: TLS port %s:%s is not in scope; dropped", p.host, p.port)
                dropped.append(f"{p.host}:{p.port}")
                continue
            by_host.setdefault(p.host, []).append(p)
        return by_host, dropped

    def run(self) -> list[Finding]:
        c, vs = self.c, self.vs
        by_host, dropped = self._ports()
        if not by_host:
            c.logger.info("vulnscan: no TLS ports to check")
            return [Finding(phase=c.phase, target="-", title=f"{self.what} not run: no TLS ports found",
                            confidence="inconclusive", evidence={"dropped_out_of_scope": dropped})]
        listing = ", ".join(f"{h}:{p.port}" for h, ports in by_host.items() for p in ports)
        request = ActionRequest(
            phase=c.phase, target=", ".join(by_host),
            description=(f"TLS check: nmap scripts {', '.join(vs.tls_scripts)} against {listing} at the "
                         f"pinned addresses ({_traffic(vs.tls_scripts)}), at the engagement's rate."),
            high_impact=False, permitted=c.config.permissions.active_scanning, targets=tuple(by_host),
        )
        if not c.approval.request(request):
            c.logger.info("vulnscan: skipped the TLS check (not approved)")
            c.mark_incomplete(TLS_TITLES, f"{self.what} not approved")
            return [Finding(phase=c.phase, target=", ".join(by_host),
                            title=f"{self.what} not run: not approved",
                            confidence="inconclusive", evidence={"ports": listing})]

        findings: list[Finding] = []
        issues: list[Finding] = []
        checked: list[dict[str, Any]] = []
        runs: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc)
        rate = int(c.config.scope.rate_limit_rps)
        for host, ports in by_host.items():
            addresses, new = c.pin_host(host)
            findings += new
            numbers = [p.port for p in ports]
            if not addresses:
                for n in numbers:
                    c.mark_incomplete(TLS_TITLES, f"{self.what} not run: no address passed the scope check",
                                      target=f"{host}:{n}")
                continue
            for group in address_groups(addresses):
                cmd = build_command(host, numbers, group, vs.tls_scripts, rate)
                run = self._run(host, cmd)
                runs.append(run["summary"])
                error = run["summary"].get("error")
                if error:
                    for n in numbers:
                        c.mark_incomplete(TLS_TITLES, f"{self.what} did not finish: {error}",
                                          target=f"{host}:{n}")
                for entry in run["ports"]:
                    if entry["host"] not in group:
                        c.logger.warning("vulnscan: nmap reported %s, which was not scanned; dropped",
                                         entry["host"])
                        run["summary"].setdefault("out_of_scope_hosts", []).append(entry["host"])
                        continue
                    found, seen = port_issues(entry["scripts"], now)
                    where = f"{host}:{entry['port']}"
                    checked.append({"port": where, "address": entry["host"], **seen})
                    for issue in found:
                        c.logger.info("vulnscan: %s on %s", issue["title"], where)
                        issues.append(Finding(
                            phase=c.phase, target=where, title=issue["title"],
                            confidence=issue["confidence"], severity=issue["severity"],
                            taxonomy=["OWASP-A04"],
                            evidence={"tool": "nmap", "address": entry["host"], **issue["evidence"]},
                        ))
        failed = [r for r in runs if r.get("error")]
        summary = Finding(
            phase=c.phase, target=", ".join(by_host),
            title=f"{self.what} completed: {len(issues)} issue(s) on {len(checked)} TLS port(s)",
            summary=True,
            confidence="inconclusive" if failed or not checked else "lead",
            evidence={"scripts": list(vs.tls_scripts), "ports_planned": listing, "ports": checked,
                      "runs": runs, "dropped_out_of_scope": dropped},
        )
        return findings + [summary] + issues

    def _run(self, host: str, cmd: list[str]) -> dict[str, Any]:
        c = self.c
        summary: dict[str, Any] = {"command": cmd}
        c.logger.info("vulnscan: running %s", " ".join(cmd))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,  # noqa: S603 - fixed argv, no shell.
                                  timeout=SCAN_TIMEOUT_SECONDS, check=False)
        except subprocess.TimeoutExpired:
            summary["error"] = f"timed out after {SCAN_TIMEOUT_SECONDS}s"
            return {"summary": summary, "ports": []}
        except OSError as exc:
            summary["error"] = f"could not start nmap: {exc}"
            return {"summary": summary, "ports": []}
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        family = "-ipv6" if "-6" in cmd else ""
        name = f"nmap-tls-{host.replace(':', '_')}{family}-{stamp}.xml"
        summary["artifact"] = str(c.evidence.save_artifact(name, proc.stdout))
        summary["returncode"] = proc.returncode
        if proc.stderr:
            summary["stderr"] = proc.stderr[-1000:]
        try:
            ports = parse_tls_xml(proc.stdout)
        except ET.ParseError as exc:
            summary["error"] = f"could not parse nmap XML: {exc}"
            return {"summary": summary, "ports": []}
        return {"summary": summary, "ports": ports}
