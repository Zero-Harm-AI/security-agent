"""Known vulnerabilities (CVEs): nuclei templates against in-scope web services.

The infrastructure phase says which software and version runs on each port;
this phase checks the web services for known, published flaws. It runs
nuclei's CVE templates (``vuln_scan.tags``, ``cve`` by default) from a local
templates folder against:

- the origins of ``webapp.start_urls`` and ``apis[].base_url``
  (``include_webapp``),
- the http/https services the infrastructure phase identified on in-scope
  targets (``include_discovered_services``),
- any extra ``vuln_scan.urls``.

nuclei sends its own requests, so it gets the same containment as ZAP's active
scan:

- **Scoped proxy.** nuclei is given only virtual ``sa-cve-N.invalid`` origins
  and ``-proxy`` pointing at a ``ScopedProxy`` on 127.0.0.1, which forwards
  each request to the origin's pinned, in-scope address with the real
  ``Host`` header and TLS name. Anything else (other hosts, ``CONNECT`` to
  them) is refused and reported. ``.invalid`` never resolves, so a request
  that skipped the proxy would reach nothing.
- **Raw templates through checked tunnels.** Templates with ``unsafe: true``
  send hand-written request bytes, so nuclei opens a ``CONNECT`` tunnel to
  the virtual origin. The proxy accepts that only for the routed virtual
  names and reads every request out of the tunnel: each one must be framed
  unambiguously, carry the virtual (or real) ``Host``, and pass the same
  method, skip-pattern, budget and rate checks before its bytes are written
  to the pinned address. The request bytes otherwise reach the target as the
  template wrote them; that is what these templates test.
- **Methods, rate, budget, time window.** Only ``methods`` (GET and HEAD by
  default) are forwarded, at the engagement's rate. After ``max_requests``,
  when the time window closes, or at ``timeout_seconds`` nuclei is stopped
  and the run is marked partial.
- **Offline and local.** ``-duc`` (no update check, no template download),
  ``-ni`` (no interactsh callback server), ``-pt http`` (HTTP templates only:
  no DNS, TCP, JavaScript, code, headless or file templates), and an
  environment with only ``PATH`` and the locale, a throwaway ``HOME`` and
  config folder, and no proxy, cloud-upload or ProjectDiscovery-cloud
  variables. Nothing is uploaded.
- **Approval.** CVE templates send real exploit probes (path traversal,
  injection payloads), so the scan is ``high_impact``: a human approves it at
  the terminal, or the engagement pre-approves step ``nuclei_cve_scan``.

nuclei's JSONL output is target content: it is saved as an artifact, quoted
truncated in findings, redacted by the evidence store, and never drives an
action.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import cve_data
from ..approval import ActionRequest
from ..config import EngagementConfig, VulnScan, endpoint_host, parse_network
from ..pinned_http import Endpoint, PinnedClient, RateLimiter
from ..scoped_proxy import Route, ScopedProxy, virtual_authority
from .base import Component, Finding, PhaseSkipped
from .cms_check import CmsCheck
from .tls_check import TlsCheck
from .zap_active import INJECTION_CWES

#: Environment variables passed to nuclei; everything else is dropped (proxy
#: settings, ENABLE_CLOUD_UPLOAD, PDCP_API_KEY, NUCLEI_ARGS, template-repo tokens).
ENV_KEEP = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "SYSTEMROOT", "TEMP", "TMP")
#: nmap service names treated as web services.
HTTP_SERVICES = {"http", "http-alt", "http-proxy", "http-mgmt", "https", "https-alt", "ssl/http",
                 "ssl/https", "ssl/http-alt"}
TLS_PORTS = {443, 4443, 8443, 9443}
#: nuclei looks up the names it is given (only the virtual ``.invalid`` ones) with
#: its own resolvers, public DNS by default. This one does not exist, so the
#: lookups fail on the machine instead of going out.
DEAD_RESOLVER = "127.0.0.1:1"
POLL_SECONDS = 1.0
MAX_TEXT = 500
MAX_ITEMS = 10
#: nuclei severities, most severe first (for sorting and titles).
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")


@dataclass
class ScanTarget:
    """One origin (plus optional base path) to scan, and where it came from."""

    url: str
    sources: list[str] = field(default_factory=list)

    @property
    def endpoint(self) -> Endpoint:
        return Endpoint.parse(self.url)

    @property
    def host(self) -> str:
        return endpoint_host(self.url)


def _origin_url(scheme: str, host: str, port: int | None, path: str = "/") -> str:
    shown = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{shown}" + ("" if port in (None, default) else f":{port}") + (path or "/")


def _base_url(url: str) -> str:
    """``url`` without query, with a path ending in ``/`` (nuclei appends template paths)."""
    parts = urlsplit(url)
    path = parts.path or "/"
    if not path.endswith("/"):
        path = path.rsplit("/", 1)[0] + "/"
    return _origin_url(parts.scheme, endpoint_host(url), parts.port, path)


def discovered_service_urls(findings: list[Any]) -> list[tuple[str, str]]:
    """``(url, description)`` for each web service the infrastructure phase identified.

    A domain target is scanned by name (so the ``Host`` header and TLS name are
    right; the proxy pins its address again); an IP or CIDR target by the
    address nmap reported.
    """
    out: list[tuple[str, str]] = []
    for finding in findings:
        if getattr(finding, "phase", None) != "infrastructure":
            continue
        ev = getattr(finding, "evidence", None) or {}
        port, service = ev.get("port"), str(ev.get("service") or "").lower()
        if port is None or ev.get("protocol") not in (None, "tcp"):
            continue
        if service not in HTTP_SERVICES and not service.startswith("http"):
            continue
        target = str(getattr(finding, "target", ""))
        host = ev.get("host") if parse_network(target) is not None else target
        if not host:
            continue
        port = int(port)
        tls = ("https" in service or service.startswith("ssl/") or ev.get("tunnel") == "ssl"
               or port in TLS_PORTS)
        product = " ".join(x for x in (ev.get("product"), ev.get("version")) if x)
        url = _origin_url("https" if tls else "http", str(host), port)
        out.append((url, f"infrastructure: {service} {product}".strip()))
    return out


def collect_targets(config: EngagementConfig, findings: list[Any]) -> list[ScanTarget]:
    """The base URLs to scan, de-duplicated, in a stable order."""
    vs = config.vuln_scan
    candidates: list[tuple[str, str]] = [(u, "vuln_scan.urls") for u in vs.urls]
    if vs.include_webapp:
        candidates += [(u, "webapp.start_urls") for u in config.webapp.start_urls]
        candidates += [(api.base_url, f"apis[{api.name}]") for api in config.apis]
    if vs.include_discovered_services:
        candidates += discovered_service_urls(findings)
    targets: dict[str, ScanTarget] = {}
    for url, source in candidates:
        explicit = source == "vuln_scan.urls"
        base = _base_url(url) if explicit else _base_url(_origin_url(
            urlsplit(url).scheme, endpoint_host(url), urlsplit(url).port))
        entry = targets.setdefault(base, ScanTarget(base))
        if source not in entry.sources:
            entry.sources.append(source)
    return list(targets.values())


def build_command(command: str, *, templates: str, targets_file: str, resolvers_file: str, output: str,
                  proxy_url: str, vs: VulnScan, rate: int, tags: list[str] | None = None,
                  severities: list[str] | None = None) -> list[str]:
    """nuclei argv. Every option that could reach outside the proxy is off or pinned.

    ``tags`` filters the templates (``vuln_scan.tags`` by default); an empty
    list runs every template in ``templates`` (the CMS scan picks its files).
    ``severities`` defaults to ``vuln_scan.severities``.
    """
    tags = list(vs.tags) if tags is None else tags
    severities = list(vs.severities) if not severities else severities
    cmd = [
        command,
        "-l", targets_file,
        "-r", resolvers_file,              # A dead loopback resolver: nuclei's own lookups go nowhere.
        "-t", templates,
        "-pt", "http",                     # HTTP templates only: they are the ones the proxy can contain.
        *(["-tags", ",".join(tags)] if tags else []),
        *(["-etags", ",".join(vs.exclude_tags)] if vs.exclude_tags else []),
        "-s", ",".join(severities),
        "-proxy", proxy_url,
        "-duc",                            # No update check, no template download.
        "-ni",                             # No interactsh callback server; OAST templates are skipped.
        "-rl", str(max(1, rate)),
        "-c", "5",
        "-bs", "5",
        "-timeout", "10",
        "-retries", "0",
        "-jsonl", "-o", output,
        "-omit-raw", "-omit-template",
        "-nc", "-silent",
    ]
    return cmd


def isolated_env(home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in ENV_KEEP}
    env.update({
        "HOME": str(home), "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home / "config"), "XDG_CACHE_HOME": str(home / "cache"),
        "XDG_DATA_HOME": str(home / "data"), "NUCLEI_CONFIG_DIR": str(home / "nuclei-config"),
        "DISABLE_CLOUD_UPLOAD_WRN": "true", "NO_PROXY": "127.0.0.1,localhost",
    })
    return env


def parse_results(text: str) -> tuple[list[dict[str, Any]], int]:
    """nuclei JSONL lines as dicts, and how many lines were not valid JSON objects."""
    results: list[dict[str, Any]] = []
    bad = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if isinstance(item, dict):
            results.append(item)
        else:
            bad += 1
    return results, bad


def _short(value: Any, limit: int = MAX_TEXT) -> str:
    return str(value)[:limit]


def _str_list(value: Any) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    return [_short(v, 200) for v in items[:MAX_ITEMS] if v not in (None, "")]


def result_taxonomy(cwes: list[str]) -> list[str]:
    """Known vulnerable component (OWASP Top 10:2025 A03), plus A05 for injection CWEs."""
    numbers = {c.upper().removeprefix("CWE-") for c in cwes}
    return ["OWASP-A03"] + (["OWASP-A05"] if numbers & INJECTION_CWES else [])


@dataclass
class NucleiPlan:
    """What one nuclei run checks: its templates, tags, approval step and wording."""

    what: str
    step: str
    description: str
    templates: Path
    tags: list[str] | None
    route_label: str
    #: Shown in findings instead of ``templates`` (a temporary copy, for example).
    shown_templates: str = ""
    max_requests: int = 0
    #: nuclei ``-s``; empty means ``vuln_scan.severities``.
    severities: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class NucleiRun:
    returncode: int | None = None
    stopped: str | None = None
    error: str | None = None
    output: str = ""
    stderr_tail: str = ""
    seconds: float = 0.0


#: Titles of the per-vulnerability findings nuclei produces (see ``_group``).
NUCLEI_TITLES = re.escape("nuclei ")
#: Titles of the version check's per-product findings (for mark_incomplete).
VERSION_TITLES = r".+: \d+ known CVE\(s\) for this version"


def nuclei_incomplete_reason(run: NucleiRun, proxy: ScopedProxy, what: str) -> str | None:
    """Why a nuclei run did not check everything it was given, or None if it did."""
    if run.error is not None:
        return f"{what} did not run: {run.error}"
    if run.stopped:
        return f"{what} stopped early ({run.stopped}) after {proxy.forwarded} request(s)"
    if not proxy.forwarded and not run.output.strip():
        return f"{what}: nuclei sent no requests"
    if run.returncode != 0:
        return f"{what}: nuclei exited with code {run.returncode}"
    if proxy.errors:
        return f"{what}: {proxy.errors} request(s) failed upstream"
    return None


class VulnScanComponent(Component):
    phase = "vulnscan"
    #: Listed by ``--check``. An instance narrows this to what its engagement uses.
    required_tools: tuple[str, ...] = ("nuclei",)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.required_tools = self.tools_for(self.config)

    @classmethod
    def tools_for(cls, config: EngagementConfig) -> tuple[str, ...]:
        vs = config.vuln_scan
        if not vs.enabled:
            return ()
        uses_nuclei = vs.nuclei or (vs.cms_check and vs.cms_nuclei)
        return ((vs.nuclei_command,) if uses_nuclei else ()) + (("nmap",) if vs.tls_check else ())

    def run(self, targets: list[str]) -> list[Finding]:
        vs = self.config.vuln_scan
        if not vs.enabled:
            raise PhaseSkipped("turned off in the config (vuln_scan.enabled is false)")
        findings = self._scan(vs)
        for finding in findings:
            self.evidence.record(finding)
        return findings

    # --- Steps -------------------------------------------------------------------

    def _in_scope_targets(self, vs: VulnScan) -> tuple[list[ScanTarget], list[str]]:
        """Targets whose host is in scope. Configured URLs fail closed; discovered ones are dropped."""
        kept: list[ScanTarget] = []
        dropped: list[str] = []
        for t in collect_targets(self.config, self.evidence.findings):
            configured = any(not s.startswith("infrastructure") for s in t.sources)
            if configured:
                self.scope.require(t.host)  # ScopeError aborts the run, as in every phase.
            elif not self.scope.is_in_scope(t.host):
                self.logger.warning("vulnscan: discovered service %s is not in scope; dropped", t.url)
                dropped.append(t.url)
                continue
            kept.append(t)
        return kept, dropped

    def _scan(self, vs: VulnScan) -> list[Finding]:
        targets, dropped = self._in_scope_targets(vs)
        self._pinned: dict[str, tuple[str, ...]] = {}
        self._limiter = RateLimiter(self.config.scope.rate_limit_rps)
        findings: list[Finding] = []
        if vs.version_check:
            findings += VersionCheck(self, vs, targets).run()
        if vs.tls_check:
            findings += TlsCheck(self, vs, targets).run()
        if vs.cms_check:
            findings += CmsCheck(self, vs, targets).run()
        if vs.nuclei:
            findings += self._nuclei(vs, targets, dropped)
        return findings

    def pin_host(self, host: str) -> tuple[tuple[str, ...], list[Finding]]:
        """Pin ``host`` once per phase run (refusals are reported the first time only)."""
        if host in self._pinned:
            return self._pinned[host], []
        pinned, new = self.pin_target(host)
        self._pinned[host] = tuple(pinned.addresses)
        return self._pinned[host], new

    def _nuclei(self, vs: VulnScan, targets: list[ScanTarget], dropped: list[str]) -> list[Finding]:
        if not targets:
            self.logger.info("vulnscan: no web services to check for known vulnerabilities")
            return [Finding(
                phase=self.phase, target="-",
                title="Known-vulnerability scan not run: no web services to scan",
                confidence="inconclusive",
                evidence={"include_webapp": vs.include_webapp,
                          "include_discovered_services": vs.include_discovered_services,
                          "out_of_scope_services": dropped},
            )]
        rps = self.config.scope.rate_limit_rps
        description = (
            f"Known-vulnerability scan: nuclei runs local templates tagged {', '.join(vs.tags)} "
            f"(severity {', '.join(vs.severities)}; excluding {', '.join(vs.exclude_tags) or 'nothing'}) "
            f"against {len(targets)} web service(s): {', '.join(t.url for t in targets)}. Methods "
            f"{', '.join(m.upper() for m in vs.methods)}, at most {vs.max_requests} requests at {rps}/s, "
            "through a loopback proxy that only reaches the pinned addresses of these services. "
            "Templates send real exploit probes (path traversal, injection payloads)."
        )
        return self.run_nuclei(vs, targets, NucleiPlan(
            what="Known-vulnerability scan", step="nuclei_cve_scan", description=description,
            templates=Path(vs.templates).expanduser(), tags=list(vs.tags), route_label="cve"), dropped)

    def run_nuclei(self, vs: VulnScan, targets: list[ScanTarget], plan: NucleiPlan,
                   dropped: list[str] | None = None) -> list[Finding]:
        """Approve, then run nuclei with ``plan``'s templates through the scoped proxy."""
        what = plan.what
        hosts = list(dict.fromkeys(t.host for t in targets))
        label = ", ".join(hosts)
        rps = self.config.scope.rate_limit_rps
        request = ActionRequest(
            phase=self.phase, target=label, description=plan.description,
            high_impact=True,
            permitted=self.config.permissions.active_scanning,
            step=plan.step,
            targets=tuple(hosts),
        )

        def incomplete(reason: str, which: list[str] = hosts) -> None:
            for host in which:
                self.mark_incomplete(NUCLEI_TITLES, reason, target=host)

        if not self.approval.request(request):
            self.logger.info("vulnscan: skipped the %s of %s (not approved)", what.lower(), label)
            incomplete(f"{what} not approved")
            return []
        if shutil.which(vs.nuclei_command) is None:
            self.logger.warning("vulnscan: %s not found; recording inconclusive", vs.nuclei_command)
            incomplete(f"{what} not run: nuclei unavailable")
            return [Finding(
                phase=self.phase, target=label,
                title=f"{what} not run: nuclei unavailable ({vs.nuclei_command})",
                confidence="inconclusive", evidence={"nuclei_command": vs.nuclei_command})]
        templates = plan.templates
        if not templates.exists():
            self.logger.warning("vulnscan: templates folder %s not found; recording inconclusive", templates)
            incomplete(f"{what} not run: templates folder not found")
            return [Finding(
                phase=self.phase, target=label,
                title=f"{what} not run: templates folder {plan.shown_templates or templates} not found",
                confidence="inconclusive", evidence={"templates": str(plan.shown_templates or templates)})]

        findings: list[Finding] = []
        routes: list[Route] = []
        scanned: dict[str, ScanTarget] = {}  # virtual base URL -> target
        for t in targets:
            addresses, new = self.pin_host(t.host)
            findings.extend(new)
            if not addresses:
                continue
            e = t.endpoint
            client = PinnedClient(Endpoint(e.scheme, e.host, e.port, "/"), addresses, self._limiter,
                                  timeout=30)
            route = Route(virtual_authority(len(routes) + 1, plan.route_label), client)
            routes.append(route)
            scanned[route.virtual_origin + (urlsplit(t.url).path or "/")] = t
        unpinned = [h for h in hosts if h not in {t.host for t in scanned.values()}]
        incomplete(f"{what} not run: no address passed the scope check", unpinned)
        if not routes:
            return findings

        evidence: dict[str, Any] = {
            "targets": [{"url": t.url, "from": t.sources} for t in scanned.values()],
            "templates": str(plan.shown_templates or templates), "tags": list(plan.tags or []),
            "exclude_tags": list(vs.exclude_tags), "severities": list(plan.severities or vs.severities),
            **plan.evidence,
        }
        if dropped:
            evidence["out_of_scope_services"] = dropped
        proxy = ScopedProxy(routes, methods=vs.methods, max_requests=plan.max_requests or vs.max_requests,
                            in_window=self.scope.in_time_window, allow_tunnels=True)
        with proxy, tempfile.TemporaryDirectory(prefix="zero-harm-ai-probe-nuclei-") as workdir:
            work = Path(workdir)
            targets_file = work / "targets.txt"
            targets_file.write_text("\n".join(scanned) + "\n")
            resolvers_file = work / "resolvers.txt"
            resolvers_file.write_text(DEAD_RESOLVER + "\n")
            out_file = work / "results.jsonl"
            cmd = build_command(vs.nuclei_command, templates=str(templates.resolve()),
                                targets_file=str(targets_file), resolvers_file=str(resolvers_file),
                                output=str(out_file),
                                proxy_url=proxy.base_url, vs=vs, rate=rps, tags=plan.tags,
                                severities=plan.severities)
            self.logger.info("vulnscan: running %s (proxy -> %s)", " ".join(cmd),
                             ", ".join(t.url for t in scanned.values()))
            run = self._run_nuclei(cmd, work, out_file, proxy, vs.timeout_seconds)
            evidence["command"] = cmd

        reason = nuclei_incomplete_reason(run, proxy, what)
        if reason:
            incomplete(reason, [h for h in hosts if h not in unpinned])
        return findings + self._findings(label, run, proxy, evidence, what)

    def _run_nuclei(self, cmd: list[str], work: Path, out_file: Path, proxy: ScopedProxy,
                    timeout: int) -> NucleiRun:
        run = NucleiRun()
        env = isolated_env(work / "home")
        for sub in ("home", "home/config", "home/cache", "home/data", "home/nuclei-config"):
            (work / sub).mkdir(parents=True, exist_ok=True)
        # nuclei expects an ignore file; this one excludes nothing (exclude_tags does that).
        (work / "home/nuclei-config/.nuclei-ignore").write_text("")
        start = time.monotonic()
        stdout_path, stderr_path = work / "stdout.txt", work / "stderr.txt"
        try:
            with stdout_path.open("w") as out, stderr_path.open("w") as err:
                proc = subprocess.Popen(cmd, stdout=out, stderr=err, stdin=subprocess.DEVNULL,
                                        cwd=work, env=env)
                while proc.poll() is None:
                    if proxy.exhausted:
                        run.stopped = "request budget used or time window closed"
                    elif time.monotonic() - start > timeout:
                        run.stopped = "timeout"
                    if run.stopped:
                        proc.terminate()
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()
                        break
                    time.sleep(POLL_SECONDS)
                run.returncode = proc.returncode
        except OSError as exc:
            run.error = f"{type(exc).__name__}: {exc}"
        run.seconds = round(time.monotonic() - start, 1)
        run.output = out_file.read_text(errors="replace") if out_file.is_file() else ""
        if stderr_path.is_file():
            run.stderr_tail = proxy.text_to_real(stderr_path.read_text(errors="replace"))[-2000:]
        return run

    def _findings(self, label: str, run: NucleiRun, proxy: ScopedProxy,
                  evidence: dict[str, Any], what: str = "Known-vulnerability scan") -> list[Finding]:
        evidence.update(proxy.summary(), returncode=run.returncode, stopped=run.stopped,
                        duration_seconds=run.seconds, stderr_tail=run.stderr_tail)
        findings: list[Finding] = []
        if proxy.outside_count:
            self.logger.warning(
                "vulnscan: nuclei asked for %d request(s) outside the engagement; all were refused",
                proxy.outside_count)
            findings.append(Finding(
                phase=self.phase, target=label,
                title=f"{what}: nuclei asked to reach {proxy.outside_count} request target(s) outside the "
                      "engagement; all were refused",
                confidence="inconclusive",
                evidence={"examples": list(proxy.outside), "note": "Nothing was sent."}))
        if run.output:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            artifact = self.evidence.save_artifact(f"nuclei-{stamp}.jsonl", proxy.text_to_real(run.output))
            evidence["artifact"] = str(artifact)
        if run.error is not None:
            self.logger.error("vulnscan: nuclei did not start: %s", run.error)
            return findings + [Finding(phase=self.phase, target=label,
                                       title=f"{what} did not run: {run.error}",
                                       confidence="inconclusive", evidence=evidence)]
        results, bad = parse_results(run.output)
        evidence["unparsed_lines"] = bad
        grouped = self._group(results, proxy)
        evidence.update(matches=len(results), vulnerabilities=len(grouped))
        complete = run.stopped is None and run.returncode == 0 and not proxy.errors
        if run.stopped is None and run.returncode not in (0, None):
            evidence["note"] = "nuclei exited with an error; see stderr_tail."
        if proxy.tunnel_requests or proxy.refused_tunnel:
            note = (f"{proxy.tunnel_requests} request(s) from raw-request templates (unsafe: true) went "
                    f"through {proxy.tunnels_opened} checked tunnel(s) to the pinned address(es).")
            if proxy.refused_tunnel:
                note += (f" {proxy.refused_tunnel} were refused because the proxy could not frame them "
                         "unambiguously or they named another Host (see tunnel_refusal_examples); those "
                         "templates could not check their target.")
            evidence["tunnel_note"] = note
        if proxy.refused_method:
            evidence["method_note"] = (
                f"{proxy.refused_method} request(s) used a method the engagement does not allow; those "
                "templates could not check their target. Add the method to vuln_scan.methods to run them.")
        for f in grouped:
            self.logger.info("vulnscan: %s", f.title)
        self.logger.info("vulnscan: %s: %d request(s), %d match(es), %d vulnerability finding(s)%s", label,
                         proxy.forwarded, len(results), len(grouped),
                         f" (stopped: {run.stopped})" if run.stopped else "")
        if not proxy.forwarded and not results:
            return findings + [Finding(phase=self.phase, target=label,
                                       title=f"{what}: nuclei sent no requests",
                                       confidence="inconclusive", evidence=evidence)] + grouped
        findings.append(Finding(
            phase=self.phase, target=label,
            title=f"{what} completed: {len(grouped)} known vulnerability finding(s)"
                  + ("" if complete else " (partial)"),
            summary=True,
            confidence="lead" if complete else "inconclusive", evidence=evidence))
        return findings + grouped

    def _group(self, results: list[dict[str, Any]], proxy: ScopedProxy) -> list[Finding]:
        """One finding per (template, scanned host)."""
        groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for r in results:
            matched = proxy.to_real(str(r.get("matched-at") or r.get("url") or r.get("host") or ""))
            r["_matched"] = matched
            groups.setdefault((str(r.get("template-id") or "?"), endpoint_host(matched) or "?"), []).append(r)
        out: list[Finding] = []

        def sort_key(item: tuple[tuple[str, str], list[dict[str, Any]]]) -> tuple[int, str, str]:
            sev = str((item[1][0].get("info") or {}).get("severity") or "unknown").lower()
            rank = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)
            return rank, item[0][0], item[0][1]

        for (template_id, host), items in sorted(groups.items(), key=sort_key):
            info = items[0].get("info") if isinstance(items[0].get("info"), dict) else {}
            cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
            severity = _short(info.get("severity") or "unknown", 20).lower()
            name = _short(info.get("name") or template_id, 150)
            cves = [c.upper() for c in _str_list(cls.get("cve-id"))]
            cwes = _str_list(cls.get("cwe-id"))
            label = cves[0] if cves else _short(template_id, 80)
            title = f"{label} [{severity}]: {name}" if name.upper() != label else f"{label} [{severity}]"
            evidence: dict[str, Any] = {
                "tool": "nuclei", "template_id": _short(template_id, 200), "severity": severity,
                "name": name, "cve": cves, "cwe": cwes,
                "cvss_score": cls.get("cvss-score"), "epss_score": cls.get("epss-score"),
                "description": _short(info.get("description") or ""),
                "references": _str_list(info.get("reference")),
                "tags": _str_list(info.get("tags")),
                "remediation": _short(info.get("remediation") or ""),
                "instances": [
                    {"matched_at": _short(r["_matched"], 300),
                     "matcher": _short(r.get("matcher-name") or "", 100),
                     "extracted": [proxy.text_to_real(x) for x in _str_list(r.get("extracted-results"))]}
                    for r in items[:MAX_ITEMS]
                ],
                "count": len(items),
                "note": "Matched by a nuclei template; confirm the version and exploitability before "
                        "reporting.",
            }
            out.append(Finding(phase=self.phase, target=host, title=f"nuclei {title}", confidence="lead",
                               evidence=evidence, taxonomy=result_taxonomy(cwes)))
        return out


class VersionCheck:
    """Match product versions from nmap -sV and HTTP headers against the local CVE data."""

    what = "Version check"

    def __init__(self, component: VulnScanComponent, vs: VulnScan, targets: list[ScanTarget]) -> None:
        self.c = component
        self.vs = vs
        self.targets = targets
        self.headers_refused = False  # The header GETs were asked for and refused.

    def run(self) -> list[Finding]:
        c, vs = self.c, self.vs
        try:
            data = cve_data.load(vs.cve_data)
        except (OSError, ValueError) as exc:
            c.logger.warning("vulnscan: CVE data in %s could not be read: %s", vs.cve_data, exc)
            return [Finding(
                phase=c.phase, target="-",
                title=f"{self.what} not run: no CVE data in {vs.cve_data} (run --update-cve-data)",
                confidence="inconclusive", evidence={"cve_data": vs.cve_data, "error": str(exc)[:300]})]
        findings: list[Finding] = []
        sightings: dict[tuple[str, str, str], cve_data.Sighting] = {}

        def seen(host: str, pairs: list[tuple[str, str]], source: str) -> None:
            for product, version in pairs:
                key = (host, product, version)
                s = sightings.setdefault(key, cve_data.Sighting(product, version, host))
                if source not in s.sources:
                    s.sources.append(source)

        for f in c.evidence.findings:
            if getattr(f, "phase", None) != "infrastructure":
                continue
            ev = getattr(f, "evidence", None) or {}
            if ev.get("port") is None:
                continue
            target = str(getattr(f, "target", ""))
            host = str(ev.get("host") or "") if parse_network(target) is not None else target
            if not host or not c.scope.is_in_scope(host):
                continue
            pairs = cve_data.from_nmap(ev.get("product"), ev.get("version"), ev.get("extrainfo"))
            fields = (ev.get("product"), ev.get("version"), ev.get("extrainfo"))
            banner = " ".join(str(x) for x in fields if x)
            seen(host, pairs, f"nmap -sV port {ev.get('port')}: {banner}"[:200])

        headers: dict[str, dict[str, str]] = {}
        if vs.fetch_headers and self.targets:
            new, headers = self._fetch_headers()
            findings += new
        for url, values in headers.items():
            host = endpoint_host(url)
            for name, value in values.items():
                seen(host, cve_data.from_banner(value), f"{url} {name}: {value}"[:200])
        if self.headers_refused:
            c.mark_incomplete(VERSION_TITLES, f"{self.what}: Server headers not read (not approved)")
            if not sightings:  # Nothing else to match: the check did not run at all.
                hosts = ", ".join(dict.fromkeys(t.host for t in self.targets))
                return findings + [Finding(
                    phase=c.phase, target=hosts, title=f"{self.what} not run: not approved",
                    confidence="inconclusive",
                    evidence={"web_services": [t.url for t in self.targets]})]

        results: list[Finding] = []
        products_seen = []
        for s in sightings.values():
            product = cve_data.BY_KEY[s.product]
            hits = cve_data.match(data.by_product.get(s.product, []), s.product, s.version)
            products_seen.append({"host": s.host, "product": product.label, "version": s.version,
                                  "known_cves": len(hits), "from": s.sources})
            if not hits:
                continue
            worst = hits[0]
            severity = worst["severity"] or "unknown"
            c.logger.info("vulnscan: %s %s on %s: %d known CVE(s) for this version", product.label,
                          s.version, s.host, len(hits))
            results.append(Finding(
                phase=c.phase, target=s.host,
                title=f"{product.label} {s.version}: {len(hits)} known CVE(s) for this version",
                confidence="lead",
                taxonomy=["OWASP-A03"],
                evidence={
                    "tool": "version-check", "product": product.label, "version": s.version,
                    "cpe": list(product.cpes), "seen_in": s.sources,
                    "highest_cvss": worst["cvss"], "highest_severity": severity,
                    "cves": hits[:cve_data.MAX_CVES_LISTED],
                    "cves_listed": min(len(hits), cve_data.MAX_CVES_LISTED),
                    "note": "Matched by version string only. Linux distributions often fix CVEs without "
                            "changing the version (for example OpenSSL 1.0.2k-fips on RHEL), so confirm "
                            "with the vendor's advisories or a package-level scan before reporting.",
                },
            ))
        age = data.age_days()
        evidence: dict[str, Any] = {
            "cve_data": str(data.directory), "fetched_at": data.manifest.get("fetched_at"),
            "age_days": round(age, 1) if age is not None else None, "products": products_seen,
            "missing_cpe_files": data.missing, "headers_read": len(headers),
        }
        if self.headers_refused:
            evidence["headers_not_read"] = "not approved"
        stale = age is None or age > cve_data.STALE_DAYS
        if stale:
            evidence["stale_note"] = (f"CVE data is older than {cve_data.STALE_DAYS} days or undated; run "
                                      "--update-cve-data. Newer CVEs are missing.")
            c.logger.warning("vulnscan: CVE data in %s is stale (%s days)", data.directory,
                             evidence["age_days"])
        summary = Finding(
            phase=c.phase, target=", ".join(dict.fromkeys(s.host for s in sightings.values())) or "-",
            title=f"{self.what} completed: {len(results)} product version(s) with known CVE(s)",
            summary=True,
            confidence="inconclusive" if stale else "lead", evidence=evidence)
        return findings + [summary] + results

    def _fetch_headers(self) -> tuple[list[Finding], dict[str, dict[str, str]]]:
        c = self.c
        hosts = list(dict.fromkeys(t.host for t in self.targets))
        request = ActionRequest(
            phase=c.phase, target=", ".join(hosts),
            description=(f"Version check: one GET to each of {len(self.targets)} web service(s) "
                         f"({', '.join(t.url for t in self.targets)}) to read the Server and X-Powered-By "
                         "headers, at the pinned addresses and the engagement's rate."),
            high_impact=False, permitted=c.config.permissions.active_scanning, targets=tuple(hosts),
        )
        if not c.approval.request(request):
            c.logger.info("vulnscan: skipped reading Server headers (not approved)")
            self.headers_refused = True
            return [], {}
        findings: list[Finding] = []
        out: dict[str, dict[str, str]] = {}
        for t in self.targets:
            addresses, new = c.pin_host(t.host)
            findings += new
            if not addresses:
                continue
            e = t.endpoint
            client = PinnedClient(Endpoint(e.scheme, e.host, e.port, "/"), addresses, c._limiter, timeout=20)
            try:
                resp = client.request("GET", urlsplit(t.url).path or "/")
            except (OSError, ValueError) as exc:
                c.logger.info("vulnscan: could not read headers of %s: %s", t.url, exc)
                continue
            values = {name: _short(resp.headers[name.lower()], 200) for name in ("Server", "X-Powered-By")
                      if resp.headers.get(name.lower())}
            if values:
                out[t.url] = values
        return findings, out
