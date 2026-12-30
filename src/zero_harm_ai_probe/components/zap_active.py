"""ZAP active scans: injection and XSS rules against the web app and against APIs.

Unlike the passive scan, ZAP sends requests here: the attack payloads are
the point. Every one of them still goes through zhai-probe's guardrails:

- **Scoped proxy.** ZAP's upstream proxy is a ``ScopedProxy`` on 127.0.0.1,
  confirmed before anything is imported. Each target origin is reached under
  a virtual ``*.invalid`` name, which the proxy forwards to the origin's
  pinned address at the engagement's rate. Requests for anything else, and
  every ``CONNECT``, are refused and reported. ``.invalid`` never resolves, so
  if ZAP ever bypassed its proxy it would reach nothing.
- **Methods and budget.** Only the configured methods (GET by default) are
  forwarded. After ``max_requests``, or when the time window closes or the
  timeout passes, the scan is stopped and the run is marked partial.
- **Rules.** A dedicated scan policy enables only the configured rule IDs
  (injection and XSS by default). Rules the local ZAP does not have are
  listed in the evidence. ZAP's active scanning is still attack traffic, so
  each scan needs a human at the terminal (``high_impact``).

The web app scan starts from the crawl (the passive scan's crawl when it ran,
otherwise a new one with the same limits); the recorded traffic is imported
into ZAP under the virtual names and attacked from there. The API scan imports
the configured local OpenAPI file with its target set to the virtual name.

Alert text is target content: findings quote it truncated, the evidence store
redacts it, and nothing in it drives an action.
"""

from __future__ import annotations

import copy
import json
import re
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from ..approval import ActionRequest
from ..config import WebAppScan, endpoint_host
from ..pinned_http import Endpoint, PinnedClient, RateLimiter
from ..scoped_proxy import Route, ScopedProxy, virtual_authority
from . import zap_passive
from .base import Finding
from .web_crawl import Crawler, CrawlResult
from .zap_passive import ZapDaemon, ZapError, alert_findings

if TYPE_CHECKING:
    from .api_auth import ApiAuthCheck
    from .base import Component

POLICY = "zero-harm-ai-probe-injection"
#: CWEs of injection and XSS weaknesses (OWASP Top 10:2025 A05 Injection).
INJECTION_CWES = {
    "74", "77", "78", "79", "80", "89", "90", "91", "93", "94", "95", "96", "97", "113", "643", "917", "943",
    "1336",
}


def alert_taxonomy(alert: dict[str, Any], extra: tuple[str, ...] = ()) -> list[str]:
    return (["OWASP-A05"] if str(alert.get("cweid", "")) in INJECTION_CWES else []) + list(extra)


def origin_of(url: str) -> str:
    """``scheme://host[:port]`` of a URL, default port dropped, as ``Route.real_origin`` spells it."""
    e = Endpoint.parse(url)
    host = f"[{e.host}]" if ":" in e.host else e.host
    default = 443 if e.scheme == "https" else 80
    return f"{e.scheme}://{host.lower()}" + ("" if e.port == default else f":{e.port}")


def setup_policy(zap: ZapDaemon, rule_ids: list[int]) -> tuple[list[str], list[str]]:
    """Create the scan policy with only ``rule_ids`` enabled. Returns (enabled, not installed)."""
    zap.api.call("ascan", "action", "addScanPolicy", scanPolicyName=POLICY)
    zap.api.call("ascan", "action", "disableAllScanners", scanPolicyName=POLICY)
    scanners = zap.api.call("ascan", "view", "scanners", scanPolicyName=POLICY).get("scanners", [])
    available = {str(s.get("id")) for s in scanners if isinstance(s, dict)}
    wanted = [str(i) for i in rule_ids]
    enable = [i for i in wanted if i in available]
    missing = [i for i in wanted if i not in available]
    if not enable:
        raise ZapError("none of the configured scan rules is installed in this ZAP")
    zap.api.call("ascan", "action", "enableScanners", ids=",".join(enable), scanPolicyName=POLICY)
    scanners = zap.api.call("ascan", "view", "scanners", scanPolicyName=POLICY).get("scanners", [])
    enabled = {str(s.get("id")) for s in scanners
               if isinstance(s, dict) and str(s.get("enabled", "")).lower() == "true"}
    if enabled != set(enable):
        raise ZapError(f"ZAP did not confirm the scan policy (enabled: {sorted(enabled)})")
    return enable, missing


@dataclass
class ActiveRun:
    """What one active scan did, for evidence and findings."""

    alerts: list[dict[str, Any]] = field(default_factory=list)
    enabled_rules: list[str] = field(default_factory=list)
    missing_rules: list[str] = field(default_factory=list)
    progress: dict[str, int] = field(default_factory=dict)
    stopped: str | None = None
    error: str | None = None
    zap_version: str = ""
    command: list[str] = field(default_factory=list)


def run_active_scan(
    c: Component,
    *,
    zap_command: str,
    proxy: ScopedProxy,
    rule_ids: list[int],
    timeout_seconds: int,
    seed: Callable[[ZapDaemon], list[str]],
) -> ActiveRun:
    """Start ZAP behind ``proxy``, seed it, and actively scan the URLs ``seed`` returns."""
    run = ActiveRun()
    deadline = time.monotonic() + timeout_seconds
    try:
        with ZapDaemon(zap_command, min(timeout_seconds, 900), session="active") as zap:
            run.zap_version, run.command = zap.version, zap_passive.redacted_command(zap.cmd)
            zap.route_to_sink(proxy.port)
            c.logger.info("webapp: ZAP %s up on 127.0.0.1:%d; its traffic goes through the scoped proxy",
                          zap.version, zap.port)
            run.enabled_rules, run.missing_rules = setup_policy(zap, rule_ids)
            zap.api.call("ascan", "action", "setOptionThreadPerHost", Integer=2)
            zap.api.call("ascan", "action", "setOptionHostPerScan", Integer=1)
            zap.api.call("ascan", "action", "setOptionMaxScanDurationInMins",
                         Integer=max(1, timeout_seconds // 60))
            for url in seed(zap):
                if run.stopped:
                    break
                run.progress[url], run.stopped = _scan(zap, proxy, url, deadline)
            run.alerts = [a for a in zap.alerts() if str(a.get("pluginId")) in set(run.enabled_rules)]
    except (ZapError, OSError) as exc:
        run.error = str(exc)
        c.logger.error("webapp: ZAP active scan failed: %s", exc)
    for alert in run.alerts:
        alert["url"] = proxy.to_real(str(alert.get("url", "")))
    return run


def _scan(zap: ZapDaemon, proxy: ScopedProxy, url: str, deadline: float) -> tuple[int, str | None]:
    reply = zap.api.call("ascan", "action", "scan", url=url, recurse="true", inScopeOnly="false",
                         scanPolicyName=POLICY)
    scan_id = str(reply.get("scan", ""))
    if not scan_id.isdigit():
        raise ZapError(f"ZAP did not start an active scan of {proxy.to_real(url)}: {reply}")
    while True:
        status = zap.api.call("ascan", "view", "status", scanId=scan_id).get("status", 0)
        progress = int(status) if str(status).isdigit() else 0
        if progress >= 100:
            return 100, "request budget used or time window closed" if proxy.exhausted else None
        reason = ("request budget used or time window closed" if proxy.exhausted
                  else "timeout" if time.monotonic() > deadline else None)
        if reason:
            zap.api.call("ascan", "action", "stop", scanId=scan_id)
            return progress, reason
        time.sleep(zap_passive.POLL_SECONDS)


def mark_alerts_incomplete(c: Component, label: str, reason: str) -> None:
    """Earlier ``{label} [risk] ...`` alert findings were not looked for again."""
    c.mark_incomplete(re.escape(f"{label} ["), reason)


def scan_findings(c: Component, target: str, run: ActiveRun, proxy: ScopedProxy, *, what: str, label: str,
                  tool: str, evidence: dict[str, Any], extra_taxonomy: tuple[str, ...] = ()) -> list[Finding]:
    """Alert findings, refusal findings and the summary for one active scan."""
    evidence.update(proxy.summary(), zap_version=run.zap_version, command=run.command,
                    enabled_rules=run.enabled_rules, rules_not_installed=run.missing_rules,
                    scan_progress={proxy.to_real(k): v for k, v in run.progress.items()}, stopped=run.stopped)
    findings: list[Finding] = []
    if proxy.outside_count:
        c.logger.warning("webapp: ZAP asked for %d request(s) outside the engagement; all were refused",
                         proxy.outside_count)
        findings.append(Finding(
            phase=c.phase, target=target,
            title=f"{what}: ZAP asked to reach {proxy.outside_count} request target(s) outside the "
                  "engagement; all were refused",
            confidence="inconclusive",
            evidence={"examples": list(proxy.outside),
                      "note": "Out-of-band callbacks or links to other hosts. Nothing was sent."}))
    if run.missing_rules:
        c.logger.warning("webapp: ZAP does not have scan rule(s) %s; they were skipped",
                         ", ".join(run.missing_rules))
    if run.error is not None:
        mark_alerts_incomplete(c, label, f"{what} did not finish: {run.error}")
        return findings + [Finding(phase=c.phase, target=target, title=f"{what} did not finish: {run.error}",
                                   confidence="inconclusive", evidence=evidence)]
    results = alert_findings(c, run.alerts, label=label, tool=tool,
                             taxonomy=lambda a: alert_taxonomy(a, extra_taxonomy))
    complete = not (run.stopped or proxy.errors)
    evidence.update(alerts=len(run.alerts), alert_groups=len(results))
    c.logger.info("webapp: %s: %d request(s), %d alert(s) in %d group(s)%s", what, proxy.forwarded,
                  len(run.alerts), len(results), f" (stopped: {run.stopped})" if run.stopped else "")
    if not proxy.forwarded:
        mark_alerts_incomplete(c, label, f"{what}: ZAP sent no requests")
    elif not complete:
        mark_alerts_incomplete(c, label, f"{what} stopped early ({run.stopped or 'upstream errors'}) after "
                                         f"{proxy.forwarded} request(s)")
    if not proxy.forwarded:
        findings.append(Finding(phase=c.phase, target=target, title=f"{what}: ZAP sent no requests",
                                confidence="inconclusive", evidence=evidence))
        return findings + results
    findings.append(Finding(
        phase=c.phase, target=target,
        title=f"{what} completed: {proxy.forwarded} request(s), {len(results)} alert type(s)"
              + ("" if complete else " (partial)"),
        summary=True,
        confidence="lead" if complete else "inconclusive", evidence=evidence))
    return findings + results


def virtual_har(entries: list[dict[str, Any]], routes: dict[str, Route]) -> dict[str, Any]:
    """The crawl's HAR with each routed origin swapped for its virtual name."""
    out = []
    for entry in entries:
        url = entry["request"]["url"]
        route = routes.get(origin_of(url))
        if route is None:
            continue
        e = copy.deepcopy(entry)
        rest = url[len(route.real_origin):] if url.lower().startswith(route.real_origin.lower()) else ""
        e["request"]["url"] = route.virtual_origin + (rest or "/")
        host = {"name": "Host", "value": route.authority}
        headers = e["request"]["headers"]
        e["request"]["headers"] = [h if h["name"].lower() != "host" else host for h in headers]
        out.append(e)
    creator = {"name": "zero-harm-ai-probe", "version": "0.1"}
    return {"log": {"version": "1.2", "creator": creator, "entries": out}}


class ZapActiveCheck:
    """ZAP active scan (injection, XSS) of the crawled start URLs. Returns findings."""

    def __init__(self, component: Component, limiter: RateLimiter, crawl: CrawlResult | None = None) -> None:
        self.c = component
        self.limiter = limiter
        self.crawl = crawl

    def run(self, scan: WebAppScan) -> list[Finding]:
        c, active = self.c, scan.active_scan
        if not active.enabled:
            return []
        hosts: list[str] = []
        for url in scan.start_urls:
            host = endpoint_host(url)
            c.scope.require(host)  # Fail closed: ScopeError aborts the run.
            if host not in hosts:
                hosts.append(host)
        target = ", ".join(hosts)
        what = "Active web scan"
        request = ActionRequest(
            phase=c.phase, target=target,
            description=(
                f"Active web scan: OWASP ZAP attacks the crawled pages of {len(scan.start_urls)} start "
                f"URL(s) with {len(active.scan_rule_ids)} injection/XSS rule(s), methods "
                f"{', '.join(m.upper() for m in active.methods)}, at most {active.max_requests} requests at "
                f"{c.config.scope.rate_limit_rps}/s, through a loopback proxy that only reaches the pinned "
                "start-URL origins. Attack payloads can change or break data on the target."
            ),
            high_impact=True,
            permitted=c.config.permissions.active_scanning,
            step="zap_active_scan",
            targets=tuple(hosts),
        )
        if not c.approval.request(request):
            c.logger.info("webapp: skipped the active web scan of %s (not approved)", target)
            mark_alerts_incomplete(c, "ZAP active", f"{what} not approved")
            return []
        if shutil.which(scan.zap_command) is None:
            c.logger.warning("webapp: %s not found; recording inconclusive", scan.zap_command)
            mark_alerts_incomplete(c, "ZAP active", f"{what} not run: ZAP unavailable")
            return [Finding(phase=c.phase, target=target,
                            title=f"{what} not run: ZAP unavailable ({scan.zap_command})",
                            confidence="inconclusive", evidence={"zap_command": scan.zap_command})]
        findings: list[Finding] = []
        crawl = self.crawl
        if crawl is None or not crawl.har_entries:
            crawl = Crawler(c, self.limiter, scan).run()
            findings.extend(crawl.findings)
        routes: dict[str, Route] = {}
        for url in scan.start_urls:
            origin = origin_of(url)
            host = endpoint_host(url)
            if origin in routes:
                continue
            addresses = tuple(crawl.pinned.get(host, ()))
            if not addresses:
                pinned, new = c.pin_target(host)
                findings.extend(new)
                addresses = pinned.addresses
            if addresses:
                e = Endpoint.parse(url)
                root = Endpoint(e.scheme, e.host, e.port, "/")
                client = PinnedClient(root, addresses, self.limiter, timeout=30)
                routes[origin] = Route(virtual_authority(len(routes) + 1), client)
        har = virtual_har(crawl.har_entries, routes)
        evidence: dict[str, Any] = {"start_urls": list(scan.start_urls), "crawled_responses": crawl.pages,
                                    "imported_entries": len(har["log"]["entries"])}
        if not har["log"]["entries"]:
            mark_alerts_incomplete(c, "ZAP active", f"{what}: nothing crawled to attack")
            return findings + [Finding(phase=c.phase, target=target,
                                       title=f"{what}: nothing crawled to attack",
                                       confidence="inconclusive", evidence=evidence)]

        def seed(zap: ZapDaemon) -> list[str]:
            path = zap.home / "crawl-virtual.har"
            path.write_text(json.dumps(har))
            zap.import_har(path)
            return [r.virtual_origin + "/" for r in routes.values()]

        proxy = ScopedProxy(routes.values(), methods=active.methods, max_requests=active.max_requests,
                            in_window=c.scope.in_time_window, skip_patterns=scan.skip_url_patterns)
        with proxy:
            run = run_active_scan(c, zap_command=scan.zap_command, proxy=proxy,
                                  rule_ids=active.scan_rule_ids, timeout_seconds=active.timeout_seconds,
                                  seed=seed)
        return findings + scan_findings(c, target, run, proxy, what=what, label="ZAP active",
                                        tool="zap-active", evidence=evidence)


class ZapApiScanCheck:
    """ZAP active scan of one API from its OpenAPI file. Returns findings."""

    def __init__(self, auth: ApiAuthCheck, limiter: RateLimiter) -> None:
        self.auth = auth
        self.c = auth.c
        self.limiter = limiter

    def run(self) -> list[Finding]:
        api, c = self.auth.api, self.c
        zs = api.zap_api_scan
        if not zs.enabled:
            return []
        findings = self.auth.prepare()
        if not self.auth.addresses:
            return findings
        target = self.auth.host
        what = f"{api.name}: ZAP API scan"
        label = f"{api.name}: ZAP API"
        zap_command = c.config.webapp.zap_command
        request = ActionRequest(
            phase=c.phase, target=target,
            description=(
                f"ZAP API scan of {api.name}: import {api.openapi_spec} (ZAP sends a request per operation), "
                f"then {len(zs.scan_rule_ids)} injection/XSS rule(s), methods "
                f"{', '.join(m.upper() for m in zs.methods)}, at most {zs.max_requests} requests at "
                f"{c.config.scope.rate_limit_rps}/s through a loopback proxy to "
                f"{', '.join(self.auth.addresses)}"
                + (f" as {zs.identity}" if zs.identity else ", without credentials")
                + ". Attack payloads can change or break data on the target."
            ),
            high_impact=True,
            permitted=c.config.permissions.active_scanning,
            step="zap_api_scan",
        )
        if not c.approval.request(request):
            c.logger.info("webapp: %s: ZAP API scan skipped (not approved)", api.name)
            mark_alerts_incomplete(c, label, f"{what} not approved")
            return findings
        if shutil.which(zap_command) is None:
            c.logger.warning("webapp: %s not found; recording inconclusive", zap_command)
            mark_alerts_incomplete(c, label, f"{what} not run: ZAP unavailable")
            return findings + [Finding(phase=c.phase, target=target,
                                       title=f"{what} not run: ZAP unavailable ({zap_command})",
                                       confidence="inconclusive", evidence={"zap_command": zap_command})]
        if not Path(api.openapi_spec or "").is_file():
            mark_alerts_incomplete(c, label, f"{what} not run: OpenAPI file not found")
            return findings + [Finding(phase=c.phase, target=target,
                                       title=f"{what} not run: OpenAPI file {api.openapi_spec} not found",
                                       confidence="inconclusive", evidence={"spec": api.openapi_spec})]
        auth = None
        if zs.identity is not None:
            token = self.auth.token(zs.identity)
            findings.extend(self.auth._drain())
            if token is None:
                mark_alerts_incomplete(c, label, f"{what} not run: no token for {zs.identity}")
                return findings
            auth = (api.auth_header, self.auth.client.auth_value(token))  # type: ignore[union-attr]
        base = Endpoint.parse(api.base_url)
        client = PinnedClient(Endpoint(base.scheme, base.host, base.port, "/"), self.auth.addresses,
                              self.limiter, timeout=30)
        route = Route(virtual_authority(1, "api"), client, auth=auth)
        base_path = urlsplit(api.base_url).path.rstrip("/")
        spec = str(Path(api.openapi_spec or "").resolve())

        def seed(zap: ZapDaemon) -> list[str]:
            zap.api.call("openapi", "action", "importFile", file=spec,
                         target=route.virtual_origin + base_path)
            return [route.virtual_origin + (base_path or "/")]

        proxy = ScopedProxy([route], methods=zs.methods, max_requests=zs.max_requests,
                            in_window=c.scope.in_time_window, skip_patterns=api.skip_url_patterns)
        with proxy:
            run = run_active_scan(c, zap_command=zap_command, proxy=proxy, rule_ids=zs.scan_rule_ids,
                                  timeout_seconds=zs.timeout_seconds, seed=seed)
        evidence: dict[str, Any] = {"api": api.name, "spec": api.openapi_spec, "identity": zs.identity}
        return findings + scan_findings(c, target, run, proxy, what=what, label=label,
                                        tool="zap-api-scan", evidence=evidence)
