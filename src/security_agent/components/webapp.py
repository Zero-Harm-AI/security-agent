"""Web application and API testing.

The phase runs whatever the engagement configures, in this order:

- Passive web scan (``webapp.start_urls``, see ``zap_passive``): the agent
  crawls the in-scope start URLs itself (GET only, pinned addresses, the
  engagement's rate limit and request budget, out-of-scope links dropped) and
  OWASP ZAP runs its passive rules over the recorded traffic. ZAP sends
  nothing: its upstream proxy is a loopback sink. Needs ``active_scanning``
  or approval, since the crawl sends many requests.

- C1 (``ai_llm``) and C2 (``ai_promptfoo``): garak and promptfoo probe an LLM
  endpoint for prompt injection and data exfiltration, in the order the
  endpoint's ``probers`` lists them, sharing its ``max_requests``. Active:
  needs ``active_scanning`` or approval.
- C3 (``ai_mcp``): reads an MCP server's tool and prompt metadata and scans it
  for tool poisoning and shadowing with Cisco's mcp-scanner. A metadata read.

- Active web scan (``webapp.active_scan``, see ``zap_active``): ZAP's
  injection and XSS rules attack the crawled pages, through a scoped loopback
  proxy that only reaches the pinned start-URL origins. Always needs a human.

- API checks (``apis``, see ``api_auth``, ``api_schemathesis`` and
  ``zap_active``), per API in this order: authentication and authorization
  checks with the configured test identities (JWT flaws, token reuse after
  logout, BOLA, function-level access, mass assignment); Schemathesis fuzzing
  and the ZAP API scan from the OpenAPI file; then password guessing and the
  lockout probe, last because they can lock accounts.

With no start URLs, AI surfaces or APIs configured the phase is skipped.

Start URLs, AI endpoints and APIs are named explicitly in the engagement
config, so nothing a target returns can add one. Each one's host must pass
``ScopeGuard.require`` (preflight checks this too) and is pinned before any
traffic is sent; every request in the phase shares one rate limiter.
"""

from __future__ import annotations

from typing import Any

from ..config import EngagementConfig, endpoint_host
from ..pinned_http import RateLimiter
from ..scope import ScopeGuard
from .ai_llm import GarakCheck
from .ai_mcp import MCPScanCheck
from .ai_promptfoo import PromptfooCheck
from .api_auth import ApiAuthCheck
from .api_schemathesis import SchemathesisCheck
from .base import Component, Finding
from .zap_active import ZapActiveCheck, ZapApiScanCheck
from .zap_passive import ZapPassiveCheck


def surface_scope_problems(config: EngagementConfig, scope: ScopeGuard) -> list[str]:
    """Preflight: the host of every configured start URL, AI endpoint, API and
    ``vuln_scan`` URL must be in scope."""
    problems = []
    for i, url in enumerate(config.webapp.start_urls):
        host = endpoint_host(url)
        if host and not scope.is_in_scope(host):
            problems.append(f"webapp.start_urls[{i}]: host {host!r} is not in the authorized scope.")
    surfaces = config.ai_surfaces
    for kind, entries in (("llm_endpoints", surfaces.llm_endpoints), ("mcp_servers", surfaces.mcp_servers)):
        for entry in entries:
            host = endpoint_host(entry.url)
            if host and not scope.is_in_scope(host):
                problems.append(
                    f"ai_surfaces.{kind}[{entry.name}]: host {host!r} is not in the authorized scope."
                )
    for api in config.apis:
        host = endpoint_host(api.base_url)
        if host and not scope.is_in_scope(host):
            problems.append(f"apis[{api.name}]: host {host!r} is not in the authorized scope.")
    if config.vuln_scan.enabled:
        for i, url in enumerate(config.vuln_scan.urls):
            host = endpoint_host(url)
            if host and not scope.is_in_scope(host):
                problems.append(f"vuln_scan.urls[{i}]: host {host!r} is not in the authorized scope.")
    return problems


class WebAppComponent(Component):
    phase = "webapp"
    #: Every tool this phase can use (``--check`` lists them all). An instance
    #: narrows this to the checks its engagement configures.
    required_tools: tuple[str, ...] = ("zap.sh", "garak", "promptfoo", "mcp-scanner", "schemathesis")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.required_tools = self.tools_for(self.config)

    @classmethod
    def tools_for(cls, config: EngagementConfig) -> tuple[str, ...]:
        surfaces = config.ai_surfaces
        tools: list[str] = []
        for tool, used in (
            (config.webapp.zap_command, config.webapp.start_urls
             or any(api.zap_api_scan.enabled for api in config.apis)),
            ("garak", any("garak" in e.probers for e in surfaces.llm_endpoints)),
            ("promptfoo", any("promptfoo" in e.probers for e in surfaces.llm_endpoints)),
            ("mcp-scanner", surfaces.mcp_servers),
            *((api.schemathesis.command, api.schemathesis.enabled) for api in config.apis),
        ):
            if used and tool not in tools:
                tools.append(tool)
        return tuple(tools)

    def run(self, targets: list[str]) -> list[Finding]:
        surfaces = self.config.ai_surfaces
        scan = self.config.webapp
        apis = self.config.apis
        if not surfaces and not scan and not apis:
            raise NotImplementedError(
                "WebApp phase: nothing configured (no webapp.start_urls, ai_surfaces or apis)."
            )
        # One limiter for the whole phase, so rate_limit_rps holds across the crawl and endpoints.
        limiter = RateLimiter(self.config.scope.rate_limit_rps)
        findings: list[Finding] = []

        def record(new: list[Finding]) -> None:
            for finding in new:
                self.evidence.record(finding)
            findings.extend(new)

        if scan:
            passive = ZapPassiveCheck(self, limiter)
            record(passive.run(scan))
            if scan.active_scan.enabled:
                record(ZapActiveCheck(self, limiter, passive.crawl).run(scan))
        for api in apis:
            check = ApiAuthCheck(self, limiter, api)
            record(check.run_access())
            record(SchemathesisCheck(check, limiter).run())
            record(ZapApiScanCheck(check, limiter).run())
            record(check.run_login_attacks())
        for endpoint in surfaces.llm_endpoints:
            record(self._probe_llm(endpoint, limiter))
        for server in surfaces.mcp_servers:
            new = MCPScanCheck(self, limiter).run(server)
            for finding in new:
                self.evidence.record(finding)
            findings.extend(new)
        return findings

    def _probe_llm(self, endpoint: Any, limiter: RateLimiter) -> list[Finding]:
        """Run the endpoint's probers in order; together they get ``max_requests``."""
        findings: list[Finding] = []
        remaining = endpoint.max_requests
        for prober in endpoint.probers:
            if remaining <= 0:
                self.logger.warning("webapp: %s: request budget used up before %s", endpoint.name, prober)
                findings.append(Finding(
                    phase=self.phase, target=endpoint_host(endpoint.url),
                    title=f"{prober} on {endpoint.name} not run: max_requests used up by earlier probers",
                    confidence="inconclusive",
                    evidence={"endpoint": endpoint.name, "url": endpoint.url,
                              "max_requests": endpoint.max_requests},
                ))
                continue
            check_cls = PromptfooCheck if prober == "promptfoo" else GarakCheck
            check = check_cls(self, limiter, budget=remaining)
            findings.extend(check.run(endpoint))
            remaining -= check.forwarded
        return findings
