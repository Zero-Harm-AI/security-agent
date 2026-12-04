"""Web application and API testing.

The phase runs whatever the engagement configures, in this order:

- Passive web scan (``webapp.start_urls``, see ``zap_passive``): the agent
  crawls the in-scope start URLs itself (GET only, pinned addresses, the
  engagement's rate limit and request budget, out-of-scope links dropped) and
  OWASP ZAP runs its passive rules over the recorded traffic. ZAP sends
  nothing: its upstream proxy is a loopback sink. Needs ``active_scanning``
  or approval, since the crawl sends many requests.

- C1 (``ai_llm``): garak probes an LLM endpoint for prompt injection and data
  exfiltration. Active: needs ``active_scanning`` or approval.
- C3 (``ai_mcp``): reads an MCP server's tool and prompt metadata and scans it
  for tool poisoning and shadowing with Cisco's mcp-scanner. A metadata read.

Active web scanning (ZAP active rules, fuzzing) is not built; the manual
methodology in docs/SECURITY-TESTING-ARCHITECTURE.md covers it. With neither
start URLs nor AI surfaces configured the phase is skipped.

Start URLs and AI endpoints are named explicitly in the engagement config, so
nothing a target returns can add one. Each one's host must pass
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
from .base import Component, Finding
from .zap_passive import ZapPassiveCheck


def surface_scope_problems(config: EngagementConfig, scope: ScopeGuard) -> list[str]:
    """Preflight: every configured start URL's and AI endpoint's host must be in scope."""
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
    return problems


class WebAppComponent(Component):
    phase = "webapp"
    #: Every tool this phase can use (``--check`` lists them all). An instance
    #: narrows this to the checks its engagement configures.
    required_tools: tuple[str, ...] = ("zap.sh", "garak", "mcp-scanner")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.required_tools = self.tools_for(self.config)

    @classmethod
    def tools_for(cls, config: EngagementConfig) -> tuple[str, ...]:
        surfaces = config.ai_surfaces
        return tuple(
            tool for tool, used in (
                (config.webapp.zap_command, config.webapp.start_urls),
                ("garak", surfaces.llm_endpoints),
                ("mcp-scanner", surfaces.mcp_servers),
            )
            if used
        )

    def run(self, targets: list[str]) -> list[Finding]:
        surfaces = self.config.ai_surfaces
        scan = self.config.webapp
        if not surfaces and not scan:
            raise NotImplementedError(
                "WebApp phase: nothing configured (no webapp.start_urls and no ai_surfaces)."
            )
        # One limiter for the whole phase, so rate_limit_rps holds across the crawl and endpoints.
        limiter = RateLimiter(self.config.scope.rate_limit_rps)
        findings: list[Finding] = []
        if scan:
            new = ZapPassiveCheck(self, limiter).run(scan)
            for finding in new:
                self.evidence.record(finding)
            findings.extend(new)
        for endpoint in surfaces.llm_endpoints:
            new = GarakCheck(self, limiter).run(endpoint)
            for finding in new:
                self.evidence.record(finding)
            findings.extend(new)
        for server in surfaces.mcp_servers:
            new = MCPScanCheck(self, limiter).run(server)
            for finding in new:
                self.evidence.record(finding)
            findings.extend(new)
        return findings
