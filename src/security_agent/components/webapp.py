"""Web application and API testing.

So far this phase runs the AI surface checks from roadmap Phase C against the
endpoints the engagement lists under ``ai_surfaces``:

- C1 (``ai_llm``): garak probes an LLM endpoint for prompt injection and data
  exfiltration. Active: needs ``active_scanning`` or approval.
- C3 (``ai_mcp``): reads an MCP server's tool and prompt metadata and scans it
  for tool poisoning and shadowing with Cisco's mcp-scanner. A metadata read.

The rest of the webapp phase (ZAP passive spider, then the manual methodology
in docs/SECURITY-TESTING-ARCHITECTURE.md) is not built yet. With no AI
surfaces configured the phase is skipped, as before.

The AI endpoints are named explicitly in the engagement config rather than
discovered, so nothing a target returns can add one. Each endpoint's host must
pass ``ScopeGuard.require`` (preflight checks this too) and is pinned before
any traffic is sent; every request shares the engagement's rate limit.
"""

from __future__ import annotations

from typing import Any

from ..config import EngagementConfig, endpoint_host
from ..pinned_http import RateLimiter
from ..scope import ScopeGuard
from .ai_llm import GarakCheck
from .ai_mcp import MCPScanCheck
from .base import Component, Finding


def surface_scope_problems(config: EngagementConfig, scope: ScopeGuard) -> list[str]:
    """Preflight: every configured AI endpoint's host must be in scope."""
    problems = []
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
    required_tools: tuple[str, ...] = ("garak", "mcp-scanner")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.required_tools = self.tools_for(self.config)

    @classmethod
    def tools_for(cls, config: EngagementConfig) -> tuple[str, ...]:
        surfaces = config.ai_surfaces
        return tuple(
            tool for tool, used in (("garak", surfaces.llm_endpoints), ("mcp-scanner", surfaces.mcp_servers))
            if used
        )

    def run(self, targets: list[str]) -> list[Finding]:
        surfaces = self.config.ai_surfaces
        if not surfaces:
            raise NotImplementedError(
                "WebApp phase: no ai_surfaces configured, and the ZAP passive spider is not built yet."
            )
        # One limiter for the whole phase, so rate_limit_rps holds across endpoints.
        limiter = RateLimiter(self.config.scope.rate_limit_rps)
        findings: list[Finding] = []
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
