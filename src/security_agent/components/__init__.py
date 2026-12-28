"""Workflow components, one per phase of the testing workflow.

Each component receives the ScopeGuard, ApprovalGate, config, logger, and
EvidenceStore, and exposes a single ``run`` method that returns a list of
findings. ``surface`` (first, when ``surface_discovery`` is enabled) lists
subdomains from certificate transparency logs and only suggests the ones not in
scope; it never contacts the target. ``discovery``, ``infrastructure``, and
``reporting`` are implemented.
``vulnscan`` checks the web services found so far for known vulnerabilities
(CVEs) with nuclei templates when ``vuln_scan`` is enabled, and is otherwise
skipped.
``webapp`` runs the passive web scan (``web_crawl`` + ``zap_passive``) and the
AI surface checks (``ai_llm``, ``ai_mcp``) when the engagement configures them
and is otherwise skipped. There is no automation phase: scheduling and
alerting are left to whoever deploys the agent (see docs/AGENT-ARCHITECTURE.md).
"""

from .discovery import DiscoveryComponent
from .infrastructure import InfrastructureComponent
from .reporting import ReportingComponent
from .surface import SurfaceComponent
from .vuln_scan import VulnScanComponent
from .webapp import WebAppComponent

__all__ = [
    "SurfaceComponent",
    "DiscoveryComponent",
    "InfrastructureComponent",
    "VulnScanComponent",
    "WebAppComponent",
    "ReportingComponent",
]
