"""Workflow components, one per phase of the testing workflow.

Each component receives the ScopeGuard, ApprovalGate, config, logger, and
EvidenceStore, and exposes a single ``run`` method that returns a list of
findings. ``discovery``, ``infrastructure``, and ``reporting`` are implemented.
``webapp`` runs the passive web scan (``web_crawl`` + ``zap_passive``) and the
AI surface checks (``ai_llm``, ``ai_mcp``) when the engagement configures them
and is otherwise skipped; ``automation`` is still a
stub that raises NotImplementedError.
"""

from .automation import AutomationComponent
from .discovery import DiscoveryComponent
from .infrastructure import InfrastructureComponent
from .reporting import ReportingComponent
from .webapp import WebAppComponent

__all__ = [
    "DiscoveryComponent",
    "InfrastructureComponent",
    "WebAppComponent",
    "AutomationComponent",
    "ReportingComponent",
]
