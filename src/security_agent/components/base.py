"""Shared base class for workflow components."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from logging import Logger
from typing import Any, Literal, get_args

from ..approval import ApprovalGate
from ..config import EngagementConfig
from ..evidence import EvidenceStore
from ..scope import ScopeGuard
from ..taxonomy import normalize_taxonomy

Confidence = Literal["confirmed", "lead", "inconclusive"]


@dataclass
class Finding:
    phase: str
    target: str
    title: str
    confidence: Confidence = "lead"
    evidence: dict[str, Any] = field(default_factory=dict)
    #: Optional AI risk taxonomy IDs, e.g. ``["OWASP-LLM01", "ASI01", "AML.T0051"]``.
    #: Spellings are normalized and unknown IDs are kept; see ``security_agent.taxonomy``.
    taxonomy: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.confidence not in get_args(Confidence):
            raise ValueError(
                f"confidence must be one of {get_args(Confidence)}, got {self.confidence!r}"
            )
        self.taxonomy = normalize_taxonomy(self.taxonomy)


class Component(ABC):
    #: Human-readable phase name, used in logs and findings.
    phase: str = "base"
    #: Executables this phase shells out to, checked on PATH by the startup
    #: preflight (see ``security_agent.tools``). Missing ones are a warning by
    #: default; the phase itself still records an inconclusive finding.
    required_tools: tuple[str, ...] = ()

    def __init__(
        self,
        scope: ScopeGuard,
        approval: ApprovalGate,
        config: EngagementConfig,
        logger: Logger,
        evidence: EvidenceStore,
    ) -> None:
        self.scope = scope
        self.approval = approval
        self.config = config
        self.logger = logger
        self.evidence = evidence

    @abstractmethod
    def run(self, targets: list[str]) -> list[Finding]:
        """Execute this phase against in-scope targets and return findings."""
        raise NotImplementedError
