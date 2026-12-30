"""Shared base class for workflow components."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from logging import Logger
from typing import Any, Literal, get_args

from ..approval import ApprovalGate
from ..config import EngagementConfig
from ..evidence import EvidenceStore
from ..scope import PinnedTarget, ScopeGuard
from ..severity import SEVERITIES
from ..taxonomy import normalize_taxonomy

Confidence = Literal["confirmed", "lead", "inconclusive"]


class PhaseSkipped(Exception):
    """Raised by ``Component.run`` when the config turns the phase off or gives it nothing to do.

    The message says why (e.g. "turned off in the config (vuln_scan.enabled is false)");
    the pipeline logs it and moves on to the next phase.
    """


@dataclass
class Finding:
    phase: str
    target: str
    title: str
    confidence: Confidence = "lead"
    evidence: dict[str, Any] = field(default_factory=dict)
    #: Optional AI risk taxonomy IDs, e.g. ``["OWASP-LLM01", "ASI01", "AML.T0051"]``.
    #: Spellings are normalized and unknown IDs are kept; see ``zero_harm_ai_probe.taxonomy``.
    taxonomy: list[str] = field(default_factory=list)
    #: True for a check's run summary ("Discovery scan completed: 4 open
    #: port(s)"). It is kept in the report and marked ``"summary": true`` so a
    #: tool comparing reports can skip it: its title changes with the counts
    #: and tells nothing about the target being fixed or newly vulnerable.
    summary: bool = False
    #: zhai-probe's own rating for this finding (``critical``, ``high``,
    #: ``medium``, ``low``, ``info``), set by zhai-probe's own checks; ``None``
    #: when the finding is not a problem (inconclusive results, summaries) or
    #: when the tool that found it rated it in its evidence. Each rating and
    #: its reason is in docs/SEVERITY.md. Not part of the fingerprint.
    severity: str | None = None

    def __post_init__(self) -> None:
        if self.confidence not in get_args(Confidence):
            raise ValueError(
                f"confidence must be one of {get_args(Confidence)}, got {self.confidence!r}"
            )
        if self.severity is not None and self.severity not in SEVERITIES:
            raise ValueError(f"severity must be None or one of {SEVERITIES}, got {self.severity!r}")
        self.taxonomy = normalize_taxonomy(self.taxonomy)


class Component(ABC):
    #: Human-readable phase name, used in logs and findings.
    phase: str = "base"
    #: Executables this phase shells out to, checked on PATH by the startup
    #: preflight (see ``zero_harm_ai_probe.tools``). Missing ones are a warning by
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

    @classmethod
    def tools_for(cls, config: EngagementConfig) -> tuple[str, ...]:
        """The tools this phase needs for ``config`` (default: all it declares)."""
        return cls.required_tools

    @abstractmethod
    def run(self, targets: list[str]) -> list[Finding]:
        """Execute this phase against in-scope targets and return findings."""
        raise NotImplementedError

    def mark_incomplete(self, titles: str, reason: str, *, target: str | None = None) -> None:
        """Record that a check of this phase stopped early or did not run.

        ``titles`` is a regular expression matched at the start of the titles
        of the findings the check produces (usually ``re.escape`` of a prefix).
        The report lists it under ``incomplete_checks``, so a finding of an
        earlier run that matches it and is missing now was not looked for
        again, rather than fixed. See ``EvidenceStore.mark_incomplete``.
        """
        self.evidence.mark_incomplete(self.phase, titles, reason, target=target)

    def pin_target(self, target: str) -> tuple[PinnedTarget, list[Finding]]:
        """Resolve a target once and return what may be scanned, plus findings.

        The returned ``PinnedTarget.addresses`` are the only things a phase may
        put in a tool's argv (see ``ScopeGuard.pin`` for the DNS-rebinding
        reasoning). Resolved addresses that failed the scope check, or a domain
        that resolved to nothing usable, become inconclusive findings so the
        tester sees them; they carry no ``port`` key, so no later phase acts
        on them.
        """
        pinned = self.scope.pin(target)
        findings: list[Finding] = []
        for addr, reason in pinned.refused:
            self.logger.warning(
                "%s: %s resolved to %s (%s); not scanned", self.phase, target, addr, reason
            )
            findings.append(Finding(
                phase=self.phase, target=target,
                title=f"Resolved address refused: {target} -> {addr} (not scanned)",
                confidence="inconclusive",
                evidence={"refused_address": addr, "reason": reason,
                          "resolved_addresses": list(pinned.resolved)},
            ))
        if not pinned.addresses:
            reason = pinned.error or "no resolved address passed the scope check"
            self.logger.warning("%s: %s not scanned: %s", self.phase, target, reason)
            findings.append(Finding(
                phase=self.phase, target=target,
                title=f"{self.phase.capitalize()} not run: {reason}",
                confidence="inconclusive",
                evidence={"resolved_addresses": list(pinned.resolved), "reason": reason},
            ))
        return pinned, findings
