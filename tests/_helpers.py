"""Shared test helpers."""

from __future__ import annotations

from zero_harm_ai_probe.approval import ApprovalGate
from zero_harm_ai_probe.audit import build_logger
from zero_harm_ai_probe.config import EngagementConfig, Permissions, Scope
from zero_harm_ai_probe.evidence import EvidenceStore
from zero_harm_ai_probe.report_format import timestamped_reports
from zero_harm_ai_probe.scope import ScopeGuard


def report_file(evidence_dir):
    """The newest timestamped report in ``evidence_dir`` (fails if there is none)."""
    reports = timestamped_reports(evidence_dir)
    assert reports, f"no report-<time>.json in {evidence_dir}"
    return reports[-1]


def no_human(_banner: str) -> None:
    """Approval prompt stand-in for "no terminal": the gate must deny."""
    return None


def fake_resolver(mapping: dict[str, list[str]] | None = None):
    """Resolver that never touches the network."""
    mapping = mapping or {}

    def resolve(name: str) -> list[str]:
        if name not in mapping:
            raise OSError("not in fake DNS")
        return mapping[name]

    return resolve


def make_config(
    tmp_path,
    *,
    active_scanning=False,
    require_approval=True,
    excluded=None,
    time_windows=None,
) -> EngagementConfig:
    return EngagementConfig(
        name="t",
        authorized_by="Owner",
        authorization_ref="TICKET-1",
        scope=Scope(
            domains=["staging.example.com"],
            ip_ranges=["10.0.5.0/24"],
            excluded=list(excluded or []),
            time_windows=list(time_windows or []),
        ),
        permissions=Permissions(active_scanning=active_scanning),
        require_human_approval=require_approval,
        # Tests must pass whether or not zero-harm-ai-detectors is installed.
        reporting={"evidence_dir": str(tmp_path / "evidence"), "allow_unscanned_report": True},
    )


#: What the shared test domain resolves to unless a test says otherwise:
#: inside make_config's 10.0.5.0/24 range and not excluded.
STAGING_IP = "10.0.5.10"


def sequence_resolver(*answers: list[str]):
    """Resolver that gives a different answer on each call, like a rebinding
    DNS server with a zero TTL. The last answer repeats once the list runs out.
    Records each name it was asked for in ``.calls``."""
    remaining = list(answers)
    calls: list[str] = []

    def resolve(name: str) -> list[str]:
        calls.append(name)
        return remaining.pop(0) if len(remaining) > 1 else remaining[0]

    resolve.calls = calls  # type: ignore[attr-defined]
    return resolve


def make_deps(cfg, *, auto_yes=False, prompt=no_human, resolver=None):
    resolver = resolver or fake_resolver({"staging.example.com": [STAGING_IP]})
    scope = ScopeGuard(cfg.scope, resolver=resolver)
    logger = build_logger(name="test", evidence_dir=cfg.reporting["evidence_dir"])
    evidence = EvidenceStore(cfg.reporting["evidence_dir"], cfg.reporting.get("redact_secrets", True), logger=logger)
    approval = ApprovalGate(cfg.require_human_approval, auto_yes=auto_yes, logger=logger, prompt=prompt,
                            unattended=cfg.unattended_approvals, scope=scope,
                            record=evidence.record_unattended_approval)
    return scope, approval, cfg, logger, evidence
