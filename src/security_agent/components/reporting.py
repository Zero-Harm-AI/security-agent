"""Validate, report, and retest; manage evidence.

The reporting phase does not scan. It serializes every finding collected by
earlier phases into a redacted report under the engagement's evidence
directory, separating confirmed findings from leads and inconclusive results.
The orchestrator runs it even when an earlier phase aborts the run.

Each run writes a new ``report-<UTC time>.json``; earlier reports are kept.
It also compares the run with the most recent earlier one (or ``--baseline``) so a
scheduled run can alert only on new findings; see ``security_agent.report_diff``.
"""

from __future__ import annotations

from pathlib import Path

from .base import Component, Finding


class ReportingComponent(Component):
    phase = "reporting"
    #: Earlier report to compare with; None means the most recent timestamped
    #: report in the evidence directory. Set by the orchestrator from ``--baseline``.
    baseline: str | Path | None = None

    def run(self, targets: list[str]) -> list[Finding]:
        path = self.evidence.write_report(
            baseline=self.baseline, unattended_allowed=self.config.unattended_approvals
        )
        self.logger.info("reporting: wrote %s (%s)", path, self.evidence.counts())
        comparison = self.evidence.comparison or {}
        if comparison.get("compared"):
            counts = comparison["counts"]
            self.logger.info(
                "reporting: compared with %s: %d new, %d still present, %d fixed, %d not rechecked",
                comparison["baseline"], counts["new"], counts["still_present"], counts["fixed"],
                counts["not_rechecked"],
            )
            for ref in comparison["new"]:
                self.logger.info("reporting: NEW %s finding on %s: %s", ref["confidence"], ref["target"],
                                 ref["title"])
        else:
            self.logger.info("reporting: not compared with an earlier report (%s)",
                             comparison.get("reason", "no earlier report"))
        used = self.evidence.unattended_approvals_used
        if used:
            self.logger.info("reporting: %d high-impact step(s) ran pre-approved without a prompt: %s",
                             len(used), ", ".join(e["step"] for e in used))
        # Reporting produces no new findings of its own.
        return []
