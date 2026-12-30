"""Validate, report, and retest; manage evidence.

The reporting phase does not scan. It serializes every finding collected by
earlier phases into a redacted report under the engagement's evidence
directory, separating confirmed findings from leads and inconclusive results.
The orchestrator runs it even when an earlier phase aborts the run.

Each run writes a new ``report-<UTC time>.json``; earlier reports are kept.
zhai-probe does not compare runs: each finding's ``fingerprint`` and the
report's ``incomplete_checks`` let other tools do it (see
``zero_harm_ai_probe.report_format``).
"""

from __future__ import annotations

from .base import Component, Finding


class ReportingComponent(Component):
    phase = "reporting"

    def run(self, targets: list[str]) -> list[Finding]:
        path = self.evidence.write_report(unattended_allowed=self.config.unattended_approvals)
        self.logger.info("reporting: wrote %s (%s)", path, self.evidence.counts())
        used = self.evidence.unattended_approvals_used
        if used:
            self.logger.info("reporting: %d high-impact step(s) ran pre-approved without a prompt: %s",
                             len(used), ", ".join(e["step"] for e in used))
        # Reporting produces no new findings of its own.
        return []
