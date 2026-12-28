"""Agent entry point.

Loads an engagement config, enforces scope, and runs the workflow phases in
order. Implemented phases run; phases still stubbed are logged and skipped so
the pipeline completes. Anything beyond standing permissions goes through the
approval gate, and scope or time-window violations abort the run. High-impact
steps need a human unless the engagement pre-approves them by ID in
``unattended_approvals``. The report is written however the run ends, so
evidence gathered before an abort is never lost.

Scheduling unattended runs (cron, CI, Kubernetes) and alerting are left to
whoever deploys the agent. It supports them with one command, exit codes, a
a timestamped report per run (``report-<UTC time>.json``), and a comparison
with the most recent earlier report:

- 0: the run completed (and, with ``--fail-on-new``, found nothing new)
- 1: refused by preflight, or aborted (scope or time window)
- 2: config file not found
- 3: ``--fail-on-new`` is set and the run found new findings at that level
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import webbrowser
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from . import cms_data, cve_data
from .approval import ApprovalGate
from .audit import RedactingFilter, build_logger
from .components import (
    DiscoveryComponent,
    InfrastructureComponent,
    ReportingComponent,
    SurfaceComponent,
    VulnScanComponent,
    WebAppComponent,
)
from .components.base import Finding
from .components.leaked_credentials import preflight as leaked_credentials_preflight
from .components.surface import SOURCE_LABELS
from .components.webapp import surface_scope_problems
from .config import ConfigError, EngagementConfig
from .evidence import EvidenceStore, detectors_available
from .report_diff import new_at_or_above
from .scope import Resolver, ScopeError, ScopeGuard, resolve_host
from .status import StatusLogHandler, StatusServer, StatusTracker
from .tools import ToolStatus, check_tools, format_tool_table, tool_problems

#: Workflow phases in run order. Reporting always runs last.
PHASES = (
    SurfaceComponent,
    DiscoveryComponent,
    InfrastructureComponent,
    VulnScanComponent,
    WebAppComponent,
    ReportingComponent,
)

#: Exit code when ``--fail-on-new`` finds new findings.
EXIT_NEW_FINDINGS = 3


class Agent:
    def __init__(
        self,
        config: EngagementConfig,
        *,
        auto_approve: bool = False,
        resolver: Resolver = resolve_host,
        baseline: str | Path | None = None,
    ) -> None:
        self.config = config
        self.scope = ScopeGuard(config.scope, resolver=resolver)
        self._resolver = resolver
        self.status: StatusTracker | None = None
        evidence_dir = config.reporting.get("evidence_dir", "evidence")
        self.logger = build_logger(evidence_dir=evidence_dir)
        self.evidence = EvidenceStore(
            evidence_dir=evidence_dir,
            redact_secrets=config.reporting.get("redact_secrets", True),
            logger=self.logger,
        )
        if self.evidence.content_scanning_enabled:
            self.logger.addFilter(RedactingFilter(self.evidence.scan_text))
        self.approval = ApprovalGate(
            config.require_human_approval, auto_yes=auto_approve, logger=self.logger,
            unattended=config.unattended_approvals, scope=self.scope,
            record=self.evidence.record_unattended_approval,
        )
        deps = (self.scope, self.approval, self.config, self.logger, self.evidence)
        self.components = [phase(*deps) for phase in PHASES]
        self.reporting = self.components[-1]
        self.reporting.baseline = baseline
        if config.unattended_approvals:
            self.logger.info(
                "approval: pre-approved high-impact steps (unattended_approvals): %s",
                ", ".join(config.unattended_approvals),
            )
        self.tool_statuses: list[ToolStatus] = []

    @property
    def phase_names(self) -> list[str]:
        """Phase names in run order, for seeding a status tracker."""
        return [component.phase for component in self.components]

    def enable_status(self, tracker: StatusTracker) -> None:
        """Report progress to ``tracker`` and mirror the log feed to it.

        The log handler is attached after any redaction filter (added in
        ``__init__``), so the feed the status page shows is scrubbed exactly
        like the audit log.
        """
        self.status = tracker
        self.logger.addHandler(StatusLogHandler(tracker))

    def check_tools(self, *, strict: bool = False) -> tuple[list[str], list[str]]:
        """Look up the phases' external tools, log the table, and return
        ``(blocking problems, warnings)``.

        Missing tools block only when listed in the config's ``required_tools``
        or when ``strict`` is set; otherwise the phase records an inconclusive
        finding when it runs. The statuses are kept on ``self.tool_statuses``.
        """
        self.tool_statuses = check_tools(
            self.components, required=self.config.required_tools, strict=strict
        )
        for line in format_tool_table(self.tool_statuses).splitlines():
            self.logger.info("preflight: %s", line)
        return tool_problems(self.tool_statuses)

    def preflight(
        self, now: datetime | None = None, *, strict: bool = False
    ) -> tuple[list[str], list[str]]:
        """Return ``(blocking problems, warnings)`` before any phase runs."""
        problems = self.config.validate()
        problems_tools, warnings = self.check_tools(strict=strict)
        problems.extend(problems_tools)
        if problems:  # The checks below assume a well-formed scope.
            return problems, warnings

        if not self.scope.in_time_window(now):
            problems.append(
                "Outside every authorized time window: " + ", ".join(self.config.scope.time_windows)
            )
        problems.extend(surface_scope_problems(self.config, self.scope))
        sd = self.config.surface_discovery
        if sd.enabled:
            for source in sd.sources:
                warnings.append(
                    f"surface_discovery: {SOURCE_LABELS[source]} will be sent these names: "
                    + ", ".join(sd.roots) + " (nothing else about the engagement)."
                )
        problems_leak, warnings_leak = leaked_credentials_preflight(self.config, os.environ)
        problems.extend(problems_leak)
        warnings.extend(warnings_leak)

        redact = self.config.reporting.get("redact_secrets", True)
        if redact and not detectors_available():
            message = (
                "Content scanning is unavailable (zero-harm-ai-detectors not importable); "
                "the report would only have key-name masking."
            )
            if self.config.reporting.get("allow_unscanned_report", False):
                warnings.append(message)
            else:
                problems.append(message + " Install it, or set reporting.allow_unscanned_report: true.")

        blocking, dns_warnings = self.scope.resolution_problems(self._resolver)
        problems.extend(blocking)
        warnings.extend(dns_warnings)
        return problems, warnings

    def run(self, now: datetime | None = None) -> list[Finding]:
        targets = self.scope.targets()
        findings: list[Finding] = []
        current_phase: str | None = None
        aborted = False
        if self.status:
            self.status.start()
        try:
            # Check every target once, before any phase touches anything.
            for target in targets:
                self.scope.require(target)
            for component in self.components:
                if component is self.reporting:
                    continue
                self.scope.require_time_window(now)
                current_phase = component.phase
                if self.status:
                    self.status.set_phase(component.phase, "running")
                try:
                    phase_findings = component.run(targets)
                except NotImplementedError:
                    self.logger.info("%s: phase not implemented yet; skipping", component.phase)
                    if self.status:
                        self.status.set_phase(component.phase, "skipped")
                else:
                    findings.extend(phase_findings)
                    if self.status:
                        self.status.add_findings(len(phase_findings))
                        self.status.set_phase(component.phase, "completed")
        except ScopeError as exc:
            aborted = True
            self.logger.error("Aborting run: %s", exc)
            raise
        except Exception:
            aborted = True
            self.logger.exception("Aborting run after an unexpected error")
            raise
        finally:
            if self.status and aborted and current_phase:
                self.status.set_phase(current_phase, "failed")
            if self.status:
                self.status.set_phase(self.reporting.phase, "running")
            self.reporting.run(targets)
            if self.status:
                self.status.set_phase(self.reporting.phase, "completed")
                self.status.finish("aborted" if aborted else "completed")
        return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Authorized security testing agent")
    parser.add_argument(
        "--config",
        default="config/engagement.yaml",
        help="Path to the engagement configuration file.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate config and scope, then exit without running phases.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check only that the external tools the phases need (e.g. nmap) are on "
             "PATH, print a found/missing table, and exit. Works without a config.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat every tool a phase needs as required: refuse to run (exit 1) if "
             "any is missing, instead of warning and recording inconclusive findings.",
    )
    parser.add_argument(
        "--auto-approve",
        action="store_true",
        help="Approve actions beyond standing permissions without prompting (use "
             "only for runs you are supervising and have authorized). High-impact "
             "actions still require a human at the terminal, unless the engagement "
             "lists them in unattended_approvals.",
    )
    parser.add_argument(
        "--evidence-dir",
        metavar="DIR",
        help="Write the report, audit.log and tool output to DIR instead of the "
             "config's reporting.evidence_dir. Each run's report is "
             "DIR/report-<UTC time>.json, compared with the latest earlier one in DIR.",
    )
    parser.add_argument(
        "--baseline",
        metavar="REPORT",
        help="Compare findings with this earlier report instead of the most recent "
             "report-<UTC time>.json in the evidence directory.",
    )
    parser.add_argument(
        "--fail-on-new",
        choices=("confirmed", "lead", "inconclusive"),
        help=f"Exit with code {EXIT_NEW_FINDINGS} if the run found new findings at this "
             "confidence or above (confirmed > lead > inconclusive), for CI alerts.",
    )
    parser.add_argument(
        "--status-web",
        action="store_true",
        help="Serve a live, read-only status page (phase progress and the redacted "
             "log feed) on loopback while the run proceeds.",
    )
    parser.add_argument(
        "--status-host",
        default="127.0.0.1",
        help="Interface for the status page (default: 127.0.0.1; loopback only).",
    )
    parser.add_argument(
        "--status-port",
        type=int,
        default=8765,
        help="Port for the status page (default: 8765).",
    )
    parser.add_argument(
        "--open-browser",
        action="store_true",
        help="Open the status page in a browser when --status-web is set.",
    )
    parser.add_argument(
        "--update-cve-data",
        metavar="DIR",
        help="Download the CVEs of the products the version check knows (OpenSSL, Apache, "
             "nginx, PHP, OpenSSH, ...) from the NVD API into DIR, then exit. Sends only "
             "product names, nothing about any target. Set NVD_API_KEY to go faster. "
             "Point vuln_scan.cve_data at DIR.",
    )
    parser.add_argument(
        "--update-cms-data",
        metavar="DIR",
        help="Download the latest releases of the popular WordPress plugins and themes "
             "(wordpress.org) into DIR, plus the WordPress add-ons and Drupal modules and themes "
             "seen in --from-report (drupal.org release history, with Insecure marks), then exit. "
             "Sends only add-on names, nothing about any target. Point vuln_scan.cms_data at DIR.",
    )
    parser.add_argument(
        "--from-report",
        metavar="REPORT",
        action="append",
        default=[],
        help="With --update-cms-data: also fetch the add-ons the CMS check saw in this report "
             "(repeatable).",
    )
    args = parser.parse_args(argv)

    if args.update_cve_data:
        return _update_cve_data(args.update_cve_data)
    if args.update_cms_data:
        return _update_cms_data(args.update_cms_data, args.from_report)
    if args.from_report:
        parser.error("--from-report needs --update-cms-data")

    if args.check:
        return _check_only(args.config, strict=args.strict)

    if not Path(args.config).exists():
        print(f"Config not found: {args.config}", file=sys.stderr)
        print("Copy config/engagement.example.yaml and fill it in.", file=sys.stderr)
        return 2

    try:
        config = EngagementConfig.load(args.config)
    except ConfigError as exc:
        print(f"Invalid config: {exc}", file=sys.stderr)
        return 1
    if args.evidence_dir is not None:
        if not args.evidence_dir.strip():
            print("Invalid --evidence-dir: empty path", file=sys.stderr)
            return 1
        config.reporting["evidence_dir"] = args.evidence_dir
    agent = Agent(config, auto_approve=args.auto_approve, baseline=args.baseline)

    problems, warnings = agent.preflight(strict=args.strict)
    print(format_tool_table(agent.tool_statuses))
    for w in warnings:
        print(f"Warning: {w}", file=sys.stderr)
    if problems:
        print("Refusing to run. Fix these first:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1

    if args.dry_run:
        print(f"Preflight OK for engagement {config.name!r}.")
        return 0

    server: StatusServer | None = None
    if args.status_web:
        tracker = StatusTracker(config.name, agent.phase_names)
        agent.enable_status(tracker)
        server = StatusServer(tracker, host=args.status_host, port=args.status_port)
        url = server.start()
        print(f"Live status page: {url}")
        if args.open_browser:
            webbrowser.open(url)

    exit_code = 0
    try:
        agent.run()
    except ScopeError as exc:
        print(f"Aborting: {exc}", file=sys.stderr)
        exit_code = 1
    else:
        if args.fail_on_new:
            new = new_at_or_above(agent.evidence.comparison, args.fail_on_new)
            if new:
                print(f"{len(new)} new finding(s) at {args.fail_on_new} or above:", file=sys.stderr)
                for ref in new:
                    print(f"  - [{ref['confidence']}] {ref['target']}: {ref['title']}", file=sys.stderr)
                exit_code = EXIT_NEW_FINDINGS
    finally:
        _print_report_location(agent)
        if server is not None:
            _serve_until_interrupt(server)
    return exit_code


def _print_report_location(agent: Agent) -> None:
    """Tell the operator where this run's report and audit log are."""
    report = agent.evidence.report_path
    if report is None:
        print("No report was written for this run.", file=sys.stderr)
        return
    print(f"Report: {report}")
    print(f"Audit log: {report.parent / 'audit.log'}")


def _check_only(config_path: str, *, strict: bool) -> int:
    """``--check``: report the tool table and exit; touch nothing else.

    Reads ``required_tools`` from the config when it exists, but does not
    validate scope, resolve DNS, or create the evidence directory, so it is
    safe to run on a fresh install.
    """
    required: list[str] = []
    phases: list[Any] = list(PHASES)
    if Path(config_path).exists():
        try:
            config = EngagementConfig.load(config_path)
        except ConfigError as exc:
            print(f"Invalid config: {exc}", file=sys.stderr)
            return 1
        required = config.required_tools
        # Only the tools this engagement's phases will use (e.g. garak only
        # when an LLM endpoint is configured).
        phases = [
            SimpleNamespace(phase=phase.phase, required_tools=phase.tools_for(config)) for phase in PHASES
        ]
    else:
        print(f"Config not found ({config_path}); checking every phase's tools.", file=sys.stderr)
    statuses = check_tools(phases, required=required, strict=strict)
    print(format_tool_table(statuses))
    problems, warnings = tool_problems(statuses)
    for w in warnings:
        print(f"Warning: {w}", file=sys.stderr)
    for p in problems:
        print(f"Missing: {p}", file=sys.stderr)
    return 1 if problems else 0


def _serve_until_interrupt(server: StatusServer) -> None:
    """Keep the status page live after the run until the operator interrupts."""
    print(f"\nRun finished. Status page still live at {server.url} "
          "-- press Ctrl-C to stop serving and exit.")
    try:
        threading.Event().wait()  # Block so the final state stays viewable.
    except KeyboardInterrupt:
        pass
    server.stop()


if __name__ == "__main__":
    raise SystemExit(main())


def _update_cms_data(directory: str, reports: list[str]) -> int:
    """``--update-cms-data DIR [--from-report R]``: fetch CMS add-on release data."""
    names: dict[str, set[str]] = {}
    for report in reports:
        try:
            for key, found in cms_data.names_from_report(report).items():
                names.setdefault(key, set()).update(found)
        except (OSError, ValueError) as exc:
            print(f"Could not read {report}: {exc}", file=sys.stderr)
            return 1
    print(f"Downloading CMS release data into {directory} (wordpress.org, drupal.org).")
    try:
        manifest = cms_data.update(directory, names=names)
    except (OSError, ValueError) as exc:
        print(f"CMS data update failed: {exc}", file=sys.stderr)
        print("Files already in the folder were kept.", file=sys.stderr)
        return 1
    counts = manifest["counts"]
    print(f"Done: {counts['wordpress-plugin']} WordPress plugin(s), {counts['wordpress-theme']} theme(s), "
          f"{counts['drupal']} Drupal project(s), fetched {manifest['fetched_at']}.")
    return 0


def _update_cve_data(directory: str) -> int:
    """``--update-cve-data DIR``: fetch NVD CVE data for the version check."""
    print(f"Downloading CVE data from the NVD API into {directory} (a few minutes without NVD_API_KEY).")
    try:
        manifest = cve_data.update(directory, api_key=os.environ.get("NVD_API_KEY") or None)
    except (OSError, ValueError) as exc:
        print(f"CVE data update failed: {exc}", file=sys.stderr)
        print("Files already in the folder were kept.", file=sys.stderr)
        return 1
    print(f"Done: {sum(manifest['counts'].values())} CVE record(s), fetched {manifest['fetched_at']}.")
    return 0
