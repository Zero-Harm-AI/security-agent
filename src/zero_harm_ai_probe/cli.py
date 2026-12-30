"""Command-line entry point, and the Probe class that runs the phases.

Loads an engagement config, enforces scope, and runs the workflow phases in
order. A phase that is turned off, or has nothing to check, is logged with the
reason and skipped so the pipeline completes. Anything beyond standing permissions goes through the
approval gate, and scope or time-window violations abort the run. High-impact
steps need a human unless the engagement pre-approves them by ID in
``unattended_approvals``. The report is written however the run ends, so
evidence gathered before an abort is never lost.

Scheduling unattended runs (cron, CI, Kubernetes), comparing runs and
alerting are left to whoever deploys zhai-probe. It supports them with one
command, exit codes, and a timestamped report per run
(``report-<UTC time>.json``) whose findings carry stable fingerprints:

- 0: the run completed
- 1: refused by preflight, or aborted (scope or time window)
- 2: config file not found
- 3: nothing was scanned: every step that asked for approval was refused
  (for example, no terminal to answer the prompts on). The report is still
  written and lists each refused check as not run.

``--html`` adds a readable HTML page next to each report, and ``--html-from
REPORT`` makes one from an existing report (exit 1 if a report could not be
converted); see ``zero_harm_ai_probe.html_report``.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime
from importlib import resources
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from . import __version__, cms_data, cve_data
from .approval import ApprovalGate, has_terminal
from .audit import RedactingFilter, build_logger
from .components import (
    DiscoveryComponent,
    InfrastructureComponent,
    ReportingComponent,
    SurfaceComponent,
    VulnScanComponent,
    WebAppComponent,
)
from .components.base import Finding, PhaseSkipped
from .components.surface import SOURCE_LABELS
from .components.webapp import surface_scope_problems
from .config import ConfigError, EngagementConfig
from .evidence import EvidenceStore, detectors_available
from .html_report import ReportError, write_html_report
from .scope import Resolver, ScopeError, ScopeGuard, resolve_host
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


class Probe:
    def __init__(
        self,
        config: EngagementConfig,
        *,
        auto_approve: bool = False,
        resolver: Resolver = resolve_host,
    ) -> None:
        self.config = config
        self.scope = ScopeGuard(config.scope, resolver=resolver)
        self._resolver = resolver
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
        if config.unattended_approvals:
            self.logger.info(
                "approval: pre-approved high-impact steps (unattended_approvals): %s",
                ", ".join(config.unattended_approvals),
            )
        self.tool_statuses: list[ToolStatus] = []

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
        try:
            # Check every target once, before any phase touches anything.
            for target in targets:
                self.scope.require(target)
            for component in self.components:
                if component is self.reporting:
                    continue
                self.scope.require_time_window(now)
                try:
                    findings.extend(component.run(targets))
                except PhaseSkipped as skipped:
                    self.logger.info("%s: skipping, %s", component.phase, skipped)
                except NotImplementedError:
                    self.logger.info("%s: phase not implemented yet; skipping", component.phase)
        except ScopeError as exc:
            self.logger.error("Aborting run: %s", exc)
            raise
        except Exception:
            self.logger.exception("Aborting run after an unexpected error")
            raise
        finally:
            self.reporting.run(targets)
        return findings

    @property
    def nothing_scanned(self) -> bool:
        """True if steps asked for approval and every one was refused."""
        return self.approval.denied > 0 and self.approval.approved == 0


#: Printed (and logged) when a run's prompts cannot be answered.
NO_TERMINAL_WARNING = (
    "stdin is not a terminal, so zhai-probe cannot ask you to approve steps: every step that "
    "needs approval will be refused. Run it in a terminal (without `< /dev/null`) to answer the "
    "prompts, or pre-approve steps in the config."
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Authorized security testing tool")
    parser.add_argument("--version", action="version", version=f"zhai-probe {__version__}")
    parser.add_argument(
        "--config",
        default="config/engagement.yaml",
        help="Path to the engagement configuration file.",
    )
    parser.add_argument(
        "--init",
        action="store_true",
        help="Write a starter engagement config to the --config path "
             "(config/engagement.yaml by default), then exit. Refuses to overwrite "
             "an existing file. Scans nothing.",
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
             "DIR/report-<UTC time>.json; earlier reports are kept.",
    )
    parser.add_argument(
        "--html",
        action="store_true",
        help="Also write a readable HTML version of the report next to it "
             "(report-<UTC time>.html): one self-contained page for people, from the "
             "same redacted findings. The JSON report is written as before.",
    )
    parser.add_argument(
        "--html-from",
        metavar="REPORT",
        action="append",
        default=[],
        help="Write the HTML version of an existing JSON report next to it "
             "(REPORT with .html), then exit. Repeatable. Needs no config and scans nothing.",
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

    if args.html_from:
        return _html_from(args.html_from)
    if args.update_cve_data:
        return _update_cve_data(args.update_cve_data)
    if args.update_cms_data:
        return _update_cms_data(args.update_cms_data, args.from_report)
    if args.from_report:
        parser.error("--from-report needs --update-cms-data")

    if args.init:
        return _init_config(args.config)
    if args.check:
        return _check_only(args.config, strict=args.strict)

    if not Path(args.config).exists():
        print(f"Config not found: {args.config}", file=sys.stderr)
        print("Run `zhai-probe --init` to create a starter config, then fill it in.",
              file=sys.stderr)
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
    probe = Probe(config, auto_approve=args.auto_approve)

    problems, warnings = probe.preflight(strict=args.strict)
    print(format_tool_table(probe.tool_statuses))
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

    if not has_terminal() and not args.auto_approve:
        probe.logger.warning("approval: %s", NO_TERMINAL_WARNING)
        print(f"Warning: {NO_TERMINAL_WARNING}", file=sys.stderr)

    exit_code = 0
    try:
        probe.run()
        if probe.nothing_scanned:
            message = (f"Nothing was scanned: all {probe.approval.denied} step(s) that asked for "
                       "approval were refused. The report lists them as not run.")
            probe.logger.error("run: %s", message)
            print(message, file=sys.stderr)
            exit_code = 3
    except ScopeError as exc:
        print(f"Aborting: {exc}", file=sys.stderr)
        exit_code = 1
    finally:
        _print_report_location(probe, html=args.html)
    return exit_code


def _print_report_location(probe: Probe, *, html: bool = False) -> None:
    """Tell the operator where this run's report and audit log are.

    With ``html``, also write the HTML version of the report. If that fails
    the run's exit code is unchanged: the JSON report is the record, and
    ``--html-from`` can make the page later.
    """
    report = probe.evidence.report_path
    if report is None:
        print("No report was written for this run.", file=sys.stderr)
        return
    print(f"Report: {report}")
    if html:
        try:
            print(f"HTML report: {write_html_report(report)}")
        except (OSError, ReportError) as exc:
            print(f"Warning: could not write the HTML report: {exc}", file=sys.stderr)
    print(f"Audit log: {report.parent / 'audit.log'}")


def starter_config() -> str:
    """The starter engagement config that ``--init`` writes."""
    return (resources.files(__package__) / "templates" / "engagement.example.yaml").read_text(
        encoding="utf-8"
    )


def _init_config(config_path: str) -> int:
    """Write the starter config to ``config_path``; never overwrite a file.

    The file is created readable by its owner only, since a filled-in config
    names targets and can hold test-account passwords.
    """
    path = Path(config_path)
    if path.exists():
        print(f"Not overwriting {path}: it already exists.", file=sys.stderr)
        return 1
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(starter_config())
    except OSError as exc:
        print(f"Could not write {path}: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote a starter config to {path}.")
    print("Fill in the authorization, scope and permissions, then check it with:")
    flag = "" if config_path == "config/engagement.yaml" else f" --config {config_path}"
    print(f"  zhai-probe{flag} --dry-run")
    return 0


def _html_from(reports: list[str]) -> int:
    """``--html-from REPORT``: write the HTML version of existing JSON reports."""
    exit_code = 0
    for report in reports:
        try:
            print(f"HTML report: {write_html_report(report)}")
        except (OSError, ReportError) as exc:
            print(f"Could not convert {report}: {exc}", file=sys.stderr)
            exit_code = 1
    return exit_code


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
