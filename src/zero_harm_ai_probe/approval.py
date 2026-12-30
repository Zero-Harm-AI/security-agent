"""Human-approval gate.

zhai-probe proposes bounded actions; a human confirms anything beyond the
standing permissions before it runs. The rules, in order:

1. ``high_impact`` actions (exploitation, destructive checks, ...) need a human
   at the terminal. ``--auto-approve`` never covers them. The one exception is
   a step the engagement pre-approves by ID in ``unattended_approvals``: it
   runs without a prompt, but only if the standing permissions allow it, every
   target is in scope, and the run is inside an authorized time window at the
   moment it is asked. Otherwise it falls back to asking a human.
2. Actions the engagement's permissions do not already allow
   (``permitted=False``) need approval: ``--auto-approve`` or a human.
3. Permitted actions pass, unless ``require_human_approval`` is set, in which
   case they also need approval.

The gate fails closed: if it cannot ask a human (no interactive terminal), it
denies, and the audit log says so ("no terminal to ask; denied") rather than
recording it as a person's answer. Every decision is written to the audit log,
counted (``approved`` / ``denied``, so the CLI can tell a run that scanned
nothing), and every use of a pre-approval is also recorded for the report.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from logging import Logger
from typing import Any, Protocol

#: High-impact steps an engagement may pre-approve in ``unattended_approvals``.
#: The IDs are stable: configs name them, so never rename one.
UNATTENDED_STEPS: dict[str, str] = {
    "zap_active_scan": "ZAP active web scan of the crawled pages (webapp.active_scan)",
    "zap_api_scan": "ZAP API scan from an OpenAPI spec (apis[].zap_api_scan)",
    "schemathesis_writes": "Schemathesis fuzzing that sends state-changing methods (apis[].schemathesis)",
    "api_function_level_writes": "Function-level checks on state-changing privileged endpoints",
    "api_mass_assignment": "Mass-assignment writes with extra fields (apis[].mass_assignment)",
    "api_password_guessing": "Password guessing against named test accounts (apis[].password_guessing)",
    "api_lockout_probe": "Account lockout probe (apis[].lockout_probe)",
    "nuclei_cve_scan": "nuclei known-vulnerability (CVE) templates against in-scope web services (vuln_scan)",
    "nuclei_cms_scan": "nuclei templates for the CMS plugins, modules and themes found (vuln_scan.cms_check)",
    "cms_login_guessing": "Weak-password guessing against the CMS login for the user names found "
                          "(vuln_scan.cms_login_guessing)",
}

#: High-impact steps that always need a human, with the reason. Listing one of
#: these in ``unattended_approvals`` fails validation.
HUMAN_ONLY_STEPS: dict[str, str] = {
    "garak_actions": (
        "garak against an LLM endpoint with can_take_actions: true. The endpoint acts through its own "
        "tools (mail, payments, other systems) that zhai-probe's scope guard and proxy cannot see or "
        "limit, so a person must watch"
    ),
    "promptfoo_actions": (
        "promptfoo against an LLM endpoint with can_take_actions: true. The endpoint acts through its "
        "own tools (mail, payments, other systems) that zhai-probe's scope guard and proxy cannot see "
        "or limit, so a person must watch"
    ),
}


def unattended_problems(steps: Iterable[str]) -> list[str]:
    """Problems with an ``unattended_approvals`` list (unknown or human-only IDs)."""
    problems: list[str] = []
    for step in steps:
        if step in HUMAN_ONLY_STEPS:
            problems.append(
                f"unattended_approvals: {step!r} cannot be pre-approved: {HUMAN_ONLY_STEPS[step]}."
            )
        elif step not in UNATTENDED_STEPS:
            known = ", ".join(sorted(UNATTENDED_STEPS))
            problems.append(f"unattended_approvals: unknown step {step!r}. Known steps: {known}.")
    return problems


class _Scope(Protocol):
    def is_in_scope(self, target: str) -> bool: ...
    def in_time_window(self, now: datetime | None = None) -> bool: ...


@dataclass
class ActionRequest:
    phase: str
    target: str
    description: str
    high_impact: bool = False
    # True when the engagement's standing permissions already allow this action.
    permitted: bool = False
    # Stable step ID (see UNATTENDED_STEPS / HUMAN_ONLY_STEPS) for high-impact
    # actions. A high-impact request without one can never be pre-approved.
    step: str = ""
    # Every host the action touches, when there is more than one. Empty means
    # just ``target``. All of them must be in scope for a pre-approval.
    targets: tuple[str, ...] = ()


#: Audit-log reason for a step refused because nobody could be asked.
NO_TERMINAL = "no terminal to ask; denied"


def has_terminal() -> bool:
    """True if a person can answer approval prompts on stdin."""
    return bool(sys.stdin) and sys.stdin.isatty()


def _terminal_prompt(banner: str) -> str | None:
    """Ask on the terminal; None means there is no human to ask."""
    if not has_terminal():
        return None
    try:
        return input(banner)
    except (EOFError, KeyboardInterrupt):
        return ""


class ApprovalGate:
    def __init__(
        self,
        require_human_approval: bool = True,
        *,
        auto_yes: bool = False,
        logger: Logger | None = None,
        prompt: Callable[[str], str | None] = _terminal_prompt,
        unattended: Iterable[str] = (),
        scope: _Scope | None = None,
        record: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._require = require_human_approval
        self._auto_yes = auto_yes  # For non-interactive runs the operator opted into.
        self._logger = logger
        self._prompt_fn = prompt
        # Only known, pre-approvable IDs count; anything else is ignored here
        # (config validation already refuses the run).
        self._unattended = frozenset(s for s in unattended if s in UNATTENDED_STEPS)
        self._scope = scope
        self._record = record
        #: Decisions so far, for the run summary (pre-approvals and standing
        #: permissions count as approved).
        self.approved = 0
        self.denied = 0

    def request(self, action: ActionRequest) -> bool:
        """Return True if the action may proceed."""
        if action.high_impact:
            refusal = self._unattended_refusal(action)
            if refusal is None:
                self._record_unattended(action)
                return self._decide(action, True, f"pre-approved in unattended_approvals ({action.step})")
            if refusal:  # The step is listed but a condition failed: say why.
                self._log(f"approval: pre-approval of {action.step} not used: {refusal}; asking a human")
            answer = self._prompt(action)
            return self._decide(action, bool(answer), "high-impact; human required"
                                + ("" if answer is not None else f"; {NO_TERMINAL}"))
        if action.permitted and not self._require:
            return self._decide(action, True, "within standing permissions")
        if self._auto_yes:
            return self._decide(action, True, "--auto-approve")
        answer = self._prompt(action)
        return self._decide(action, bool(answer), "human" if answer is not None else NO_TERMINAL)

    def _unattended_refusal(self, action: ActionRequest) -> str | None:
        """None if the pre-approval applies; "" if the step is not listed;
        otherwise the reason a listed step cannot use it."""
        if not action.step or action.step not in self._unattended:
            return ""
        if not action.permitted:
            return "the standing permissions do not allow it (permissions.active_scanning)"
        if self._scope is None:
            return "no scope guard to check the target"
        for target in action.targets or (action.target,):
            if not self._scope.is_in_scope(target):
                return f"target {target!r} is not in scope"
        if not self._scope.in_time_window():
            return "outside every authorized time window"
        return None

    def _record_unattended(self, action: ActionRequest) -> None:
        if self._record:
            self._record({
                "step": action.step,
                "phase": action.phase,
                "target": action.target,
                "description": action.description,
                "approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            })

    def _log(self, message: str) -> None:
        if self._logger:
            self._logger.info("%s", message)

    def _decide(self, action: ActionRequest, allowed: bool, reason: str) -> bool:
        if allowed:
            self.approved += 1
        else:
            self.denied += 1
        if self._logger:
            self._logger.info(
                "approval: %s phase=%s target=%s (%s): %s",
                "APPROVED" if allowed else "DENIED",
                action.phase, action.target, reason, action.description,
            )
        return allowed

    def _prompt(self, action: ActionRequest) -> bool | None:
        """The person's answer, or None when there is no one to ask."""
        banner = (
            f"\n[APPROVAL] phase={action.phase} target={action.target}\n"
            f"           {action.description}\n"
            f"           high_impact={action.high_impact}"
            + (f" step={action.step}" if action.step else "")
            + "\nProceed? [y/N] "
        )
        answer = self._prompt_fn(banner)
        if answer is None:  # No human to ask: the caller fails closed.
            return None
        return answer.strip().lower() in {"y", "yes"}
