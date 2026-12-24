# Unattended runs: pre-approved steps and report comparison

The agent does not schedule itself. Whoever deploys it (a DevOps or platform
engineer) decides when it runs and where the results go: cron, a CI pipeline,
a Kubernetes CronJob, a ticketing or chat integration. That depends on each
team's setup, so the agent leaves it to them and makes itself easy to run
unattended instead:

- one command: `security-agent --config engagement.yaml`;
- clear exit codes (below);
- a redacted report per run, `report-<UTC time>.json`, compared with the
  previous run's report;
- a list of high-impact steps the engagement pre-approves, so they can run
  with nobody at the terminal.

## Pre-approving high-impact steps (`unattended_approvals`)

Some steps can change data, lock accounts or attack a page. They are
**high impact**, and by default a person at the terminal must approve each
one. `--auto-approve` never covers them, and with no terminal the answer is
no. That is still the default.

An engagement can name the high-impact steps that may run without a prompt:

```yaml
require_human_approval: false
permissions:
  active_scanning: true
unattended_approvals:
  - zap_active_scan
  - api_mass_assignment
```

A listed step runs without a prompt only if **all** of these hold at the
moment it is about to run:

1. the standing permissions allow it (`permissions.active_scanning: true`);
2. every host it touches is in scope;
3. the run is inside an authorized time window (`scope.time_windows`).

If any of them fails, the gate logs why and falls back to asking a person
(which, with no terminal, means no). A listed step also keeps every other
limit it has: the request budget, the rate limit, pinned addresses, the
scoped proxy, and for login attacks the named accounts and the lockout
threshold.

Every use is written to `audit.log` (`approval: APPROVED ... (pre-approved in
unattended_approvals (<step>))`) and listed in the report:

```json
"unattended_approvals": {
  "allowed": ["zap_active_scan", "api_mass_assignment"],
  "used": [{"step": "zap_active_scan", "phase": "webapp", "target": "staging.example.com",
            "description": "Active web scan: ...", "approved_at": "2026-12-16T09:00:04+00:00"}]
}
```

It works the same with or without `--auto-approve` and with or without a
terminal. Leaving the list out, or empty, keeps today's behaviour.

### Step IDs

The IDs are stable: configs name them, so they are never renamed.

| Step ID | What it is |
| --- | --- |
| `zap_active_scan` | ZAP active web scan of the crawled pages (`webapp.active_scan`) |
| `zap_api_scan` | ZAP API scan from an OpenAPI file (`apis[].zap_api_scan`) |
| `schemathesis_writes` | Schemathesis fuzzing that sends state-changing methods (`apis[].schemathesis`) |
| `api_function_level_writes` | Function-level checks on state-changing privileged endpoints |
| `api_mass_assignment` | Mass-assignment writes with extra fields (`apis[].mass_assignment`) |
| `api_password_guessing` | Password guessing against named test accounts (`apis[].password_guessing`) |
| `api_lockout_probe` | Account lockout probe (`apis[].lockout_probe`) |
| `nuclei_cve_scan` | nuclei known-vulnerability (CVE) templates against in-scope web services (`vuln_scan`, see [`CVE-SCAN.md`](CVE-SCAN.md)) |
| `nuclei_cms_scan` | nuclei templates for the CMS plugins, modules and themes found (`vuln_scan.cms_check`, see [`CMS-CHECKS.md`](CMS-CHECKS.md)) |
| `cms_login_guessing` | Weak-password guessing against the CMS login for the user names found (`vuln_scan.cms_login_guessing`, see [`CMS-CHECKS.md`](CMS-CHECKS.md)) |

The approval prompt shows the step ID (`high_impact=True step=zap_active_scan`),
so an operator can see which ID to list.

### What the config check refuses

The run is refused before anything is sent if `unattended_approvals`:

- names an unknown ID (the message lists the known ones);
- names `garak_actions` or `promptfoo_actions` (see below);
- is not empty while `permissions.active_scanning` is false, or while
  `require_human_approval` is true (ordinary steps would then wait for a
  person while high-impact ones ran without one);
- lists a step twice.

### Why LLM endpoints that can take actions cannot be listed

garak and promptfoo against an endpoint with `can_take_actions: true` are high
impact too (IDs `garak_actions` and `promptfoo_actions`), but they always need
a person. Every other high-impact step is bounded by things the agent controls:
named endpoints, named accounts, a request budget, and a proxy that only
reaches pinned, in-scope addresses. An LLM endpoint that can take actions acts
through its own tools (sending mail, making payments, calling other systems).
Those calls leave from the target, not from the agent, so the scope guard and
the proxy cannot see or limit them, and a successful prompt injection could
reach systems outside the engagement. Someone has to watch those runs.

## Comparing with the previous report

Every finding in the report has a `fingerprint`: a hash of its phase,
target and title, with run-to-run counts taken out of the title ("3 of 12
response(s) failed" and "5 URL(s)" compare equal to "0 of 40 response(s)
failed" and "1 URL(s)"). Port numbers, rule IDs and names are kept.

Each run writes a new report named for the UTC time it was written, for
example `evidence/report-20261218T170930Z.json`; earlier reports are never
overwritten (two runs that finish in the same second get `-1`, `-2`, ...
suffixes). The reporting phase compares the run with the most recent earlier
`report-<UTC time>.json` in the evidence folder, or with `--baseline <path>`.
If the folder only has a `report.json` from a version that did not timestamp
reports, that file is the baseline for the first run after upgrading. Each finding gets `"status": "new"` or `"still_present"`, and the
report has a `comparison` section:

```json
"comparison": {
  "baseline": "evidence/report-20261217T170512Z.json",
  "compared": true,
  "counts": {"new": 1, "still_present": 7, "fixed": 2, "not_rechecked": 3},
  "new": [{"fingerprint": "...", "phase": "discovery", "target": "...", "title": "...", "confidence": "lead"}],
  "fixed": [...],
  "not_rechecked": [{"fingerprint": "...", "phase": "vulnscan", "target": "127.0.0.1",
                     "title": "nuclei CVE-2026-109619 [critical]: ...", "confidence": "lead",
                     "reason": "Known-vulnerability scan stopped early (request budget used or time window closed) after 6000 request(s)"}]
}
```

An earlier finding that this run did not find again is `fixed` only when the
check that found it ran to the end. Otherwise it is listed under
`not_rechecked`, with a `reason`, because nobody looked for it again:

- its phase produced nothing this run (a tool was missing, a step was not
  approved, the phase was not configured); or
- the check that produces it stopped early or did not run: nuclei hit its
  `max_requests` or `timeout_seconds`, the CMS check hit its request cap on
  that site, ZAP, Schemathesis, garak or promptfoo stopped at their budget or
  failed, the API checks ran out of requests, a step was not approved, or a
  tool was missing. The report's `incomplete_checks` section lists each one
  (phase, the titles it covers, target and reason).

For example, a lab run whose nuclei scan stopped at 6,000 requests had found
CVE-2026-109619 on PHP the time before. The PHP version had not changed, but
nuclei never got to that template, so the CVE is `not_rechecked`, not
`fixed`. Checks that did finish still report `fixed` as before.

Run summaries are left out of the comparison. Each check writes one line
about its own run, such as `Discovery scan completed: 4 open port(s)` or
`Known-vulnerability scan completed: 3 known vulnerability finding(s)`. Those
lines stay in the report (with `"summary": true`) but get no `status` and are
never counted as new, still present or fixed: their counts change from run to
run and say nothing about the target. In reports written before the flag
existed, a title of the form `<check> completed: ...` marks a summary.

On the first run there is nothing to compare with, and `comparison` says so.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The run completed (and, with `--fail-on-new`, found nothing new at that level). |
| 1 | Refused by preflight (bad config, tool missing with `--strict`, outside the time window), or aborted on a scope or time-window error. |
| 2 | Config file not found. |
| 3 | `--fail-on-new <level>` is set and the run found new findings at that confidence or above (`confirmed` > `lead` > `inconclusive`). |

For example, a nightly CI job that fails only on new confirmed findings:

```sh
security-agent --config config/engagement.yaml --fail-on-new confirmed
```

The report is written however the run ends, so the job can always archive
the newest `report-*.json` and `audit.log`. The run's last lines name both:

```text
Report: evidence/report-20261218T170930Z.json
Audit log: evidence/audit.log
```

The folder comes from `reporting.evidence_dir` in the config;
`--evidence-dir <folder>` overrides it for one run, for example to give each
pipeline or environment its own folder (and its own comparison history)
without editing the config. The file name inside it is always
`report-<UTC time>.json`. Reports are kept until you delete
them; the comparison only needs the most recent one, so a job can prune older
ones (or archive them elsewhere) as it sees fit. If the evidence folder is not
kept between runs (a fresh CI workspace), restore the last report into it or
pass it with `--baseline`, or every run is a first run.
