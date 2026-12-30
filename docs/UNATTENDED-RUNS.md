# Unattended runs: pre-approved steps, reports and exit codes

zhai-probe does not schedule itself. Whoever deploys it (a DevOps or platform
engineer) decides when it runs and where the results go: cron, a CI pipeline,
a Kubernetes CronJob, a ticketing or chat integration. That depends on each
team's setup, so zhai-probe leaves it to them and makes itself easy to run
unattended instead:

- one command: `zhai-probe --config engagement.yaml`;
- clear exit codes (below);
- a redacted report per run, `report-<UTC time>.json`, whose findings carry
  stable fingerprints, so the team's own tools can compare runs and alert on
  what changed (see [Comparing runs](#comparing-runs));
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
a person. Every other high-impact step is bounded by things zhai-probe controls:
named endpoints, named accounts, a request budget, and a proxy that only
reaches pinned, in-scope addresses. An LLM endpoint that can take actions acts
through its own tools (sending mail, making payments, calling other systems).
Those calls leave from the target, not from zhai-probe, so the scope guard and
the proxy cannot see or limit them, and a successful prompt injection could
reach systems outside the engagement. Someone has to watch those runs.

## Comparing runs

zhai-probe does not compare a run with earlier ones or decide what is new.
That is left to whoever deploys it, with whatever they already use (a CI
step, a script, a vulnerability management or ticketing tool). Each report
has what they need to do it reliably.

Each run writes a new report named for the UTC time it was written, for
example `evidence/report-20261218T170930Z.json`. Earlier reports are never
overwritten (two runs that finish in the same second get `-1`, `-2`, ...
suffixes), and the names sort in run order.

Compare runs on these fields:

| Field | Use |
| --- | --- |
| `findings.<confidence>[].fingerprint` | The key for "same finding". A hash of the finding's phase, target and title, with run-to-run counts taken out of the title ("3 of 12 response(s) failed" and "5 URL(s)" match "0 of 40 response(s) failed" and "1 URL(s)"). Port numbers, rule IDs and names are kept, so two open ports stay two findings. Match on this, not on the title. |
| `findings.<confidence>[].confidence` | `confirmed`, `lead` or `inconclusive`; the group the finding is in. Filter on it to alert only on, say, new `confirmed` findings. |
| `findings.<confidence>[].summary` | `true` on each check's one-line run summary, such as `Discovery scan completed: 4 open port(s)`. Skip these: their counts change every run and say nothing about the target. |
| `findings.<confidence>[].severity` | `critical`, `high`, `medium`, `low`, `info`, or `null` when not rated (inconclusive results, summaries). Not part of the fingerprint, so a changed rating does not make a finding new. See [SEVERITY.md](SEVERITY.md). |
| `findings.<confidence>[].severity_source` | Who rated it: `zhai-probe` for its own checks, or the tool (`nuclei`, `zap-active`, `cms-check`, ...; `tool` when the tool is not named). |
| `findings.<confidence>[].phase`, `target`, `title` | To show the finding to a person. |
| `incomplete_checks` | Checks that stopped early or did not run this time: `phase`, `titles` (a regular expression matched at the start of the titles of the findings the check produces), optional `target`, and `reason`. |
| `generated_at` | When the report was written (UTC). |

A finding that was in the earlier report and is missing now is only fixed if
the check that produces it ran to the end. If an entry in `incomplete_checks`
has the finding's `phase`, its `titles` pattern matches the finding's title,
and its `target` is empty or the finding's target, nobody looked for it
again: treat it as not rechecked, with that entry's `reason`. The same goes
when the finding's phase has no findings at all this run (a tool was missing,
a step was not approved, the phase was not configured).

Checks record themselves there when nuclei hits its `max_requests` or
`timeout_seconds`, the CMS check hits its request cap on a site, ZAP,
Schemathesis, garak or promptfoo stop at their budget or fail, the API checks
run out of requests, a step is not approved, or a tool is missing. For
example, a lab run whose nuclei scan stopped at 6,000 requests had found
CVE-2026-109619 on PHP the time before. The PHP version had not changed, but
nuclei never got to that template, so the CVE is missing from the new report
without being fixed:

```json
"incomplete_checks": [
  {"phase": "vulnscan", "titles": "nuclei\\ ", "target": "127.0.0.1",
   "reason": "Known-vulnerability scan stopped early (request budget used or time window closed) after 6000 request(s)"}
]
```

A minimal "new confirmed findings" check with `jq`, comparing the two newest
reports in a folder:

```sh
old=$(ls evidence/report-*.json | sort | tail -2 | head -1)
new=$(ls evidence/report-*.json | sort | tail -1)
jq -n --slurpfile a "$old" --slurpfile b "$new" '
  ($a[0].findings | [.[][] | select(.summary | not) | .fingerprint]) as $before
  | [$b[0].findings.confirmed[] | select(.summary | not)
     | select(.fingerprint as $f | $before | index($f) | not)]'
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The run completed. |
| 1 | Refused by preflight (bad config, tool missing with `--strict`, outside the time window), or aborted on a scope or time-window error. |
| 2 | Config file not found. |
| 3 | Nothing was scanned: every step that asked for approval was refused, for example because stdin is not a terminal and nothing was pre-approved. The report is still written and lists each refused check as not run. |

The exit code does not depend on what the run found; alert on findings by
reading the report.

The report is written however the run ends, so the job can always archive
the newest `report-*.json` and `audit.log`. The run's last lines name both:

```text
Report: evidence/report-20261218T170930Z.json
Audit log: evidence/audit.log
```

With `--html`, a readable copy for people is written next to the report and
named between those two lines (`HTML report: evidence/report-20261218T170930Z.html`).
If the page cannot be written, the run prints a warning and keeps its exit
code; `zhai-probe --html-from <report>` can make it later.

The folder comes from `reporting.evidence_dir` in the config;
`--evidence-dir <folder>` overrides it for one run, for example to give each
pipeline or environment its own folder without editing the config. The file
name inside it is always `report-<UTC time>.json`. Reports are kept until you
delete them, so a job can prune older ones (or archive them elsewhere) as it
sees fit.
