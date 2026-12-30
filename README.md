# zero-harm-ai-probe

An **authorized, human-supervised** security testing tool for websites, APIs
and AI (LLM and MCP) endpoints.
The design and guardrails follow [`docs/SECURITY-TESTING-ARCHITECTURE.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/SECURITY-TESTING-ARCHITECTURE.md): zhai-probe
only ever acts within a pre-approved engagement scope, proposes bounded actions,
and defers to a human for anything beyond its standing permissions. The
discovery, infrastructure and reporting phases are implemented. The webapp
phase runs a passive web scan (zhai-probe crawls, OWASP ZAP analyzes the
recorded traffic) and the AI surface checks (garak against LLM endpoints,
mcp-scanner against MCP servers) when the engagement lists them. It can also
run an active web scan (ZAP's injection and XSS rules) and API security
checks (authentication and authorization flaws from the OWASP API Security
Top 10, Schemathesis and a ZAP API scan), with every request held to the scope,
pinned addresses and rate limit. The vulnscan phase checks the web services
found for known, published flaws (CVEs) with nuclei templates from a local
folder, through the same scoped proxy; it can also match the product versions
banners reveal (OpenSSL, Apache, OpenSSH, ...) against NVD's CVE data,
check TLS with nmap's TLS scripts, and check WordPress, Drupal and Joomla
sites (core version, plugins and themes seen, exposed pages, user listing). Each run
writes its own timestamped report. zhai-probe does not schedule itself or compare
runs: whoever deploys it sets up cron, CI or similar and compares reports with
their own tools, using the pre-approved step list, exit codes and report fields
described in [`docs/UNATTENDED-RUNS.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/UNATTENDED-RUNS.md).

The package is `zero-harm-ai-probe`, the command is `zhai-probe` and the
Python import is `zero_harm_ai_probe`.

zhai-probe is not an AI agent. It uses no language model: its code decides
every step, inside the limits the engagement config sets. It does test AI
systems (LLM endpoints and MCP servers) when an engagement lists them.

It tests from the outside, the way an attacker on the internet would, and
does not log in as a real user to test what sits behind a login. So it finds
unpatched known flaws, outdated CMS sites and plugins, weak passwords,
broken API access control, injection bugs, missing security
headers and weak TLS, but not phishing, insiders or stolen sessions,
supply-chain compromise or zero-days. See
[What it protects against, and what it doesn't](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/HOW-IT-WORKS.md#what-it-protects-against-and-what-it-doesnt).

## Layout

```
zero-harm-ai-probe/
├── pyproject.toml               # Package metadata, deps, console entry point
├── LICENSE                      # Apache License 2.0
├── NOTICE                       # Copyright and attribution notice
├── THIRD-PARTY-NOTICES.md       # MITRE ATLAS and OWASP data used for labels
├── SECURITY.md                  # How to report a vulnerability in this tool
├── CHANGELOG.md                 # What changed in each release
├── docs/
│   ├── SECURITY-TESTING-ARCHITECTURE.md  # Authorized testing workflow
│   ├── HOW-IT-WORKS.md                   # How zhai-probe works + how it differs from AI agents
│   ├── AI-SECURITY-ROADMAP.md            # Coverage, main gaps, planned AI checks
│   ├── AI-SURFACE-CHECKS.md              # garak / promptfoo / MCP checks: config, guardrails
│   ├── WEBAPP-PASSIVE-SCAN.md            # Crawl + ZAP passive scan
│   ├── WEBAPP-ACTIVE-SCAN.md             # ZAP active scan (injection, XSS) behind the scoped proxy
│   ├── API-SECURITY-CHECKS.md            # API auth/authz checks, Schemathesis, ZAP API scan
│   ├── CVE-SCAN.md                       # Known vulnerabilities: nuclei, version check (NVD data), TLS check
│   ├── CMS-CHECKS.md                     # WordPress, Drupal, Joomla: versions, plugins seen, exposed pages
│   ├── UNATTENDED-RUNS.md                # Pre-approved high-impact steps, comparing reports, exit codes
│   ├── SEVERITY.md                       # How each finding's severity is rated, and why
│   ├── LAB-SETUP.md                      # Local lab (Juice Shop, VAmPI, Ollama, DVMCP) for real-tool runs
│   └── RELEASING.md                      # How a release reaches PyPI (maintainers)
├── config/
│   ├── engagement.lab.yaml      # Ready-to-run loopback lab engagement (docs/LAB-SETUP.md)
│   └── engagement.lab.unattended.yaml  # The same lab, high-impact steps pre-approved
├── src/zero_harm_ai_probe/
│   ├── cli.py                   # Command line + Probe, which runs the phases
│   ├── templates/engagement.example.yaml  # Starter config that --init writes
│   ├── config.py                # Engagement config loading + validation
│   ├── scope.py                 # ScopeGuard — fail-closed target gate
│   ├── approval.py              # Human-approval gate (interactive, fail-closed)
│   ├── audit.py                 # Audit logging (console + evidence/audit.log)
│   ├── evidence.py              # Evidence store + redacted report writer
│   ├── report_format.py         # Report file names and finding fingerprints
│   ├── html_report.py           # Readable HTML page made from a JSON report (--html)
│   ├── severity.py              # Finding severity: own ratings, tool ratings (docs/SEVERITY.md)
│   ├── tools.py                 # Startup preflight of external tools (found/missing table)
│   ├── pinned_http.py           # HTTP to pinned, scope-checked addresses, rate-limited
│   ├── scoped_proxy.py          # Loopback proxy that keeps ZAP/Schemathesis/nuclei on pinned in-scope origins
│   └── components/              # One module per workflow phase
│       ├── surface.py           # E3: subdomain suggestions from CT logs (Cert Spotter); never scans them
│       ├── discovery.py         # Implemented: gated nmap discovery
│       ├── infrastructure.py    # Implemented: gated nmap -sV on discovered ports
│       ├── vuln_scan.py         # E1: nuclei CVE templates via the scoped proxy, plus the version check
│       ├── tls_check.py         # E1: nmap TLS scripts on in-scope TLS ports (part of vulnscan)
│       ├── cms_check.py         # E2: WordPress/Drupal/Joomla checks on CMS sites only (part of vulnscan)
│       ├── webapp.py            # Web scans, API checks, AI surface checks
│       ├── web_crawl.py         # GET-only crawl over pinned addresses, recorded as HAR
│       ├── zap_passive.py       # ZAP passive rules over the HAR; ZAP kept off the network
│       ├── zap_active.py        # ZAP active scan (web app and API) through the scoped proxy
│       ├── api_auth.py          # API auth/authz checks: JWT, logout, BOLA, roles, mass assignment, logins
│       ├── api_schemathesis.py  # Schemathesis fuzzing through the scoped proxy
│       ├── ai_llm.py            # C1: garak via a loopback relay
│       ├── ai_promptfoo.py      # C2: promptfoo red team via the relay, cloud blocked
│       ├── ai_mcp.py            # C3: MCP metadata fetch + mcp-scanner
│       └── reporting.py         # Implemented: writes the timestamped report
└── tests/                       # Guardrail, discovery, evidence, and CLI tests
```

## Requirements and platform

zhai-probe is pure Python and **cross-platform** — it runs on macOS, Windows, or
Linux. You do **not** need a Linux machine.

- **Python 3.10+**.
- **Python dependencies** (installed from `pyproject.toml`): `pyyaml` and
  `zero-harm-ai-detectors`; `pytest` and `ruff` via the `dev` extra.
- **External tools** are invoked only by the testing phases, via `subprocess`.
  They are optional and discovered at runtime — if a tool is missing, the phase
  records an `inconclusive` finding (with the command it would have run) and the
  pipeline continues rather than crashing.
  - **`nmap`** (discovery phase) is cross-platform. On macOS: `brew install
    nmap`; on Windows: the official installer; on Debian/Ubuntu:
    `sudo apt install nmap`. Without it, discovery is skipped gracefully.
    The infrastructure phase uses it too.
  - Each phase declares the tools it needs (`required_tools` on the
    component). At startup zhai-probe prints a found/missing table for them and
    writes it to the audit log. A missing tool is a warning by default. Run
    `zhai-probe --check` after setup to see the table without running
    anything.
  - **`garak`** and **`mcp-scanner`** (webapp phase, AI surface checks) are
    Python CLIs: `uv tool install --python 3.13 'garak==0.17.*'` and
    `uv tool install --python 3.13 cisco-ai-mcp-scanner`. **`promptfoo`** (C2,
    a second LLM prober) is a Node CLI: `brew install promptfoo`. They are only
    checked for when an LLM endpoint's `probers` names them or the engagement
    lists an MCP server; see
    [`docs/AI-SURFACE-CHECKS.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/AI-SURFACE-CHECKS.md).
  - **OWASP ZAP** 2.12+ (webapp phase, passive web scan) needs Java 17+. On
    macOS, `brew install --cask zap` and set `webapp.zap_command` to
    `/Applications/ZAP.app/Contents/Java/zap.sh`. It is only checked for when
    the engagement lists `webapp.start_urls`, turns on
    `webapp.include_discovered_services`, or lists an API with `zap_api_scan`; see
    [`docs/WEBAPP-PASSIVE-SCAN.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/WEBAPP-PASSIVE-SCAN.md) and
    [`docs/WEBAPP-ACTIVE-SCAN.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/WEBAPP-ACTIVE-SCAN.md).
  - **Schemathesis** (webapp phase, API fuzzing) is a Python CLI:
    `uv tool install --python 3.13 schemathesis`. It is only checked for when
    an API enables it; see
    [`docs/API-SECURITY-CHECKS.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/API-SECURITY-CHECKS.md).
  - To try all of these for real on your own machine, see
    [`docs/LAB-SETUP.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/LAB-SETUP.md): Juice Shop, VAmPI, Ollama and
    Damn Vulnerable MCP Server on 127.0.0.1, with `config/engagement.lab.yaml`.
    Before a lab run, check the pieces are up: `colima status` (if you use
    Colima), `docker ps`, and `curl http://127.0.0.1:11434/`, which should
    reply `Ollama is running`. The guide's "Quick health checks" section has
    the rest.
  - **nuclei** (vulnscan phase, known vulnerabilities) is a Go binary:
    `brew install nuclei`. It needs a local copy of the
    [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
    folder (a `git clone` at a release tag); zhai-probe never downloads or
    updates templates. It is only checked for when `vuln_scan.enabled` is
    true; see [`docs/CVE-SCAN.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/CVE-SCAN.md).
  - Tools used by the not-yet-implemented work (mitmproxy, Playwright,
    Wireshark, …) are likewise cross-platform.

A few specialized tools in the broader architecture (e.g. **masscan**,
**OpenVAS**) are easiest to run on Linux or in Docker. They are optional add-ons,
not part of the implemented phases, so they don't affect where you run
zhai-probe. Running zhai-probe in a Linux container is a convenience for a
reproducible tool environment, never a requirement.

## Install

```bash
pipx install zero-harm-ai-probe     # or: uv tool install zero-harm-ai-probe
zhai-probe --check                  # which outside tools (nmap, ZAP, ...) are found
```

`pip install zero-harm-ai-probe` inside a virtual environment works too.
This installs zhai-probe and its Python dependencies only. Install the
outside tools each check needs yourself (see
[Requirements and platform](#requirements-and-platform)); a missing tool
makes that check inconclusive instead of failing the run.

To work on zhai-probe itself, from a clone of this repository:

```bash
uv sync --extra dev                 # or: python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
uv run pytest -q
```

## Configure an engagement

```bash
zhai-probe --init                   # writes a starter config/engagement.yaml
# Fill in the authorization reference, scope, permissions and approval settings.
zhai-probe --dry-run                # checks the config and scope, scans nothing
```

`--init` never overwrites an existing file; add `--config other.yaml` to
write somewhere else. The file is created readable only by you, because a
filled-in config names targets and can hold test-account passwords. The comments
in the file explain the settings. In a clone of this repository,
`config/engagement.yaml` and any `evidence/` output are git-ignored and must
not be committed.

## Run

```bash
# Check that the external tools the phases need (e.g. nmap) are installed.
# Needs no config; exits 1 only if a *required* tool is missing:
zhai-probe --check
zhai-probe --check --strict          # treat every phase tool as required

# Validate config + scope without running any phase:
zhai-probe --config config/engagement.yaml --dry-run

# Refuse to run if any tool a phase needs is missing:
zhai-probe --config config/engagement.yaml --strict

# Full run (phases with nothing configured are skipped):
zhai-probe --config config/engagement.yaml

# Write the report, audit.log and tool output to another folder than the
# config's reporting.evidence_dir (the run prints the report's path at the end):
zhai-probe --config config/engagement.yaml --evidence-dir evidence/nightly

# Also write a readable HTML page next to the JSON report
# (report-<UTC time>.html), for people and clients:
zhai-probe --config config/engagement.yaml --html

# Make the HTML page for a report you already have (no config, scans nothing):
zhai-probe --html-from evidence/report-20261229T043456Z.json
```

The HTML page is one self-contained file: no scripts, and nothing loaded from
the internet, so it opens offline or as a mail attachment. It is made from the
redacted JSON report, so it holds nothing the JSON does not. It starts with
counts per area, a table of every finding by severity, then each finding with
what to do and its evidence (confirmed findings open, the rest one click
away), the checks that stopped early, the risk-list tags, the pre-approved
steps that ran, and what each check did. Each finding shows its severity and
who rated it: the tool that found it (nuclei, ZAP, promptfoo, NVD data), or
zhai-probe for its own checks ([docs/SEVERITY.md](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/SEVERITY.md) lists
each rating and why). Long lists and text are cut,
with a note; the JSON keeps everything. Text from the targets and from
chatbot answers is shown as plain text only, and the page's
Content-Security-Policy blocks scripts and network requests even if markup
slipped through. It is written owner-only, like the JSON. Treat it as
confidential: it describes the weaknesses found.

## Test

```bash
pytest
ruff check .
```

CI (`.github/workflows/ci.yml`) runs both on Python 3.10 and 3.13, on Linux and
macOS. The tests never run nmap or touch the network: nmap, DNS, and the
approval prompt are all replaced with fakes.

## Pipeline behavior

Preflight (also run by `--dry-run`) refuses to start when the authorization
reference or scope is missing, a scope entry is malformed, the current time is
outside every `time_windows` entry, an in-scope domain resolves to an excluded
address, or content scanning is unavailable (see below). Loading the config is
strict: unknown keys and quoted booleans such as `active_scanning: "no"` are
rejected rather than guessed at. A domain that resolves outside the configured
`ip_ranges` is reported as a warning.

Preflight also looks up every external tool the phases declare and prints a
found/missing table. By default a missing tool is only a warning: the run
continues and that phase records an `inconclusive` finding, as before. A
missing tool blocks the run when it is listed in the config's top-level
`required_tools` (for example `required_tools: [nmap]`), or when `--strict` is
passed. `required_tools` can also name tools no phase declares yet.

`Probe.run()` then scope-checks every target and executes the phases in order.
A phase that is turned off in the config, or has nothing to check, is logged
with the reason and skipped. A scope or
time-window violation, or any unexpected error, aborts the run (fail closed),
and the report is still written with whatever was found before the abort.

Scope rules: exclusions (domains, IPs, or CIDRs) override everything. A range
that contains excluded addresses is still scanned, but those addresses are
passed to the tool (`nmap --exclude`) so they are never touched.

- **surface** — when `surface_discovery.enabled` is true (off by default),
  asks Cert Spotter's certificate transparency search for names under each
  configured root and reports those not in scope as `inconclusive`
  suggestions. The target is never contacted, only the root names are sent,
  and nothing it finds is scanned. See
  [`docs/ATTACK-SURFACE.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/ATTACK-SURFACE.md).
- **discovery** — builds a conservative `nmap` command (no version detection
  unless `active_scanning` is enabled). A port scan is active scanning, so it
  runs only when `active_scanning` is permitted or a human approves it. The raw
  XML is saved under `<evidence_dir>/artifacts/` and parsed into one summary
  finding plus one `lead` per open port.
- **reporting** — serializes every collected finding to a new
  `<evidence_dir>/report-<UTC time>.json` per run (for example
  `report-20261218T170930Z.json`; earlier reports are kept), grouping by confidence
  (confirmed / lead / inconclusive) and redacting in two layers: (1) values
  under a sensitive-looking key (`password`, `access_token`, `Set-Cookie`,
  `x-api-key`, ...) are masked outright, and (2) free-text values (scan output,
  URLs, headers) are scanned for PII and secrets with the
  [`zero-harm-ai-detectors`](https://pypi.org/project/zero-harm-ai-detectors/)
  library (heuristic mode, 0.2.12 or later: earlier versions took parts of
  CVE IDs, seeds and long IDs for phone numbers). Person names are redacted only at
  confidence 0.3 or above (`min_confidence={"PERSON": 0.3}`), so its "bare"
  matches (any two capitalized words, such as "Cross-Site Scripting") are left
  alone; names it finds with a title or a label ("Dr. Jane Doe", "Contact: Jane
  Doe") still are. The same scanning is applied to `audit.log`. If the
  library cannot be imported, preflight refuses to run unless
  `reporting.allow_unscanned_report: true`, and the report then records
  `"content_scanning": false`. Report and artifacts are written owner-only.
  Findings may carry an optional `taxonomy` list of risk IDs (OWASP LLM
  Top 10 `OWASP-LLM01`, OWASP Agentic Top 10 `ASI01`, MITRE ATLAS
  `AML.T0051`, OWASP API Security Top 10 2023 `OWASP-API01`, OWASP
  Top 10:2025 `OWASP-A05`); the report indexes tagged findings by ID under `taxonomy`,
  with each ID's framework and name. Unknown IDs are kept as given.
- **vulnscan** — when `vuln_scan.enabled` is true, runs nuclei's CVE templates
  (from a local templates folder, offline) against the origins of the start
  URLs and APIs and the http/https services infrastructure identified. nuclei
  only gets made-up `.invalid` names and the scoped proxy, which reaches the
  pinned, in-scope addresses at the engagement's rate, GET and HEAD only by
  default, up to `max_requests`. It is high impact (step `nuclei_cve_scan`).
  One `lead` per CVE and host. With `version_check: true` it also matches the
  product versions from nmap and from `Server` / `X-Powered-By` headers against
  a local copy of NVD's CVE data (`zhai-probe --update-cve-data DIR`); with
  `tls_check: true` it runs nmap's TLS scripts (protocols, ciphers,
  certificate, Heartbleed and similar) on the in-scope TLS ports. See
  [`docs/CVE-SCAN.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/CVE-SCAN.md). With `cms_check: true` it looks for
  WordPress, Drupal and Joomla and, on those sites only, reads the core
  version, the plugins and themes seen, exposed pages and listable user
  names, then runs nuclei's templates for the plugins found (step
  `nuclei_cms_scan`). Outdated themes and Drupal modules (with drupal.org's
  Insecure marks) need local release data (`zhai-probe --update-cms-data
  DIR`). Optionally (`cms_login_guessing`, off by default) it tries a short
  list of common passwords against the CMS login (WordPress, Drupal, Joomla)
  for those user names and reports any that work (step `cms_login_guessing`;
  needs `active_scanning` and `destructive_checks`). See
  [`docs/CMS-CHECKS.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/CMS-CHECKS.md).
- **webapp** — runs a passive web scan of `webapp.start_urls`: zhai-probe
  crawls them itself (GET only, in-scope hosts, pinned addresses, rate limit,
  request budget) and OWASP ZAP runs its passive rules over the recorded
  traffic without sending anything. With
  `webapp.include_discovered_services: true` (off by default) the crawl also
  starts at every in-scope website the port scan found (see
  [`docs/WEBAPP-PASSIVE-SCAN.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/WEBAPP-PASSIVE-SCAN.md)). Then the AI
  surface checks listed under `ai_surfaces` (garak and promptfoo against LLM
  endpoints, mcp-scanner against MCP servers; see
  [`docs/AI-SURFACE-CHECKS.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/AI-SURFACE-CHECKS.md)). Optionally, an
  active web scan: ZAP's injection and XSS rules attack the crawled pages
  through a loopback proxy that only reaches the pinned start-URL origins
  ([`docs/WEBAPP-ACTIVE-SCAN.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/WEBAPP-ACTIVE-SCAN.md)). And for each
  API under `apis`: authentication and authorization checks with test
  identities (JWT flaws, tokens after logout, BOLA, function-level access,
  mass assignment), Schemathesis and a ZAP API scan from the OpenAPI file,
  then password guessing and a lockout probe on named test accounts
  ([`docs/API-SECURITY-CHECKS.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/API-SECURITY-CHECKS.md)). The active
  scans, writes and login attacks are high impact, so they always need a
  human at the terminal. With nothing configured the phase is skipped. ZAP's
  own spider is deliberately not used, because it would bypass the scope
  check, DNS pinning and rate limit; see "Why not ZAP's spider?" in
  [`docs/WEBAPP-PASSIVE-SCAN.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/WEBAPP-PASSIVE-SCAN.md).
- There is no automation phase. Scheduling and alerting are left to whoever
  deploys zhai-probe; see [`docs/UNATTENDED-RUNS.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/UNATTENDED-RUNS.md).
- **reporting** writes a new `report-<UTC time>.json` each run and does not
  compare it with earlier ones. Each finding has a stable `fingerprint`, each
  check's run summary ("Discovery scan completed: 4 open port(s)") is marked
  `"summary": true`, and `incomplete_checks` lists checks that stopped early
  (for example nuclei hit its request limit) or did not run, so a finding
  missing from the next report can be told apart from a fixed one. Which
  fields to compare on: "Comparing runs" in
  [`docs/UNATTENDED-RUNS.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/UNATTENDED-RUNS.md#comparing-runs).

Approval rules: actions within standing permissions pass (or prompt, if
`require_human_approval: true`); actions beyond them always need approval;
high-impact actions need a human at the terminal. `--auto-approve`
covers the first two only, so use it only for a run you are supervising and
have authorized. With no terminal to ask, the gate denies. The exception is a
high-impact step the engagement names in `unattended_approvals` (for example
`[zap_active_scan, api_mass_assignment, nuclei_cve_scan]`): it runs without a prompt, but only
with its standing permission, in-scope targets and inside the time window.
Each use is listed in the report. LLM endpoints with `can_take_actions:
true` can never be listed. See [`docs/UNATTENDED-RUNS.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/docs/UNATTENDED-RUNS.md).
Every decision is written to `<evidence_dir>/audit.log`.

## Status

All phases are implemented. The project is at an early (0.x) stage, so
config fields and report fields may still change between releases.

Adding a check means writing a component (or extending one) whose `run` method
keeps every target it derives itself (e.g. discovered hosts) behind
`ScopeGuard.require` and honoring the exclusions it returns, every action beyond standing
permissions behind the `ApprovalGate`, and recording findings via the injected
`EvidenceStore` so the reporting phase picks them up.

## Use only with permission

Run zhai-probe only against systems you own or have written permission to
test. Scanning other people's systems can be illegal even when nothing is
damaged. The scope and approval checks keep each run inside what the
engagement config allows, but they cannot tell whether that config is
authorized: that part is up to you.

## Reporting security issues

If you find a way to make the tool step outside its scope, skip an approval,
or leak a secret, please report it privately as described in
[`SECURITY.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/SECURITY.md), not in a public issue.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/LICENSE). See
[`NOTICE`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/NOTICE) and [`THIRD-PARTY-NOTICES.md`](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/blob/main/THIRD-PARTY-NOTICES.md) for
the MITRE ATLAS and OWASP data it includes.
