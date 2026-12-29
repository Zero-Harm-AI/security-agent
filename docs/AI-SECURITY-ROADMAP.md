# Security Roadmap

This plan tracks what `zero-harm-ai-probe` checks today, its main gaps, and the AI
work beyond today's [AI and MCP checks](#what-it-catches-today): protecting
`zero-harm-ai-probe` itself once a language model is plugged in (Phase A), labeling findings
with AI risk taxonomies (Phase B), and the AI surface checks (Phase C). It
complements the workflow in
[`SECURITY-TESTING-ARCHITECTURE.md`](SECURITY-TESTING-ARCHITECTURE.md) and the
design in [`AGENT-ARCHITECTURE.md`](AGENT-ARCHITECTURE.md).

Resources were selected from the curated list
[cybermaksx/ai-security-resources](https://github.com/cybermaksx/ai-security-resources)
(CC0), reviewed November 2026. Licenses were checked from each project's LICENSE
file unless marked unverified; re-check before adopting, per the
[agent integration policy](SECURITY-TESTING-ARCHITECTURE.md#agent-integration-policy).

Every item below keeps the existing guardrails: targets and anything derived from
them pass `ScopeGuard.require`, active or high-impact actions go through the
`ApprovalGate`, `rate_limit_rps` is honored, and evidence goes through the
redacting `EvidenceStore`. External tools run via `subprocess` and are optional:
if one is missing, the check records an `inconclusive` finding, as discovery does
for nmap.

## What it catches today

In plain terms, a run against the targets an engagement lists can find (for what it cannot find, and why, see
[What it protects against, and what it doesn't](AGENT-ARCHITECTURE.md#what-it-protects-against-and-what-it-doesnt)):

- **Open ports and what runs on them.** Discovery (nmap) finds open ports on the
  listed hosts and ranges. Infrastructure (`nmap -sV`) names the service and
  its version on each open port.
- **Known, published flaws (CVEs) in web servers and web apps.** With
  approval, nuclei runs its CVE templates from a local, pinned template set
  against the web services found (start URLs, APIs, and http/https services
  infrastructure identified), GET and HEAD only by default
  ([`CVE-SCAN.md`](CVE-SCAN.md)).
- **Known CVEs for the versions banners reveal.** The version check matches
  product versions from nmap and from `Server` / `X-Powered-By` headers
  (OpenSSL, Apache, nginx, PHP, OpenSSH, ...) against a local copy of NVD's
  CVE data, including libraries such as OpenSSL that only show up in a banner.
- **Outdated or exposed WordPress, Drupal and Joomla sites.** On sites
  where a CMS is detected (and only there): the core version and its known
  CVEs, the plugins and themes seen and which are outdated, exposed login,
  installer, backup and log pages, user names that can be listed, and nuclei
  templates for the plugins found ([`CMS-CHECKS.md`](CMS-CHECKS.md)). Only
  plugins that leave a public trace can be seen. Optionally (off by default,
  needs `destructive_checks`) it also tries a short list of common passwords
  against the CMS login (WordPress, Drupal, Joomla) for the user names it
  listed, and reports any that work.
- **Weak TLS.** nmap's TLS scripts find old protocol versions, weak cipher
  suites, expired or weak certificates, and bugs such as Heartbleed on every
  in-scope TLS port.
- **Common web flaws.** The ZAP passive scan flags things like missing security
  headers and unsafe cookies on crawled pages
  ([`WEBAPP-PASSIVE-SCAN.md`](WEBAPP-PASSIVE-SCAN.md)). With approval, the ZAP
  active scan tries injection attacks such as SQL injection and cross-site
  scripting ([`WEBAPP-ACTIVE-SCAN.md`](WEBAPP-ACTIVE-SCAN.md)).
- **Broken API login and access control.** Weak or forged tokens, one user
  reading another user's data (BOLA), normal users reaching admin endpoints,
  tokens that still work after logout, mass assignment, and weak passwords on
  accounts listed for guessing, plus Schemathesis and the ZAP API scan for a
  documented API ([`API-SECURITY-CHECKS.md`](API-SECURITY-CHECKS.md)).
- **AI and MCP weaknesses.** Prompt injection and data leaks in chatbots and
  LLM APIs (garak, promptfoo), and poisoned or shadowing tool descriptions in
  MCP servers ([`AI-SURFACE-CHECKS.md`](AI-SURFACE-CHECKS.md)).
- **Forgotten subdomains (suggestions only).** When enabled, the surface
  phase reads public certificate transparency logs (Cert Spotter) for names
  under the organization's domain and lists the ones the engagement does not
  cover yet, without contacting the target. It never scans them; a person
  decides what goes into scope ([`ATTACK-SURFACE.md`](ATTACK-SURFACE.md)).
- **Passwords and email addresses already in known breaches.** When enabled,
  passwords the engagement already holds (test accounts) are checked against
  Have I Been Pwned's Pwned Passwords, sending only the first 5 characters of
  each password's SHA-1 hash (or nothing, with a self-hosted copy), and the
  organization's email addresses the engagement lists are looked up in HIBP's
  breach data, with the client's written OK. Neither contacts the target
  ([`ATTACK-SURFACE.md`](ATTACK-SURFACE.md#leaked-credentials)).
- **Reports other tools can compare.** Each run writes its own timestamped
  report. Findings carry stable fingerprints and the report lists checks that
  stopped early, so the team's own tools can tell what is new, what is fixed
  and what was not rechecked. The agent itself does not compare runs
  ([`UNATTENDED-RUNS.md`](UNATTENDED-RUNS.md#comparing-runs)).

## Phase A — Protect the agent from its targets (do first)

An LLM-driven scanner reads untrusted content (HTTP bodies, banners, scan
output). That content can carry instructions aimed at the agent. Settle the
design rule before any model code lands.

| Item | Resource | Change | Effort |
|---|---|---|---|
| A1 ✅ | [Design Patterns for Securing LLM Agents against Prompt Injections](https://arxiv.org/abs/2506.08837), [CaMeL](https://arxiv.org/abs/2503.18813), [The lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) | Adopt **plan-then-execute** in `AGENT-ARCHITECTURE.md`: a model may propose a plan from the engagement config only; target content is data and never selects the next action, a new target, or a tool argument without passing `ScopeGuard` and `ApprovalGate`. The gates stay outside the model. **Done:** see [section 6 of `AGENT-ARCHITECTURE.md`](AGENT-ARCHITECTURE.md#6-design-rule-plan-then-execute-for-any-language-model). | S |
| A2 ✅ | [PortSwigger: AI-powered scanner vulnerabilities](https://portswigger.net/web-security/llm-attacks/ai-powered-scanner-vulnerabilities) (labs 5–7) | Turn the three lab scenarios into guardrail tests: hostile target content tries to (1) trigger a destructive action, (2) exfiltrate the agent's secrets, (3) steer it to an internal host (SSRF). Assert that out-of-scope targets are refused, secrets are redacted in `report.json` and `audit.log`, and high-impact actions still need a human. **Done:** [`tests/test_prompt_injection.py`](../tests/test_prompt_injection.py). The tests found and fixed three gaps: nmap output could name hosts outside the scanned target and have their ports fingerprinted (discovery now records them as out-of-scope candidates, not acted on), a non-numeric `portid` crashed the run (now skipped), and a newline in a banner could forge an `audit.log` record (messages are now kept on one line). Follow-up ✅: DNS rebinding between the scope check and the scan is closed. Discovery and infrastructure resolve a domain once at scan time (`ScopeGuard.pin`), check every A/AAAA record on its own (excluded, or internal and not covered by the IP ranges, is refused and recorded), and give nmap only the checked IPs with `-n`, never the name; findings keep the domain. Tests: [`tests/test_dns_rebinding.py`](../tests/test_dns_rebinding.py). Any future phase that sends traffic to a domain (ZAP, HTTP checks) must connect to a pinned address the same way. | S–M |

## Phase B — Label findings with AI risk taxonomies

| Item | Resource | Change | Effort |
|---|---|---|---|
| B1 ✅ | [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/), [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/), [MITRE ATLAS](https://atlas.mitre.org) ([atlas-data](https://github.com/mitre-atlas/atlas-data), Apache-2.0) | Add an optional `taxonomy` list to `Finding` (e.g. `OWASP-LLM01`, `ASI01`, `AML.T0051`) and group by it in `report.json`. Vendor a small ATLAS ID→name lookup from atlas-data. **Done:** `Finding.taxonomy` (normalized, unknown IDs kept) and [`zero_harm_ai_probe/taxonomy.py`](../src/zero_harm_ai_probe/taxonomy.py); `report.json` has a `taxonomy` section listing the findings under each ID with its framework and name. ATLAS names are vendored from release 2026.10 (attribution in [`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md)). Current discovery and infrastructure findings carry no tag: none of them is an AI weakness of the target, and the A2 out-of-scope-host record is a guardrail event that is usually benign. Phase C checks should set tags as they land. Tests: [`tests/test_taxonomy.py`](../tests/test_taxonomy.py). | S |

## Phase C — AI surface checks in the webapp phase

The roadmap first planned these after the ZAP passive spider. C1 and C3 turned
out not to need it: the engagement names its LLM endpoints and MCP servers under
`ai_surfaces`, so nothing has to be crawled to find them, and crawled URLs would
be target-supplied input anyway. The ZAP passive scan has since landed too
(the agent crawls, ZAP only analyzes; see
[`WEBAPP-PASSIVE-SCAN.md`](WEBAPP-PASSIVE-SCAN.md)); it does not feed these
checks, which still use only the configured endpoints. Each check runs only when the engagement lists the surface and authorizes
it. Usage, guardrails and lab setup: [`AI-SURFACE-CHECKS.md`](AI-SURFACE-CHECKS.md).
C4 (model-file scanning) was dropped: it is out of scope, see
[Out of scope for now](#out-of-scope-for-now).

| Item | Resource | Check | License | Effort |
|---|---|---|---|---|
| C1 ✅ | [garak](https://github.com/NVIDIA/garak) | Probe an in-scope LLM endpoint for prompt injection and data leakage. Active → needs `active_scanning` or approval. **Done:** [`components/ai_llm.py`](../src/zero_harm_ai_probe/components/ai_llm.py). garak talks to a loopback relay that forwards only to the configured URL at the pinned address, at `rate_limit_rps`, up to `max_requests`, and only inside the time window. `can_take_actions` endpoints (agents with tools) always need a human. Failed probes become `lead` findings tagged from the probe module (e.g. `OWASP-LLM01`, `AML.T0051.000`). | Apache-2.0 | M |
| C2 ✅ | [promptfoo red team](https://www.promptfoo.dev/docs/red-team/) | Alternative or complement to garak; its plugins already map to OWASP LLM Top 10 and ATLAS, which feeds B1. Node CLI. **Done:** [`components/ai_promptfoo.py`](../src/zero_harm_ai_probe/components/ai_promptfoo.py), turned on per endpoint with `probers: [garak, promptfoo]`. Same containment as C1: the loopback relay to the pinned address, `rate_limit_rps`, `max_requests` (shared with garak), the time window and the approval rules. The relay builds the endpoint's request itself, so promptfoo never sees the real URL, headers or API key. Attacks are written and graded by a local model on a loopback address. Nothing goes to promptfoo's cloud: its off switches are set, it runs with a minimal environment and a fresh config folder, cloud-only and dataset plugins are refused, and a loopback egress guard blocks and records anything else (promptfoo 0.128.0 still posts a telemetry event with telemetry off). Failed plugin/strategy pairs become `lead` findings with OWASP LLM tags from promptfoo's plugin mapping plus an ATLAS technique. See [`AI-SURFACE-CHECKS.md`](AI-SURFACE-CHECKS.md#promptfoo-and-the-cloud). | MIT | M |
| C3 ✅ | [agent-scan](https://github.com/snyk/agent-scan) (Snyk, formerly mcp-scan), [mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) (Cisco) | When an in-scope MCP server is found, scan tool descriptions for tool poisoning and shadowing. Mostly reads metadata, so lower impact than an active scan. **Done with mcp-scanner:** [`components/ai_mcp.py`](../src/zero_harm_ai_probe/components/ai_mcp.py). The agent fetches the metadata itself over the pinned address (streamable HTTP or HTTP+SSE; only `initialize` and the `*/list` methods, never `tools/call`), then runs `mcp-scanner static` offline with the local YARA analyzer. Local checks flag tools whose description names another tool (shadowing) and metadata with hidden-instruction markers (`<IMPORTANT>` blocks, HTML comments, invisible Unicode); either gets `ASI03`, `AML.T0098` when it asks for credentials. Tags: tool poisoning → `OWASP-LLM01`, `ASI04`, `AML.T0110.000`. agent-scan was not used: it sends tool descriptions to Snyk's API for analysis. | Apache-2.0 / Apache-2.0 | M |

### Lab targets for developing Phase C

Develop and test against local targets with a `127.0.0.1` engagement scope, never
production:

- [Damn Vulnerable LLM Agent](https://github.com/ReversecLabs/damn-vulnerable-llm-agent) (Apache-2.0)
- [Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server) (no license file found; use locally only, don't redistribute)
- [Microsoft AI Red Teaming Playground Labs](https://github.com/microsoft/AI-Red-Teaming-Playground-Labs) (license unverified)

## Phase D — Later, if the agent becomes LLM-driven

| Item | Resource | Use | License | Effort |
|---|---|---|---|---|
| D1 | [AgentDojo](https://github.com/ethz-spylab/agentdojo), [Inspect](https://github.com/UKGovernmentBEIS/inspect_ai) | Measure how often injected target content changes the agent's plan. | MIT / MIT | L |
| D2 | [PentestGPT](https://github.com/GreyDGL/PentestGPT), [hackingBuddyGPT](https://github.com/ipa-lab/hackingBuddyGPT) | Reference designs for prompting and parsing tool output. Read for ideas; their autonomy is less gated than this agent's. | MIT / MIT | Read only |

## Phase E — Main gaps

Most real break-ins and website defacements start with a known, unpatched flaw
in a web server, CMS or plugin, an exposed admin page, a stolen password, or an
injection bug. The agent covers injection, some login weaknesses and known
flaws in web services (E1) and in CMS sites and their plugins (E2), suggests forgotten
subdomains from certificate logs and checks the organization's credentials against known breaches (E3),
and supports scheduled runs (E4). Each one is a roadmap item: mark it ✅ with a short "Done"
note when it lands, or delete the row once the note is no longer useful.

| Item | Gap | Possible approach | Effort |
|---|---|---|---|
| E1 ✅ | **Known vulnerabilities (CVEs).** Infrastructure reports software versions but does not say which of them have known, published flaws. This is the most common way in, so it matters most. | Match the service versions infrastructure already found against CVE data, and/or run [nuclei](https://github.com/projectdiscovery/nuclei) templates (MIT) against in-scope web targets. Same guards as other tools: pinned addresses through the scoped proxy, rate limit, time window, approval for anything active, offline template set (no cloud upload). **Done:** the `vulnscan` phase runs nuclei's CVE templates from a local template folder against the start URLs', APIs' and discovered http/https services' origins. nuclei only sees made-up `sa-cve-N.invalid` names behind the scoped proxy (pinned addresses, rate limit, budget, time window, GET/HEAD unless `destructive_checks`), runs offline (`-duc`, `-ni`, HTTP templates only, throwaway config, no cloud), and is high impact (step `nuclei_cve_scan`). One lead per CVE and host, tagged `OWASP-A03`. Added after: a version check (product versions from nmap and `Server` / `X-Powered-By` headers, including OpenSSL and OpenSSH, matched against NVD CVE data downloaded with `--update-cve-data`; leads, since distributions backport fixes) and a TLS check (nmap's TLS scripts on pinned addresses: protocols, ciphers, certificate, Heartbleed and similar; tagged `OWASP-A04`). See [`CVE-SCAN.md`](CVE-SCAN.md). Raw-request (`unsafe: true`) templates run through checked tunnels: the proxy reads and checks each request inside the tunnel before sending it to the pinned address. **Not done:** raw templates that forge `Host` or rely on ambiguous framing (request smuggling) are refused, so those CVEs rely on the version check; the version check only knows ten products and only versions a banner shows. | M |
| E2 ✅ | **CMS checks.** Nothing looks specifically at WordPress, Drupal or Joomla: outdated core, vulnerable plugins and themes, exposed admin and login pages, user enumeration. | CMS-tagged nuclei templates once E1 lands, or a dedicated scanner run like the other outside tools. Check each tool's license and whether it needs an online API before adopting. **Done:** `vuln_scan.cms_check` (part of `vulnscan`) sends one GET per web service to detect WordPress, Drupal or Joomla, and checks only the sites where one is found: core version (matched against NVD data), plugins, modules and themes seen in the pages (WordPress versions from `readme.txt` / `style.css`, outdated against nuclei-templates' latest-release list, plus a `readme.txt` probe of ~240 popular plugins), exposed pages (login, installer, XML-RPC, logs, configuration backups, directory listings) and user listing (WordPress REST and author redirects, Drupal JSON:API). Then nuclei runs only the templates written for the add-ons found, through the same scoped proxy (step `nuclei_cms_scan`). GET only, capped per site, local data only (WPScan not adopted: online API and a license that needs payment for commercial use). See [`CMS-CHECKS.md`](CMS-CHECKS.md). Follow-up: `--update-cms-data` stores latest releases from wordpress.org and drupal.org (with Insecure / Security update marks and supported branches) for outdated themes and Drupal modules. **Weak passwords on the login:** `vuln_scan.cms_login_guessing` (off by default) POSTs a short common-password list (`cms_login_wordlist`) against the CMS login — WordPress `wp-login.php`, Drupal `/user/login`, Joomla `administrator/` — for the user names already listed (plus `cms_login_usernames`; a default `admin` name on Joomla, which can't be enumerated), below `cms_login_lockout_threshold`, stopping at the first that works and at any 429. High impact (step `cms_login_guessing`); needs `active_scanning` and `destructive_checks`. It stays outside-in: it only reports which accounts have a weak password, and does nothing once logged in. **Not done (outside-in scope):** reports say "add-ons seen" (a full list needs a login, which is out of scope); Joomla extensions are not marked outdated (no versioned public data: the Vulnerable Extensions List is free text); no Joomla user listing (no standard way without a login); no logged-in checks; other CMSs. | M |
| E3 ✅ | **Attack-surface discovery.** The agent tests only the hosts and ranges the engagement lists. It does not find forgotten subdomains, old test sites, or leaked passwords and keys that attackers look for first. | Passive subdomain listing (for example certificate-transparency logs) that only *proposes* new hosts; a human adds them to scope, nothing is scanned automatically. Leaked-credential checks only against sources the engagement authorizes, with results going through the redacting evidence store. **Done (subdomains):** the `surface` phase (first, off by default, `surface_discovery`) asks Cert Spotter (SSLMate's CT search API) for certificates under each configured root, which must be a scope domain or a parent of one. Only the root name is sent, only to sources the engagement lists, at a fixed https URL with no redirects, a size cap and a pause between queries; the target and its DNS are never contacted. Names not in scope become `inconclusive` suggestions with no port, so nothing scans them; excluded names are dropped; the summary has YAML to paste into `scope.domains`. Suggestions are findings with stable fingerprints, so a new name is easy to spot when reports are compared. Failures and caps mark the check incomplete. **Done (leaked credentials):** `leaked_credentials` (off by default, runs in the same `surface` phase) uses Have I Been Pwned. Passwords the engagement already holds (`passwords`, each read from an environment variable, and optionally the `apis[].identities` test accounts) are checked against Pwned Passwords by k-anonymity: only the first 5 characters of the SHA-1 hash go to `api.pwnedpasswords.com`, with response padding, and the match is made locally; `pwned_passwords_local` reads a self-hosted copy instead (off by default, for air-gapped engagements; nothing is sent). A match is a `confirmed` finding named by label only. Email addresses in `emails` (domain must be a scope domain or a parent of one) are looked up with HIBP's breached-account API, which sees each address in full, so the engagement must record the client's written OK in `email_lookup_authorization`, preflight warns, and the lookup goes through the approval gate; the API key is read from `HIBP_API_KEY` and only sent in its header. Each address found becomes a `lead` with the breaches and the data they exposed. Fixed https URLs, verified TLS, no redirects, size caps, HIBP's per-minute limit, one wait on a 429 and a stop on a second or a rejected key. Findings are tagged `OWASP-A07`. See [`ATTACK-SURFACE.md`](ATTACK-SURFACE.md). **Not done:** leaked API keys and tokens in public code (no source chosen); HIBP domain search and stealer logs (need a verified domain and a higher plan); other CT sources such as crt.sh; DNS checks of suggested names; hosts that never had a public certificate or only sit under a wildcard certificate. | M–L |
| E4 ✅ | **Continuous or scheduled runs.** The agent runs only when someone starts it; attackers scan all the time. | Scheduling, comparing runs and alerting are left to the DevOps person deploying the agent (cron, CI, Kubernetes, chat or ticketing, their own diff tools), because they depend on each team's setup; the automation phase was removed, and so were the built-in report comparison and `--fail-on-new`. **Done:** the agent supports unattended runs with `unattended_approvals` (high-impact steps pre-approved by ID, still held to scope, time window and permissions, every use audit-logged and in the report) and a timestamped report per run (`report-<UTC time>.json`) with stable finding fingerprints, run-summary marks and `incomplete_checks`, which is what an outside tool needs to compare runs. See [`UNATTENDED-RUNS.md`](UNATTENDED-RUNS.md). | M |

## Out of scope for now

- Classic adversarial ML (ART, Dioptra, Counterfit): needs model access, not a
  network or web target.
- Jailbreak prompt collections (L1B3RT4S, jailbreak_llms, EasyJailbreak,
  FuzzyAI): model-safety evaluation, not engagement testing; licenses vary.
- Guardrail toolkits (NeMo Guardrails, Guardrails AI, LLM Guard): they protect an
  app's own LLM. Redaction here already uses `zero-harm-ai-detectors`.
- SBOM / dependency scanning (inside view): Trivy or Grype against images or
  hosts the engagement lists. The agent tests from the outside, as an attacker
  would; reading a host's packages or a container image needs access to them
  and belongs in the build pipeline. Libraries that never show in a banner
  (OpenSSL inside a Python app, log4j in a Java service) are therefore not
  found by this agent.
- Authenticated (logged-in) scanning: crawling and scanning as a real user
  to test what sits behind a login, which is how an insider or an attacker
  with a stolen password is simulated. The agent signs in only with the API
  checks' test accounts and the CMS weak-password check, and tests nothing
  behind the login. Adding it would need an explicit opt-in mode with its own
  guardrails, as a deliberate decision
  ([why](AGENT-ARCHITECTURE.md#what-it-protects-against-and-what-it-doesnt)).
- Model-file scanning (former item C4; ModelScan, Fickling): statically
  scanning model files (`.pkl`, `.pt`, `.bin`) for pickle code execution. It
  needs the model files themselves, which a target rarely serves, and
  belongs where models are built or downloaded (the ML pipeline or model
  registry), not in an outside-in engagement test.

## Order

1. A1 and A2 (done) — design rule and guardrail tests.
2. B1 (done) — taxonomy field.
3. C1, C2 and C3 (done; run them against the lab targets per
   [`AI-SURFACE-CHECKS.md`](AI-SURFACE-CHECKS.md)). C4 (model-file
   scanning) is out of scope. The ZAP passive scan (done, outside the roadmap's
   AI items) covers general web weaknesses in the same phase.
4. E1 (done; known vulnerabilities in web services with nuclei, plus the
   version check and TLS check, see
   [`CVE-SCAN.md`](CVE-SCAN.md)). E2 (done; CMS checks on top of it, see
   [`CMS-CHECKS.md`](CMS-CHECKS.md)). E3 (done; subdomain suggestions from CT logs and leaked-credential
   checks with Have I Been Pwned, see [`ATTACK-SURFACE.md`](ATTACK-SURFACE.md)). E4 is done (scheduling itself is left to
   whoever deploys the agent).
5. D when an LLM loop is added.
