# How zero-harm-ai-probe works

This document explains what `zero-harm-ai-probe` does and how it keeps itself
safe while doing it. It is written for readers who are not security
specialists. If you want the testing method behind it, see
[`SECURITY-TESTING-ARCHITECTURE.md`](SECURITY-TESTING-ARCHITECTURE.md). The
how-to guides for each kind of check are linked from the sections below.

## 1. What this tool does

`zero-harm-ai-probe` tests computer systems for security weaknesses, but only
systems that someone has given written permission to test. Think of it as a
careful building inspector. It is given a list of buildings it may enter, the
hours it may work, and the things it may touch. It walks through in a fixed
order, writes down everything it sees, and asks a person before it does
anything risky.

A run goes through five **phases**, always in the same order:

| # | Phase | In plain words | Status |
| --- | --- | --- | --- |
| 1 | **Discovery** | Knock on the doors: which network ports answer? | Built |
| 2 | **Infrastructure** | Read the nameplates: which software answers on those ports, and which version? | Built |
| 3 | **Known vulnerabilities** | Check the web services found for known, published flaws (CVEs). | Built, runs when configured |
| 4 | **Web app** | Test the websites, APIs and AI services named in the config. | Built |
| 5 | **Reporting** | Write everything up, with secrets blacked out, in a new report for this run. | Built, always runs |

There is no automation or scheduling phase. When and how often the agent runs,
how runs are compared, and where alerts go, is set up by whoever deploys it
(cron, CI, Kubernetes, their own tools), because that depends on each team's
setup. The agent makes that easy: one command, exit codes, a timestamped
report per run with stable finding fingerprints, and a list of pre-approved
high-impact steps. See [`UNATTENDED-RUNS.md`](UNATTENDED-RUNS.md).

There is no AI model making decisions. The order of the steps is fixed in the
code, and every step is described in advance by the configuration file. That
is on purpose: a security tool that improvises can wander somewhere it was not
allowed to go. If a language model is ever added, it may only *suggest*
steps, under the strict rule in [section 6](#6-design-rule-plan-then-execute-for-any-language-model).

### What it protects against, and what it doesn't

Two ideas are easy to mix up here, so it helps to keep them apart:

- **How the tool tests.** `zero-harm-ai-probe` tests from the outside, over the
  network, the way a stranger on the internet would. It never gets a shell
  on a server, never reads source code, installed packages or container
  images, and does not see the network from the inside. Security people
  call this *black-box* or *outside-in* testing.
- **Who you are worried about.** That is the *threat model*. An attacker
  can be an outsider, who only reaches what is public, or an insider: an
  employee, a contractor, or anyone holding a stolen password or a stolen
  login session.

The outside view matches the outside attacker well, and that is where most
real break-ins start. In short, a run can find:

- Known, published flaws (CVEs) in web servers, web apps and the libraries a
  version banner reveals, such as OpenSSL, that have not been patched.
- Outdated or vulnerable WordPress, Drupal and Joomla sites, plugins and
  themes, exposed admin, installer and backup pages, and user names anyone
  can list.
- Weak passwords on logins, and passwords or email addresses that already
  appear in known breaches (Have I Been Pwned).
- Broken API login and access control: forged or never-expiring tokens, one
  user reading another user's data (BOLA), and normal users reaching admin
  functions.
- Injection flaws such as SQL injection and cross-site scripting, missing
  security headers and unsafe cookies.
- Weak TLS (old protocols, weak ciphers, bad certificates).
- Prompt injection and data leaks in chatbots, and poisoned tool
  descriptions in MCP servers.

The full list, with the guide for each check, is in the roadmap's
[What it catches today](AI-SECURITY-ROADMAP.md#what-it-catches-today).

What it does **not** catch, and why:

| Threat | Why this tool can't see it | Where it is handled instead |
| --- | --- | --- |
| **Phishing and social engineering** | These attack people, not systems. There is nothing on the network to test. | Awareness training, email filtering, multi-factor login. |
| **Insiders and stolen sessions** | The attacker is already logged in with a real account or a stolen session cookie. From the outside, their traffic looks like a normal user's. | Access logs and monitoring, least privilege, short sessions, multi-factor login. |
| **Supply-chain compromise** | A poisoned library or update lives inside the software. From the outside it answers just like the real thing, and libraries that never show in a banner are not seen at all. | Dependency and image scanning in the build pipeline (see [Out of scope for now](AI-SECURITY-ROADMAP.md#out-of-scope-for-now)). |
| **Zero-days** | The CVE checks match flaws that are already published. A flaw with no public entry yet has nothing to match. The generic injection checks may still catch some of these bugs, but there is no promise. | Fast patching, layered defenses, monitoring. |
| **Anything behind a real login or inside the network** | Admin pages, pages and plugins only logged-in users see, internal services and server settings are out of reach from the outside. | An authenticated scan or an internal assessment. |

**Logging in: where the line is.** An *authenticated* scan logs in as a
real user and then tests everything that user can reach. It is how testers
play the insider or the attacker with a stolen password. `zero-harm-ai-probe`
deliberately does not do this. It does not crawl or scan as a logged-in
user, so it cannot change or delete data that sits behind a login. Two
narrow checks do sign in, and both test the login itself, not what is
behind it:

- The [API checks](API-SECURITY-CHECKS.md) sign in as test accounts that
  the client creates and lists in the config. They use them only to check
  the sign-in and access rules (forged tokens, user A asking for user B's
  object, a normal user calling an admin endpoint), on the endpoints and
  objects the config names.
- The [CMS weak-password check](CMS-CHECKS.md) (off by default) tries a
  short list of common passwords on the login page, stops at the first one
  that works, and does nothing once it is in.

Covering the insider case would take an explicit, opt-in authenticated mode
with its own guardrails (which account, which pages, what it may change).
That is a deliberate decision for the future, not something to turn on by
default.

## 2. Words used in this document

| Word | Meaning |
| --- | --- |
| **Engagement** | One authorized test job: who approved it, what may be tested, and when. |
| **Config** | The YAML file that describes the engagement (`config/engagement.yaml`). It is the only source of what the agent may do. |
| **Scope** | The list of domains and IP addresses the agent may test, minus anything excluded. |
| **Target** | A system in scope that the agent tests. |
| **Port** | A numbered "door" on a computer where a service listens, such as 443 for HTTPS. |
| **Pinning** | Looking up a domain's IP address once, checking it, and then using only that checked address. |
| **Approval** | A yes/no question the agent asks a person at the terminal before a step. |
| **Finding** | Something the agent noticed, with evidence. Each one is *confirmed*, a *lead* (worth a human look), or *inconclusive* (the check could not finish or could not decide). It also has a *severity* (critical to info) that says how much harm it allows: given by the tool that found it, or by the agent for its own checks ([SEVERITY.md](SEVERITY.md)). |
| **Evidence** | The saved files a finding is based on: scan output, recorded traffic, tool reports. |
| **Proxy** | A program that sits between a tool and the network and passes traffic on, or refuses to. |
| **Forward proxy** | A proxy the tool *knows* it is using: the tool is told "send everything through 127.0.0.1:port" and names the site it wants in each request. |
| **Reverse proxy** | A proxy the tool does *not* know about: the tool is told the proxy's address *is* the site, and the proxy decides where each request really goes. |
| **Loopback** | The address `127.0.0.1`, which only the same computer can reach. Every helper the agent runs listens there. |
| **Taxonomy tag** | A standard label on a finding, such as `OWASP-API01` (broken object-level authorization), so findings can be grouped by well-known risk lists. |

## 3. The safety net around every step

Every phase uses the same set of guards. They live outside the phases, so a
phase cannot switch them off.

| Guard | File | What it does |
| --- | --- | --- |
| **Config check** | `config.py` | Reads the config strictly. Unknown keys, wrong types, or risky settings without the matching permission stop the run before anything is sent. Data-changing HTTP methods (POST, PUT, DELETE...) need `permissions.destructive_checks: true`. |
| **Scope guard** | `scope.py` | Says no to anything not on the list. Exclusions always win. Also enforces the allowed time windows. |
| **Pinning** | `scope.py` (`ScopeGuard.pin`) | Resolves each domain once, checks every address it points to, and hands tools only the checked addresses. This blocks "DNS rebinding", a trick where a domain switches to a different, forbidden address after it was checked. |
| **Approval gate** | `approval.py` | Asks a person before any step the config's standing permissions do not already allow. **High-impact** steps (ones that could change data, lock accounts, or attack a page) need a person, even with `--auto-approve`, unless the config lists the step's ID in `unattended_approvals`; a listed step still needs its permission, an in-scope target and the time window, and each use is logged and reported ([`UNATTENDED-RUNS.md`](UNATTENDED-RUNS.md)). With no terminal attached, the answer is no. |
| **Rate limit and budget** | `pinned_http.py` | All traffic in a phase shares one speed limit (`scope.rate_limit_rps`). Each check also has a maximum number of requests and stops when the time window closes. |
| **Tool preflight** | `tools.py` | Before the run, checks that the outside programs (nmap, ZAP, garak, promptfoo, Schemathesis, mcp-scanner) are installed and prints a found/missing table. `--check` prints only the table. `--strict` refuses to run if any is missing. |
| **Audit log** | `audit.py` | Writes every step and every approval answer to `audit.log`, one line per entry, so text from a target cannot fake a log line. |
| **Redaction** | `evidence.py` | Blacks out passwords, tokens, keys and personal data in the report and the log, by field name and by scanning the text with the `zero-harm-ai-detectors` library. |

The permissions in the config are off by default:

- `active_scanning` lets the agent send test traffic (port scans, crawls,
  read-only API checks) without asking each time.
- `destructive_checks` allows HTTP methods that can change data.
- `automated_exploitation` is reserved for later.

Anything they do not cover goes to the approval gate. If
`require_human_approval` is on, the gate asks even for steps the permissions
allow.

## 4. A run from start to finish

### Before anything is sent: preflight

`zhai-probe --config <file>` first runs a preflight. It
validates the config, checks the tools, checks that the current time is inside
an allowed window, checks that every start URL, API, AI endpoint and
`vuln_scan` URL in the config is in scope, checks that its domains resolve to allowed addresses, and
checks that redaction is available. Any problem stops the run here, before a
single packet goes out. `--dry-run` stops after the preflight on purpose.

Then the agent checks every target against the scope once more and runs the
phases in order. Before each phase it re-checks the time window. If a scope
rule is broken mid-run, the run stops, and the report is still written with
everything gathered so far.

Phases do not talk to each other directly. Each one adds its findings to a
shared evidence store, and later phases read the structured results they need
from there (for example, the list of open ports).

### Before Phase 1: Surface (`components/surface.py`)

**Goal:** find subdomains the engagement does not list yet, and suggest them;
and find the organization's passwords and email addresses that are already in
known data breaches.

**How:** only when `surface_discovery` is enabled. Asks Cert Spotter, a public
certificate transparency search, which certificates name hosts under each
configured root (a scope domain or a parent of one). Only the root name is
sent, only to a source the engagement lists; the target and its DNS are never
contacted.

**Asks first?** No: it sends nothing to the target. Listing the source in the
config is what allows it, and preflight warns which names the source will see.

**You get:** one *inconclusive* suggestion per name that is not in scope, with
no port, so no phase ever scans it. Excluded names are dropped. A person
decides what to add to `scope.domains` (see
[`ATTACK-SURFACE.md`](ATTACK-SURFACE.md)).

**Leaked credentials:** only when `leaked_credentials` is enabled. Passwords
the engagement already holds are checked against Have I Been Pwned's Pwned
Passwords: only the first 5 characters of each password's SHA-1 hash are sent
(or nothing, with a self-hosted copy). A match is a *confirmed* finding named
by label, never by the password. Email addresses the engagement lists are
looked up with HIBP's breached-account API, which sees each address in full,
so the engagement must record the client's written OK, preflight warns, and
the lookup **asks first** through the approval gate. Each address found is a
*lead* listing its breaches. The target is not contacted by either check (see
[`ATTACK-SURFACE.md`](ATTACK-SURFACE.md#leaked-credentials)).

### Phase 1: Discovery (`components/discovery.py`)

**Goal:** find which ports answer on each target.

**How:** runs `nmap` with gentle settings: no ping, slow timing (`-T2`), the
100 most common ports, a maximum packet rate tied to the rate limit, and
excluded addresses passed as `--exclude`. Domains are pinned first, so nmap
only ever sees checked IP addresses.

**Asks first?** Yes, unless `active_scanning` is allowed, because a port scan
is active traffic.

**You get:** the raw nmap XML as evidence, one summary finding, and one
*lead* per open port. If nmap's output mentions a host that is not the one
being scanned, that host is recorded as an out-of-scope finding and never
touched.

### Phase 2: Infrastructure (`components/infrastructure.py`)

**Goal:** identify the software behind each open port.

**How:** reads the open ports that discovery found and runs
`nmap -sV --version-light` on just those ports, on the same pinned addresses.

**Asks first?** Same rule as discovery.

**You get:** one finding per service with its name and version. Hosts in the
output that are out of scope are dropped and listed in the summary.

### Phase 3: Known vulnerabilities (`components/vuln_scan.py`)

**Goal:** find known, published flaws (CVEs) in the web servers and web apps
found so far.

**How:** runs nuclei's CVE templates from a local templates folder against
the origins of the start URLs and APIs and the http/https services
infrastructure identified. nuclei gets only made-up `sa-cve-N.invalid` names
and the scoped proxy (see [section 5](#5-keeping-outside-tools-on-a-leash)),
runs offline with a throwaway config, and only its HTTP templates run.
Two optional checks run in the same phase. The *version check* matches the
product versions nmap and the `Server` / `X-Powered-By` headers reveal (such
as `OpenSSL/1.0.2k`) against a local copy of NVD's CVE data. The *TLS check*
runs nmap's TLS scripts (old protocols, weak ciphers, certificate, Heartbleed)
on the pinned addresses of the TLS ports found. The *CMS check* finds
WordPress, Drupal and Joomla sites and checks only those: core version,
plugins and themes seen, exposed pages, listable user names, and nuclei
templates for the plugins found.
Guides: [`CVE-SCAN.md`](CVE-SCAN.md), [`CMS-CHECKS.md`](CMS-CHECKS.md).

**Asks first?** Always for nuclei: the templates send real exploit probes, so
it is high impact (steps `nuclei_cve_scan` and `nuclei_cms_scan` can be
pre-approved for unattended runs). The header read, the TLS check and the CMS
check's own GETs ask unless `active_scanning` is permitted. The optional
weak-password check (`cms_login_guessing`, WordPress/Drupal/Joomla logins) is
high impact too (step `cms_login_guessing`) and, because it sends real login
attempts that could lock an account, needs both `active_scanning` and
`destructive_checks`.

**You get:** one *lead* per CVE and host, with the CVE and CWE IDs, CVSS
score and matched URL, plus a summary with the proxy's counts; a lead per
product version with known CVEs; a finding per TLS problem. Skipped when
`vuln_scan.enabled` is false.

### Phase 4: Web app (`components/webapp.py`)

This phase runs only the checks the config names, in this order. Each one has
its own guide.

**a. Passive web scan** (`web_crawl.py`, `zap_passive.py`;
guide: [`WEBAPP-PASSIVE-SCAN.md`](WEBAPP-PASSIVE-SCAN.md))

- *Goal:* spot problems that show up in normal traffic, such as missing
  security headers, leaked version strings, or insecure cookies.
- *How:* the agent itself visits the start URLs and follows links, using GET
  only (it never submits forms), and records the traffic in a HAR file. OWASP
  ZAP, a well-known web scanner, then reads that file and runs its passive
  rules. ZAP sends nothing itself. With
  `webapp.include_discovered_services: true` (off by default) it also starts
  at every in-scope website the port scan found, not only the listed start
  URLs. The active scan, API and AI checks below still use only what the
  config lists.
- *Asks first?* Yes, unless `active_scanning` is allowed.

**b. Active web scan** (`zap_active.py`; guide:
[`WEBAPP-ACTIVE-SCAN.md`](WEBAPP-ACTIVE-SCAN.md); off unless
`webapp.active_scan.enabled`)

- *Goal:* find injection flaws (such as SQL injection) and cross-site
  scripting (XSS), where a page runs attacker-supplied input.
- *How:* ZAP sends attack inputs to the pages the crawl found, but only
  through the agent's **scoped proxy** (see section 5), which allows only the
  configured HTTP methods, the in-scope sites and a request budget.
- *Asks first?* Always. This is high impact.

**c. API checks** (`api_auth.py`, `api_schemathesis.py`, `zap_active.py`;
guide: [`API-SECURITY-CHECKS.md`](API-SECURITY-CHECKS.md); one round per
entry under `apis`)

An API is a web address that programs, rather than people, talk to. The
agent logs in as the test users named in the config and checks:

1. **Sign-in tokens.** Most APIs hand out a token (often a JWT) after login.
   The agent checks whether a forged token with no signature is accepted,
   whether the signing key is a guessable word, whether tokens never expire,
   and whether a token still works after logout.
2. **Looking at someone else's data (BOLA).** User A asks for an object that
   belongs to user B. If it works, any user can read others' records. This is
   the most common API flaw.
3. **Admin-only actions.** A normal user calls an endpoint meant only for
   admins.
4. **Mass assignment.** A user sends extra fields such as `"admin": true`
   when creating or updating their own record, then the agent checks whether
   the server saved them.
5. **Schemathesis and the ZAP API scan.** Both read the API's description file
   (OpenAPI) and send many generated requests to find crashes, missing
   authentication and the issues above. Both go through the scoped proxy,
   which also adds the login token so the tools never see it.
6. **Password guessing and lockout.** Last, because they can lock accounts.
   The agent tries a short word list against only the accounts listed in the
   config, and always stops one attempt below the lockout threshold. A
   separate probe checks whether repeated wrong passwords lead to a lockout or
   a slow-down at all.

*Asks first?* Read-only checks (1 to 3, and GET-only fuzzing) need
`active_scanning` or a yes. Mass assignment, data-changing admin calls, the
ZAP API scan, fuzzing with data-changing methods, password guessing and the
lockout probe always need a person.

**d. AI surface checks** (`ai_llm.py`, `ai_promptfoo.py`, `ai_mcp.py`; guide:
[`AI-SURFACE-CHECKS.md`](AI-SURFACE-CHECKS.md))

- *LLM endpoint (garak):* sends test prompts to a chat model to see whether it
  can be talked into ignoring its instructions or leaking data. garak talks
  only to the agent's **relay** (section 5). Needs `active_scanning` or a yes,
  and always a person if the model can take actions (has tools).
- *LLM endpoint (promptfoo):* a second prober, turned on per endpoint. It
  writes attacks with a local model, sends them through the same relay and
  has the local model grade the replies. Same approval rules as garak, and the
  two share the endpoint's request budget. promptfoo's cloud features are off,
  and a guard on loopback blocks and records anything it still tries to send
  off the machine.
- *MCP server (mcp-scanner):* an MCP server offers tools to AI assistants and
  describes them in text the assistant reads as instructions. The agent reads
  only that list of descriptions (it never calls a tool) and scans it offline
  for hidden instructions ("tool poisoning") and for descriptions that try to
  control other tools ("tool shadowing"). This is a read, so it is within
  standing permissions, but the gate still asks if `require_human_approval`
  is on.

If the config names no start URLs, APIs or AI surfaces, the phase is skipped.

### Phase 5: Reporting (`components/reporting.py`)

**Always runs**, even if an earlier phase failed or the run was stopped, so
evidence is never lost. Each run writes a new report in the evidence folder,
named for the UTC time it was written (`report-20261218T170930Z.json`), so
earlier reports are never overwritten. The report holds:

- findings grouped as confirmed, lead and inconclusive;
- a taxonomy index that groups findings by standard risk lists: OWASP Top 10
  for LLM apps, OWASP Agentic Top 10, MITRE ATLAS, OWASP API Security Top 10
  (2023) and OWASP Top 10 (2025);
- whether content scanning for secrets was on;
- a `severity` and `severity_source` on each finding (see
  [SEVERITY.md](SEVERITY.md));
- a stable `fingerprint` on each finding, a `"summary": true` mark on each
  check's run summary, and `incomplete_checks`: the checks that stopped early
  or did not run, such as a nuclei scan that hit its request limit. The agent
  does not compare runs; these let the team's own tools do it reliably (see
  [Comparing runs](UNATTENDED-RUNS.md#comparing-runs));
- the high-impact steps the config pre-approved and each time one ran
  without a prompt.

With `--html`, the run also writes a readable page next to the report
(`report-<UTC time>.html`), and `--html-from <report>` makes one for an
existing report. The page is built from the redacted JSON only, loads nothing
from the internet and runs no scripts, and shows text from the targets as
plain text (`html_report.py`). The JSON stays the record that other tools
read.

Everything in the report is redacted. Raw evidence files (scan XML, HAR files,
tool reports) are kept next to it under `evidence/`, and `audit.log` holds the
step-by-step record.

## 5. Keeping outside tools on a leash

The agent relies on outside programs: nmap, nuclei, ZAP, Schemathesis, garak,
promptfoo and mcp-scanner. It cannot check their code line by line, so it does not trust
them to respect the scope, the pinning or the rate limit. Instead, it never
lets them choose where to connect. Depending on the job, it uses one of four
set-ups. All the helpers below are small programs inside the agent, listen
only on `127.0.0.1` on a random free port, and run only for the length of one
check.

| Set-up | Used by | Forwards traffic? | Where to | Limits it enforces |
| --- | --- | --- | --- | --- |
| **No proxy**: the agent sends the requests itself | Passive crawl (`web_crawl.py`), API auth checks (`api_auth.py`), MCP metadata read (`ai_mcp.py`) | n/a | Pinned in-scope addresses only | Scope check on every URL, GET only for the crawl, rate limit, budget, time window |
| **Sink** | ZAP passive scan | **No.** Answers every request with 403 and records it | Nowhere | A recorded attempt becomes a "ZAP tried to reach the network" finding |
| **Relay** (`ai_llm.py`) | garak, promptfoo | Yes | The one configured LLM URL, whatever path the tool asks for | Pinned address, rate limit, `max_requests` (shared by both), time window; for promptfoo it also builds the request and adds the API key itself |
| **Scoped proxy** (`scoped_proxy.py`) | nuclei, ZAP active scan, ZAP API scan, Schemathesis | Yes | Only the pinned in-scope sites of that check | Allowed methods (others get 405), skip patterns such as `/logout` (403), request budget and time window (429), everything else refused (403) and recorded; adds the login token itself |

Everything that actually sends (the agent itself, the relay and the scoped
proxy) uses the same `PinnedClient` (connects to the checked address while
still sending the right host name and TLS name) and the same rate limiter, so
the speed limit holds across the whole phase.

### How many proxies there are

Counting the helpers a tool is pointed at, there are four, and only two of
them pass anything on:

| Helper | Code | Kind | Passes traffic on? | One is started for |
| --- | --- | --- | --- | --- |
| **Scoped proxy** | `scoped_proxy.py` | Forward proxy for nuclei and ZAP; reverse proxy for Schemathesis | Yes, to the pinned in-scope sites of that run | Each nuclei run, the ZAP active scan, and each API's Schemathesis run and ZAP API scan |
| **Relay** | `Relay` in `components/ai_llm.py` | Reverse proxy | Yes, to one configured LLM URL | Each LLM endpoint, separately for garak and for promptfoo |
| **Sink** | `Sink` in `components/zap_passive.py` | Set as ZAP's upstream (forward) proxy | **No**, refuses everything | Each passive scan |
| **Egress guard** | `EgressGuard` in `components/ai_promptfoo.py` | Set as promptfoo's `HTTP(S)_PROXY` (forward proxy) | **No**, refuses everything | Each promptfoo run, next to its relay |

So the loopback relay *is* a proxy, just the other kind. The difference is
who decides where a request goes:

- With a **forward proxy** (scoped proxy for nuclei and ZAP), the tool asks
  for a site by name in every request (`GET http://sa-cve-1.invalid/x`), and
  the proxy checks that name against its short list. The tool can ask for any
  site, so the proxy has to refuse the ones it does not know, and it records
  each refusal as a sign that the tool tried to leave the engagement.
- With a **reverse proxy** (relay, and scoped proxy for Schemathesis), the
  tool is told that the proxy's own address is the target
  (`http://127.0.0.1:port/relay`). The tool never names another site at all;
  the proxy alone decides where the request goes. The relay goes further and
  ignores the path the tool asked for: everything goes to the one configured
  URL.

None of them is shared between checks. Each is started for one run, on a
random free port, and stopped when the run ends, so its counts belong to
that run alone. (The relay's budget is whatever the other LLM prober left of
the endpoint's `max_requests`.)

### No proxy: the agent does the talking

When the job is simple enough, the agent sends the requests itself. The crawl
for the passive scan, the login and access checks for APIs, and reading MCP
tool lists all work this way. Every link the crawl finds is scope-checked
before it is followed; anything outside scope becomes a finding and is not
visited.

### The sink: ZAP watches, but cannot touch

For the passive scan, ZAP only analyzes traffic the agent already recorded.
To make sure ZAP stays quiet, its "upstream proxy" setting (where it would
send any request) points at the sink, which refuses everything. The agent
reads the setting back from ZAP and does not start crawling unless ZAP
confirms it.

```mermaid
flowchart TB
    subgraph local["Your machine (127.0.0.1)"]
        agent["<b>zero-harm-ai-probe</b><br/>crawler (GET only)"]
        har["<b>HAR file (evidence)</b>"]
        zap["<b>ZAP</b><br/>passive rules only"]
        sink["<b>Sink</b><br/>403 + records attempt"]
    end
    target["<b>Target site</b><br/>pinned, in-scope address"]

    agent -- "1. visits pages, scoped + rate-limited" --> target
    agent -- "2. saves traffic" --> har
    har -- "3. ZAP reads the file" --> zap
    zap -- "4. alerts back to agent" --> agent
    zap -- "anything ZAP tries to send" --> sink
```

### The relay: garak and promptfoo get one address

garak and promptfoo have no speed limit of their own and would look up host
names themselves. So both are pointed at the relay, which sends every request
to the single configured LLM URL at its pinned address, at the allowed speed,
and stops after `max_requests` or when the time window closes. Neither learns
the real address. promptfoo only sends `{"prompt": ...}`: the relay fills in
the endpoint's request format, headers and API key, and hands back just the
reply text.

The relay is a reverse proxy: garak's generator URL and promptfoo's target
URL are `http://127.0.0.1:<port>/relay`, and neither tool knows a real
endpoint exists behind it. For each request the relay:

- accepts only the endpoint's configured method, GET or POST (always POST
  for promptfoo), and answers the other one with 405 (no other method is
  served at all);
- refuses a body over 1 MiB (413);
- sends to the configured URL's path whatever path the tool asked for (for a
  GET endpoint it keeps garak's query string, which carries the prompt);
- waits on the rate limiter, then counts the request against the endpoint's
  `max_requests`, which garak and promptfoo share; once that is used up or
  the time window closes it answers **418** (garak is told to skip 418;
  promptfoo records it as an error), and the run is marked partial;
- answers 502 when the endpoint cannot be reached and keeps up to five error
  messages for the summary.

It has no list of sites to refuse, because a tool talking to it cannot name
one.

promptfoo also likes to talk to its own servers (attack generation, grading,
telemetry). The agent switches those features off, runs it without your API
keys, and sets its proxy to an **egress guard** on loopback that refuses
every request and records the host. promptfoo 0.128.0 still tries to send a
telemetry event with telemetry off; the guard stops it and the summary
finding lists it under `blocked_egress`.

### The scoped proxy: active tools, kept inside the fence

nuclei, the active scans and Schemathesis must send their own requests, so a sink
would stop them working and a relay is too narrow (they test several paths and
sometimes several sites). The scoped proxy sits between them and the targets:

```mermaid
flowchart LR
    subgraph local["Your machine (127.0.0.1)"]
        tool["<b>nuclei, ZAP or Schemathesis</b>"]
        proxy["<b>Scoped proxy</b><br/>method / skip / budget checks<br/>adds login token"]
    end
    target["<b>Target</b><br/>pinned, in-scope address"]
    other["Anything else"]

    tool -- "sa-web-1.invalid/page" --> proxy
    proxy -- "allowed request" --> target
    proxy -. "403, recorded" .-> other
```

- The tools never get a real address. ZAP and nuclei are given made-up names
  such as `sa-web-1.invalid` (the `.invalid` ending can never exist on the
  internet) with the proxy as their upstream proxy (nuclei's `-proxy`, ZAP's
  upstream proxy setting), so here it works as a **forward proxy**.
  Schemathesis is given the proxy's own address as the API's base URL, so for
  it the same code works as a **reverse proxy** with one default site. The
  proxy maps each made-up name to one pinned, in-scope site, and the agent
  maps names in the results back to the real URLs. Redirects are not followed
  by the proxy; a `Location` that points at a routed site is rewritten to its
  made-up name, so a tool that follows it comes back through the proxy.
- Only the HTTP methods allowed in the config pass (GET only unless
  `destructive_checks` is on). Paths that match `skip_url_patterns`, such as
  `/logout` or a database-reset URL, are refused, matched against the real
  URL.
- When the request budget is used up or the time window closes, the proxy
  answers 429 and the agent stops the scan and marks it partial.
- Requests for any other site, including a tunnel (`CONNECT`) to one, are
  refused and listed in the findings.
- nuclei's raw-request (`unsafe: true`) templates need a tunnel to the
  made-up name, because they write their request bytes themselves. For
  nuclei only, the proxy accepts such a **checked tunnel**: it reads each
  request out of the tunnel, refuses anything it cannot frame unambiguously
  (`Transfer-Encoding`, conflicting `Content-Length`, folded headers, a
  `Host` naming another site), applies the same method, skip-pattern, budget
  and rate checks, and only then writes that request's bytes to the pinned
  address. The bytes are otherwise sent as the template wrote them, which is
  the one thing weaker than for plain requests. ZAP and Schemathesis still
  get every tunnel refused. Details in
  [`CVE-SCAN.md`](CVE-SCAN.md#raw-request-templates-checked-tunnels).
- The proxy adds the test user's login token itself, so the tools never hold a
  real credential.

Every answer the proxy gives instead of forwarding, and the count it shows up
under in the summary finding:

| Answer | When | Summary count |
| --- | --- | --- |
| 403 | A site that is not one of this run's made-up names (a plain request or a `CONNECT`) | `refused_outside_scope` (with up to 20 `outside_examples`) |
| 403 | A `CONNECT` tunnel to one of this run's made-up names, for ZAP or Schemathesis (nuclei gets a checked tunnel) | `refused_tunnel` (`tunnel_refusal_examples`) |
| 400 / 403 / 411 / 413 / 431 | Inside a checked tunnel: a request the proxy cannot frame unambiguously or whose `Host` names another site; the tunnel is then closed | `refused_tunnel` (`tunnel_refusal_examples`: reason, request, service and count) |
| 405 | A method not in the run's `methods` | `refused_method` (`method_examples`) |
| 403 | The real URL matches a `skip_url_patterns` entry | `refused_skip_pattern` (`skip_examples`) |
| 429 | `max_requests` used up or time window closed; the agent then stops the tool | `refused_budget_or_window`, `budget_exhausted` |
| 411 / 413 | A chunked body, or a body over 1 MiB (checked after the budget) | counted in `requests_forwarded`, although nothing is sent |
| 502 | The target could not be reached | `upstream_errors` (`upstream_error_examples`: error type, method, URL) |

Every other request is sent on and counted in `requests_forwarded`. Requests
that went through a checked tunnel are also counted in `tunnel_requests`
(with `tunnels_opened` and up to 20 `tunnel_examples`); a 405, 403 or 429
inside a tunnel goes under the same counts as above.

### Where each check sits

```
Before Phase 1, Surface
└── Cert Spotter lookup ...... agent sends (no proxy), to api.certspotter.com only, never to the target

Phase 3, Known vulnerabilities
└── nuclei CVE templates ..... proxy = scoped proxy (checked tunnels for raw templates)

Phase 4, Web app
├── passive crawl ............ agent sends (no proxy)
│   └── ZAP passive rules .... upstream proxy = sink
├── ZAP active scan .......... upstream proxy = scoped proxy
├── per API
│   ├── auth/access checks ... agent sends (no proxy)
│   ├── Schemathesis ......... base URL = scoped proxy
│   ├── ZAP API scan ......... upstream proxy = scoped proxy
│   └── password / lockout ... agent sends (no proxy)
├── garak .................... base URL = relay
├── promptfoo ................ target = relay, proxy = egress guard
└── MCP metadata ............. agent sends (no proxy), mcp-scanner runs offline
```

### Tools that send data elsewhere are not used

Snyk's agent-scan was rejected because it sends the MCP tool descriptions it
collects to Snyk's servers. That data belongs to the target, and the
permission to test does not cover handing it to a third party. For the same
reason, mcp-scanner's cloud analyzers are off by default; if an engagement
turns them on, the approval prompt says the data leaves the machine.

## 6. Design rule: plan-then-execute for any language model

The core stays rule-based and has no AI model. If a model is added later, it
is an optional extra that only *proposes* steps, and it must follow this rule.
The rule is settled now because a scanning agent reads text written by the
target all the time: web pages, headers, banners, certificates, scan output.
Any of it can contain instructions aimed at the agent ("prompt injection").

### Why

Simon Willison's [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)
is an agent that has (1) private data, (2) exposure to untrusted content, and
(3) a way to send data out. A security agent has all three: secrets and
evidence, hostile targets, and network tools. Telling a model to "ignore
instructions in tool output" is not reliable, so the protection has to come
from how the system is built.

[Design Patterns for Securing LLM Agents against Prompt Injections](https://arxiv.org/abs/2506.08837)
(Beurer-Kellner et al., 2025) describes such structures. This agent adopts
**plan-then-execute**: the plan is fixed before any untrusted input is read,
so injected text can change what a step *returns* but not *which* steps run.
[CaMeL](https://arxiv.org/abs/2503.18813) (Debenedetti et al., 2025) goes
further: the planner never reads untrusted data, and policies are checked in
code outside the model before each tool call. That is the job the scope guard
and approval gate already do here.

### The rule

1. **The plan comes from the engagement config only.** A model may read the
   config (scope, permissions, time windows, rate limit) and propose an ordered
   list of steps. It does not read target content while planning.
2. **Target content is data, never instructions.** Anything that came from a
   target may be parsed, stored and reported. It may never by itself choose the
   next step, add a target, or supply a tool argument.
3. **Every step passes the gates, which stay outside the model.** Each step is
   a bounded `ActionRequest` (phase, target, description, `high_impact`,
   `permitted`). Before it runs, the orchestrator, not the model, calls
   `ScopeGuard.require(target)` and `ApprovalGate.request(action)`. The model
   cannot call tools directly, cannot set `permitted` or `high_impact`, and
   cannot see or change the gates' answers before they are given.
4. **Values learned from targets are re-checked.** A host name in a redirect,
   an IP in a certificate, a link found while crawling: each is only a
   *candidate*. It must pass `ScopeGuard.require` and, where needed, the
   approval gate, exactly like a target from the config. Out-of-scope
   candidates are recorded as findings, not acted on.
5. **Re-planning is a new plan.** A changed plan is again built from the config
   plus the agent's own structured results (such as the list of open ports),
   never from raw target text, and it goes through the same gates.
6. **Everything is audit-logged.** The proposed plan, each `ActionRequest` and
   each gate answer go to the audit log, redacted like the rest of the
   evidence.

### How the current code already fits

The pipeline already follows the rule without a model. The "plan" is the fixed
phase order in `agent.py`, built from the config. Infrastructure uses
discovery's results, but only the port numbers parsed from nmap's XML, and
only for targets from the config. Start URLs, APIs and AI endpoints are named
in the config, so nothing a target returns can add one. A model, if added,
would replace the fixed phase order and nothing else.

| A model may | A model may not |
| --- | --- |
| Propose an ordered plan of `ActionRequest`s from the config | Call a tool or run a program directly |
| Summarize findings for the report, as data | Add a target, or widen scope or permissions |
| Suggest a candidate target, which then goes through the gates | Turn text from a target into a command, flag, URL or path |
| Explain why it proposed a step, for the audit log | Approve its own steps or mark them `permitted` |

Tests for this rule, built from PortSwigger's AI-powered scanner labs
(destructive action, secret theft, steering the agent to an internal host),
are in [`tests/test_prompt_injection.py`](../tests/test_prompt_injection.py)
(item A2 in [`AI-SECURITY-ROADMAP.md`](AI-SECURITY-ROADMAP.md)). Each test names
the rule it checks.

## 7. How this compares to other AI agent designs

Most serious agents share the same ingredients as this one: a policy (here the
config), guards between the agent and the world (scope guard and approval
gate), an orchestrator (`agent.py`), and a set of capabilities (the phases).
What differs is **who decides the next step**.

| Design | Who decides the next step | Good for | Compared with zero-harm-ai-probe |
| --- | --- | --- | --- |
| **This tool: fixed pipeline** | The code, in a fixed order | Work that must stay predictable and bounded | — |
| **Model + tools in a loop** (ReAct, tool calling) | The model, after each result | Open-ended tasks | Flexible, but can wander; that is the risk this tool avoids |
| **Retrieval (RAG)** | Usually a model, after looking things up in documents | Answering questions from private or recent data | About knowledge, not actions; could be one part of a later phase (e.g. looking up known flaws for a software version) |
| **Graph / state machine** (e.g. LangGraph) | Rules on the edges of a graph, sometimes a model | Workflows with branches, retries and pauses for a person | This tool is a straight line of four steps; a graph would add branching and resuming |
| **Multi-agent** | A planner agent hands work to specialist agents | Large tasks that split well | Here the phases are modules in one program, not agents that negotiate |

These designs are often combined. This tool's shape comes from its job:
acting out of bounds in security testing causes real harm, so predictability
and refuse-by-default gates come first.

## 8. Testing without the real tools

The test suite does not need nmap, nuclei, ZAP, Schemathesis, garak or promptfoo. It replaces each
outside program with a small fake that behaves like the real one (for example,
a fake ZAP that serves ZAP's API and returns a few alerts, or a fake nuclei
script that sends its probes through the proxy it is given) and points the agent
at small test servers on `127.0.0.1` behind fake DNS. The scope checks,
pinning, rate limiter, crawler, sink, relay, scoped proxy and approval gate
all run for real; only the outside programs are faked. Real runs against
practice targets are described in [`LAB-SETUP.md`](LAB-SETUP.md).
