# Attack-surface discovery (subdomains and leaked credentials)

Roadmap item E3. The `surface` phase does two things, each off by default:

- [**Subdomains**](#where-the-names-come-from): it finds subdomains of the
  organization that the engagement does not list yet, such as a forgotten
  test site or an old shop, and **suggests** them. It never scans them. A
  person decides whether a suggested name goes into `scope.domains`.
- [**Leaked credentials**](#leaked-credentials): it checks whether passwords
  the engagement holds, and the organization's email addresses it lists, are
  already in known data breaches (Have I Been Pwned).

Neither contacts the target.

## Where the names come from

Every publicly trusted TLS certificate is published in certificate
transparency (CT) logs, and the names on it are public. Attackers read these
logs to find hosts, so the agent reads them too, through
[Cert Spotter](https://sslmate.com/ct_search_api/) (SSLMate's CT search API,
`https://api.certspotter.com/v1/issuances`).

What this means in practice:

- **The target is never contacted.** No request goes to the target's web
  servers or its DNS. The only outbound requests go to `api.certspotter.com`.
- **Cert Spotter learns the root names.** Each query sends one root name, for
  example `example.com`, and nothing else about the engagement. That is why
  the engagement must list the source in `surface_discovery.sources`, and why
  preflight prints a warning naming who sees what.
- **Only names on certificates are found.** A host that has never had a
  publicly trusted certificate, or that sits under a wildcard certificate
  (`*.example.com`), does not show up by name. Names from expired certificates
  are still listed, because forgotten hosts are often the ones whose
  certificate lapsed. Each suggestion carries the newest certificate's
  `latest_not_after`, so you can see whether the name is still in use.

## Configure it

```yaml
surface_discovery:
  enabled: true
  roots: [example.com]          # each must be a scope domain or a parent of one, not excluded
  sources: [certspotter]        # each listed source sees the root names
  certspotter_api_key_env: CERTSPOTTER_API_KEY   # optional key, read from this env variable
  max_pages: 5                  # one query per page (about 100 certificates each)
  max_names: 2000               # cap on names kept per root
  request_interval_seconds: 2   # pause between two queries
  timeout_seconds: 60
```

Validation refuses a root that is not a scope domain or a parent of one (so
the search stays on the organization the engagement covers), an excluded root,
and a bare top-level domain such as `com`. The agent has no public suffix
list, so do not give a root like `co.uk`.

Without an API key, Cert Spotter allows only a few queries an hour, so keep
`max_pages` low or set a key (free and paid plans at sslmate.com):

```bash
export CERTSPOTTER_API_KEY=...   # never put the key in the engagement file
```

The key goes only in the `Authorization` header. It is never logged, stored
in evidence, or written to the report.

## Guardrails

- **Suggest only.** A name that is not in scope becomes an `inconclusive`
  finding with no `port`, so no later phase acts on it. Nothing is added to
  the scope.
- **Excluded stays excluded.** A name equal to or under an excluded domain is
  dropped and only counted (`excluded_not_suggested`).
- **CT data is untrusted.** Wildcards are stripped, and only valid hostnames
  under the root are kept (e-mail addresses and other text are dropped), up to
  `max_names`. Responses over 20 MB are refused.
- **Fixed endpoint.** Requests go only to the fixed https URL, TLS is
  verified, and redirects are refused.
- **Rate.** One query at a time, `request_interval_seconds` apart, with one
  retry after a server error. A rate-limit answer stops the lookup.
- **Audit.** Each lookup is logged (which service, which root, whether a key
  was used). The phase runs inside the engagement's time windows like every
  other phase.

## What the report shows

For each root:

- A summary finding, `Subdomain discovery completed for example.com: 2
  suggested host(s) not in scope`, whose evidence lists `suggested`,
  `already_in_scope`, the number of excluded names, the number of queries and
  certificates, and `add_to_scope`: YAML lines you can paste under
  `scope.domains` once you have checked that the engagement covers them.
- One finding per suggested name:
  `Subdomain in certificate logs, not in scope: dev.example.com (not scanned)`,
  with the source, the number of certificates naming it, and
  `latest_not_after`.

Suggestions are findings with stable fingerprints, so a scheduled job that
compares each report with the one before (see
[Comparing runs](UNATTENDED-RUNS.md#comparing-runs)) can alert when a new
name appears in the logs. The agent does not compare runs itself.

If the lookup fails, hits the rate limit, or stops at `max_pages` or
`max_names`, the summary says `(partial)` or `failed`, and the check is listed
under `incomplete_checks`. A name from an earlier report that is missing then
was not rechecked, rather than gone.

## Adding a name to scope

1. Check that the written authorization covers the name. A subdomain can be
   run by another company (a SaaS provider, an agency), and owning the parent
   domain does not mean you may test it.
2. Add it to `scope.domains` (and its addresses to `ip_ranges` if needed).
3. Run again. The name is then tested like any other scope domain, and its
   suggestion no longer appears in the report.

## Leaked credentials

Attackers try passwords and addresses from earlier breaches first
(credential stuffing, targeted phishing). With `leaked_credentials` enabled,
the agent checks the organization's credentials against
[Have I Been Pwned](https://haveibeenpwned.com/API/v3) (HIBP). There are two
checks, and each runs only when its source is listed and its inputs are given.

```yaml
leaked_credentials:
  enabled: true
  sources: [pwned_passwords, hibp_breaches]   # or pwned_passwords_local
  passwords:                                  # passwords the engagement already holds
    - {name: svc-deploy, env: SA_PW_SVC_DEPLOY}
  check_api_identity_passwords: true          # also apis[].identities[].password_env
  emails:                                     # the organization's addresses to look up
    - {name: ceo, address: ceo@example.com}
    - {name: helpdesk, address: help@example.com}
  email_lookup_authorization: "SOW-2026-14 section 3: HIBP lookups allowed"
  hibp_api_key_env: HIBP_API_KEY              # default
  hibp_requests_per_minute: 10                # your HIBP plan's limit (Pwned 1 is 10)
  include_unverified: true                    # HIBP's default
  timeout_seconds: 30
```

### Passwords: Pwned Passwords

**What is checked.** Passwords the engagement already has: the entries in
`passwords` (each read from the environment variable it names, never from the
file) and, with `check_api_identity_passwords: true`, the test accounts in
`apis[].identities`. Typical use: the client supplied service or test
accounts, and you want to know whether any of those passwords is already in
breach data. The agent does not guess or collect passwords for this.

**What leaves the machine** (`pwned_passwords`). Only the first 5 hex
characters of each password's SHA-1 hash go to
`https://api.pwnedpasswords.com/range/<prefix>` (k-anonymity). The service
answers with every hash suffix that starts with that prefix, padded with fake
entries (`Add-Padding: true`) so the size of the answer reveals nothing, and
the agent makes the match locally. The service never sees the password or the
full hash. No API key is needed and the range API has no rate limit.

**Air-gapped engagements** (`pwned_passwords_local`, off by default). The
same lookup can read a self-hosted copy of the Pwned Passwords data, and then
nothing is sent at all. Download it once with Troy Hunt's
[PwnedPasswordsDownloader](https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader)
as one file per prefix (about 40 GB), and point the agent at that folder:

```bash
haveibeenpwned-downloader -s false /data/pwned   # writes /data/pwned/<PREFIX>.txt
```

```yaml
leaked_credentials:
  sources: [pwned_passwords_local]
  pwned_passwords_dir: /data/pwned
```

List either `pwned_passwords` or `pwned_passwords_local`, not both. A missing
prefix file (an incomplete download) makes the check partial, never "clean".

**What the report shows.** For each password found, a **confirmed** finding
`Password found in known data breaches: svc-deploy` (or
`apis[shop].identities[alice]`) with the variable name and how many times the
password appears in breach data. A summary lists which passwords were
checked, found, not set, or not checked. The password, its hash and its
prefix never appear in the log, evidence or report. A password variable that
is not set is a preflight warning and makes the check partial.

### Email addresses: HIBP breached-account API

**What is checked.** Each address in `emails`. Its domain must be a scope
domain or a parent of one, and not excluded, so the lookup stays on the
organization the engagement covers (the same rule as subdomain roots). At most
100 addresses.

**What leaves the machine.** HIBP is sent **each address in full**, at
`https://haveibeenpwned.com/api/v3/breachedaccount/<address>`. That is the
client's data going to an outside service, so:

- `email_lookup_authorization` is required: record the client's written OK
  (a ticket or contract clause). Validation refuses the run without it.
- Preflight warns which service sees how many addresses (by name, not by
  address) and repeats the authorization.
- The lookup goes through the approval gate: with
  `require_human_approval: true` a person confirms it at the terminal;
  without a terminal it is refused and nothing is sent.
- The HIBP API key (a paid subscription) is read from `HIBP_API_KEY` (or the
  variable in `hibp_api_key_env`) and is only put in the `hibp-api-key`
  header. It is never logged, stored in evidence or written to the report.
  If it is not set, preflight refuses the run.

```bash
export HIBP_API_KEY=...   # never put the key in the engagement file
```

**What the report shows.** For each address found, a **lead**
`Email address found in known data breaches: ceo`, tagged `OWASP-A07`, with
the breaches (name, domain, breach date, how many accounts, the kinds of data
exposed, and HIBP's verified / fabricated / spam-list / malware flags),
whether passwords were among the data, and advice. Titles use the name from
the config, because the redacting evidence store masks email addresses in
the report. A summary lists which names were found, not found, or not looked
up. HIBP's own HTML descriptions and logos are not kept.

**Rate.** Requests are spaced to `hibp_requests_per_minute`. On a 429 the
agent waits the `Retry-After` time once (up to 2 minutes) and tries again; a
second 429, a rejected key (401) or a refusal (403) stops the lookup, and the
remaining addresses are listed as not checked.

### Guardrails (both checks)

- **Opt-in.** Nothing runs unless `leaked_credentials.enabled` is true, the
  source is in `sources`, and the inputs are listed.
- **The target is never contacted.** Requests go only to the two fixed HIBP
  https URLs, with verified TLS (1.2 or newer), no redirects, a size cap on
  every answer, and one retry on a server error.
- **Redacting evidence store.** Findings carry labels and names; the evidence
  store still scans everything, so an address in evidence is masked in the
  report.
- **Comparing runs.** Each leaked password or breached address is a finding
  with a stable fingerprint, so a tool comparing reports sees a new one as
  new. If a check is partial or fails, it is listed under
  `incomplete_checks`, so earlier findings it did not look at again are not
  mistaken for fixed.
- **Taxonomy.** `OWASP-A07` (Authentication Failures). OWASP Top 10:2025
  lists permitting known-breached passwords and credential stuffing there.

### Not covered

- Leaked API keys and tokens in public code or paste sites (no source chosen).
- HIBP domain search and stealer logs: they need a verified domain and a
  higher HIBP plan.
- Addresses the engagement does not list: the agent does not harvest them.
