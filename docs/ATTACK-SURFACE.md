# Attack-surface discovery (subdomains)

Roadmap item E3, first part. The `surface` phase finds subdomains of the
organization that the engagement does not list yet, such as a forgotten test
site or an old shop, and **suggests** them. It never scans them. A person
decides whether a suggested name goes into `scope.domains`.

Leaked-credential checks (the second half of E3) are not built yet. They need
the engagement to choose which sources it may use.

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

Because suggestions are findings, the comparison with the previous report
marks a newly seen subdomain as **new**, so a scheduled run with
`--fail-on-new inconclusive` alerts when a new name appears in the logs.

If the lookup fails, hits the rate limit, or stops at `max_pages` or
`max_names`, the summary says `(partial)` or `failed`, and the check is marked
incomplete. Names seen in the previous report are then reported as
`not_rechecked`, not `fixed`.

## Adding a name to scope

1. Check that the written authorization covers the name. A subdomain can be
   run by another company (a SaaS provider, an agency), and owning the parent
   domain does not mean you may test it.
2. Add it to `scope.domains` (and its addresses to `ip_ranges` if needed).
3. Run again. The name is then tested like any other scope domain, and its
   suggestion shows as fixed in the comparison.
