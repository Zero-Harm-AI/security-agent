# Active web scan (OWASP ZAP injection and XSS rules)

The webapp phase can follow its passive scan with an active one: OWASP ZAP's
injection and cross-site scripting rules attack the pages the crawl found.
The same machinery runs the ZAP API scan in
[`API-SECURITY-CHECKS.md`](API-SECURITY-CHECKS.md). Code:
`components/zap_active.py` and `scoped_proxy.py`.

Unlike the passive scan, ZAP sends the requests here, because the attack
payloads are the point. So the guardrails move into a proxy that every one of
those requests has to pass.

## How it works

1. **Crawl.** The passive scan's crawl is reused when it ran in the same
   phase; otherwise zhai-probe crawls the start URLs the same way (GET only,
   in scope, pinned, rate-limited, see
   [`WEBAPP-PASSIVE-SCAN.md`](WEBAPP-PASSIVE-SCAN.md)).
2. **Scoped proxy.** zhai-probe starts a proxy on 127.0.0.1 with one *route*
   per start-URL origin. Each origin gets a virtual name such as
   `sa-target-1.invalid`; the proxy forwards requests for that name to the
   origin's pinned address, with the real `Host` header and TLS name.
3. **ZAP.** A fresh ZAP daemon (as for the passive scan: `-silent`,
   throwaway home directory, loopback API with a random key) gets the proxy
   as its upstream proxy, and the setting is read back before anything else
   happens. A scan policy enables only the configured rules. The crawl's HAR
   is imported under the virtual names, and ZAP actively scans each origin.
4. **Findings.** Alerts from the enabled rules are mapped back to the real
   URLs. ZAP's passive alerts on the attack traffic are dropped (the passive
   scan already reported them).

## Guardrails

| Guardrail | How |
|---|---|
| Human approval | Always `high_impact`: a human at the terminal must approve, whatever the permissions say, and `--auto-approve` does not count. Injection payloads can change or break data. For unattended runs the engagement can pre-approve it with `unattended_approvals: [zap_active_scan]` (`zap_api_scan` for the API scan); it then still needs `active_scanning`, in-scope hosts and the time window ([`UNATTENDED-RUNS.md`](UNATTENDED-RUNS.md)). |
| Scope and pinning | ZAP only knows the virtual names. The proxy forwards them to the pinned, scope-checked addresses and nowhere else. `.invalid` never resolves, so if ZAP ever bypassed its proxy it would reach nothing. |
| Everything else refused | Requests for another host, every `CONNECT` (HTTPS tunnels, out-of-band callback services) and anything not routed get 403 and are reported as an inconclusive "ZAP asked to reach ... outside the engagement" finding. |
| Methods | Only `active_scan.methods` are forwarded (GET by default). Others get 405. Anything besides GET, HEAD and OPTIONS needs `permissions.destructive_checks: true`. |
| Risky URLs | URLs matching `webapp.skip_url_patterns` (logout, delete, ...) get 403. |
| Rate | Every forwarded request waits on the phase's shared rate limiter. |
| Budget, window, timeout | After `max_requests` forwarded requests, when the time window closes, or after `timeout_seconds`, the scan is stopped and the summary says partial. |
| Rules | Only `scan_rule_ids` are enabled. Rules this ZAP does not have (alpha and beta add-ons) are listed in the summary as `rules_not_installed`. |

HTTPS origins are reached under an `http://` virtual name; the proxy does the
TLS to the target and verifies its certificate against the real name.

## Configuration

```yaml
webapp:
  start_urls: ["https://staging.example.com/", "https://staging.example.com/search?q=x"]
  active_scan:
    enabled: true
    methods: [GET]          # others need permissions.destructive_checks: true
    max_requests: 5000
    timeout_seconds: 3600
    scan_rule_ids: [...]    # default below
```

The crawl does not run JavaScript or submit forms, so list URLs with the
parameters you want attacked among the start URLs.

Default rules (IDs from <https://www.zaproxy.org/docs/alerts/>, checked
2026-12-14):

| ID | Rule |
|---|---|
| 40003 | CRLF Injection |
| 40009 | Server Side Include |
| 40012, 40014, 40016, 40017 | Cross Site Scripting (Reflected, Persistent, Persistent - Prime, Persistent - Spider) |
| 40018 | SQL Injection |
| 40019, 40020, 40021, 40022, 40024, 40027 | SQL Injection, time based (MySQL, Hypersonic, Oracle, PostgreSQL, SQLite (alpha), MsSQL) |
| 40033 | NoSQL Injection - MongoDB (beta) |
| 90017 | XSLT Injection |
| 90019 | Server Side Code Injection |
| 90020, 90037 | Remote OS Command Injection (and time based) |
| 90021 | XPath Injection |
| 90025 | Expression Language Injection (beta) |
| 90035, 90036 | Server Side Template Injection (and blind) |

Left out on purpose: 40026 (DOM XSS needs a browser) and 90023 (XXE, which
can make the target call out to a third-party callback service).

## Findings

- One finding per (host, rule, risk), titled
  `ZAP active [<risk>] <alert name>: <n> URL(s)` (`<api>: ZAP API [...]` for
  the API scan), with the CWE, description, solution and up to 10 instances
  including the attack string. Injection and XSS CWEs are tagged
  `OWASP-A05` (Injection, OWASP Top 10:2025).
- A summary finding with the proxy's counts (forwarded, refused by method,
  skip pattern, budget or scope), the enabled and missing rules, each scan's
  progress, and why it stopped, if it did.
- Inconclusive findings when ZAP is missing, fails, sends nothing, or asks
  for something outside the engagement.

## Tested with

The integration was run against ZAP 2.17.1 (Linux package) with a local test
app: policy setup, the upstream proxy under virtual names, HAR and OpenAPI
import, and a reflected XSS found and mapped back to the real URL. The test
suite uses a fake ZAP API, so CI needs no ZAP.
