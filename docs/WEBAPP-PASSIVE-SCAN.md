# Passive web scan (crawl + OWASP ZAP)

The webapp phase can crawl an in-scope web application and run
[OWASP ZAP](https://www.zaproxy.org/)'s passive scan rules over the traffic.
It is passive in ZAP's sense: no attack payloads, no form submissions, GET
requests only. It still sends real requests (one per page it visits), so it
goes through the approval gate like the other webapp checks.

The engagement names where to start under `webapp.start_urls`. With no start
URLs (and no `ai_surfaces` or `apis`), the webapp phase is skipped as before.
The optional active scan that follows it (ZAP's injection and XSS rules) is
described in [`WEBAPP-ACTIVE-SCAN.md`](WEBAPP-ACTIVE-SCAN.md).

## How it works: the agent crawls, ZAP only analyzes

ZAP never sends a request to the target. The work is split:

1. **Crawl (the agent).** `components/web_crawl.py` fetches the start URLs and
   the in-scope links it finds, breadth first, and records every response in a
   HAR file in the evidence directory.
2. **Analyze (ZAP).** `components/zap_passive.py` starts a ZAP daemon for the
   run, imports the HAR file without re-sending it (`exim/importHar`), waits
   for the passive scanner to finish, and reads the alerts back.

## Why not ZAP's spider?

ZAP has a good spider, and it was the first option considered. It is not used
because whoever crawls is whoever sends the requests, and every guardrail in
this project sits in the code that sends requests. If ZAP's spider crawled:

- **Scope.** ZAP would decide which links to follow. The agent's
  `ScopeGuard.is_in_scope` check on every URL (links, redirects, robots.txt
  and sitemap entries) would not run, and out-of-scope links could not be
  dropped and reported before they were requested.
- **DNS pinning.** ZAP resolves host names itself. That reopens the
  DNS-rebinding gap that `ScopeGuard.pin` closes for nmap and `PinnedClient`
  closes for HTTP: the name is checked once, then resolved again by ZAP, and
  the second answer could be an internal address.
- **Rate limit and budget.** The phase's shared `RateLimiter`, `max_requests`
  and `max_depth` would not apply; ZAP has its own limits, configured
  separately and enforced by its code, not this project's.
- **Safe-request rules.** `skip_url_patterns` (logout, delete, ...) and the
  GET-only rule would not apply. ZAP's spider submits forms by default.
- **Evidence and audit.** The audit log and the HAR evidence would only show
  what ZAP chose to report, not every request as it was sent.

Putting ZAP behind a loopback forward proxy run by the agent was the
alternative. It can keep ZAP on the pinned addresses, but for HTTPS the proxy
only sees an encrypted `CONNECT` tunnel, so per-request rate limiting and URL
checks would again rest on ZAP's settings.

So the agent crawls, and ZAP only analyzes an imported HAR file. The refusing
sink on ZAP's upstream proxy shows that ZAP sent nothing: any attempt is
recorded as a finding. The cost is a simpler crawler: it reads HTML links,
robots.txt and sitemaps, but does not run JavaScript.

A possible future opt-in for JavaScript-heavy sites is ZAP's AJAX spider. It
would need its own approval, and all its traffic would have to go through a
proxy the agent controls, that terminates TLS so it can check each request.

## Guardrails

| Guardrail | How |
|---|---|
| Scope, per URL | Every URL (start URL, link, redirect `Location`, robots.txt or sitemap entry) has its host checked with `ScopeGuard.is_in_scope` before it is queued. Out-of-scope URLs are dropped, counted, and listed in one inconclusive "Crawl dropped … links" finding. They are never requested. A start URL outside the scope blocks preflight and aborts the run (`ScopeError`). |
| DNS pinning | Each in-scope host is resolved once per run (`Component.pin_target`). Requests go to those checked addresses through `PinnedClient`, with the real `Host` header and TLS name. A refused address (internal, excluded) becomes an inconclusive finding, as in the other phases. |
| Rate limit | Every crawl request waits on the phase's shared `RateLimiter`, so `scope.rate_limit_rps` holds across the crawl and the AI surface checks. |
| Request budget | The crawl stops at `webapp.max_requests` (robots.txt and sitemaps count) and at `max_depth` links from a start URL. |
| Time window | Checked before every request. The crawl stops when the window closes, and the result is marked partial. |
| GET only | Forms are never submitted. Redirects are not followed automatically: a `Location` is just another URL to check. Images and media are not fetched. |
| Risky links | URLs matching `webapp.skip_url_patterns` are not requested. The default list covers logout, sign-out, delete, remove, destroy and unsubscribe links. |
| Approval | One `ApprovalGate` request before anything is sent. It passes when `permissions.active_scanning` is true (and `require_human_approval` is false), or with `--auto-approve` or a human. If it is denied, ZAP is not started and nothing is sent. |
| ZAP off the network | ZAP runs with `-silent` (no update or telemetry calls), a throwaway home directory (`-dir`, deleted afterwards, so none of your own ZAP settings, scripts or add-on state apply), and its API on 127.0.0.1 with a random key. Before any traffic is crawled, its upstream HTTP proxy is set to a **sink** on 127.0.0.1 that answers every connection with 403 and records it. The setting is read back from ZAP. If ZAP does not confirm it, the scan stops before the crawl sends a single request. Anything that reaches the sink becomes an inconclusive "ZAP tried to reach the network" finding. |
| API calls | Made with `http.client` straight to 127.0.0.1, so `HTTP(S)_PROXY` variables cannot route them (or the key) anywhere else. The key is sent as the `X-ZAP-API-Key` header. It does appear on ZAP's command line (ZAP's normal way to set it), where other local users could see it in `ps` while the scan runs. It is redacted from the evidence. |
| Evidence | The HAR file and ZAP's raw alerts are saved under `evidence/artifacts/` verbatim, like nmap XML: they hold response bodies and cookies the target set, so treat the evidence directory as sensitive. Findings in `report.json` go through the redacting evidence store, and alert text is truncated. Alert text is target content and nothing in it drives an action. |
| Partial or failed runs | A crawl error, a closed time window, records ZAP left unscanned, or a sink hit marks the summary finding `inconclusive` and "(partial)". If ZAP imported nothing, the run is reported as not finished rather than as a clean result, and the HAR file is kept for a manual import. |

## Configuration

```yaml
webapp:
  start_urls: ["https://staging.example.com/"]   # each host must be in scope
  max_requests: 300        # hard cap, 1-10000
  max_depth: 5             # links from a start URL, 0-20
  fetch_robots: true       # also read /robots.txt and /sitemap.xml for links
  skip_url_patterns:       # regexes (re.search on the full URL); this replaces the default list
    - "(?i)log[-_]?out"
    - "(?i)delete"
  zap_command: zap.sh      # or a full path, see below
  zap_timeout_seconds: 900 # for ZAP to start, and again for the passive scan
```

Unknown keys and wrongly typed values are rejected, as in the rest of the
config.

## Installing ZAP

ZAP 2.12 or later is needed (the scan configures ZAP's upstream proxy through
the `network` API, which arrived in 2.12). ZAP needs Java 17+.

- **macOS:** `brew install --cask zap`. The launcher is not on `PATH`; set
  `zap_command: /Applications/ZAP.app/Contents/Java/zap.sh`.
- **Linux:** the cross-platform package from zaproxy.org, then put `zap.sh`
  on `PATH` or set `zap_command` to its full path.

`security-agent --check` lists ZAP (under the name in `zap_command`) when the
engagement has start URLs. A missing ZAP is a warning by default: the phase
records an inconclusive finding and sends nothing. Add it to `required_tools`
or use `--strict` to make it blocking.

## Findings

- One finding per (host, ZAP rule, risk), titled
  `ZAP passive [<risk>] <alert name>: <n> URL(s)`, with the rule's CWE/WASC
  IDs, description, solution, and up to 10 instances (URL, parameter,
  evidence). Confidence is `lead`: passive rules are pattern matches, so a
  human should confirm them. ZAP's "False Positive" alerts are dropped. No AI
  taxonomy tags are set, since these are general web weaknesses.
- A summary finding with crawl statistics (responses recorded, requests sent,
  errors, out-of-scope links dropped, pattern skips, budget and time-window
  stops, pinned addresses), the ZAP version, the redacted ZAP command, and the
  paths of the HAR file and raw alerts.
- Inconclusive findings for out-of-scope links, refused addresses, a sink hit,
  a missing ZAP, or a scan that did not finish.

## Trying it on a lab target

Run it against a deliberately vulnerable app you control, for example OWASP
Juice Shop (`docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop`)
with `config/engagement.lab.yaml`; [`LAB-SETUP.md`](LAB-SETUP.md) has the
full setup. Juice Shop is a
single-page app, so the crawl finds few links; that is expected (see the
JavaScript limit above). The ZAP side has only been tested against a fake ZAP
API in the test suite, so on the first real run check that:

1. the summary finding shows `zap_messages` close to `pages_recorded` and
   `zap_outbound_attempts: 0`, and
2. ZAP raised its usual passive alerts (missing security headers, cookie
   flags) for the imported pages.

If ZAP imports the HAR but raises no alerts at all, its passive scanner may
not be scanning imported messages in that version; please report it.
