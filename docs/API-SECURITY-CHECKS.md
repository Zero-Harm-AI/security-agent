# API security checks (OWASP API Security Top 10)

The webapp phase can test an in-scope API for authentication and authorization
flaws, using test identities you give it. Each API is listed under `apis` in
the engagement config, with everything the checks may touch: the base URL,
the login and logout endpoints, the identities, the objects and endpoints to
try, and the accounts password guessing may use. Nothing a target returns adds
a target, an account or a path.

Code: `components/api_auth.py` (the agent's own checks),
`components/api_schemathesis.py` (Schemathesis), `components/zap_active.py`
(ZAP API scan) and `scoped_proxy.py` (the proxy the two tools go through).

## What is checked

| Check | What it does | Finding | Tags |
|---|---|---|---|
| Login | Logs each identity in (or reads `token_env`). | Inconclusive if an identity gets no token. | |
| JWT, offline | Decodes each identity's token: `alg: none`, no `exp`, lifetime over `max_token_lifetime_hours`, and an HMAC key (HS256/384/512) from a list of about 30 well-known keys plus `jwt_secrets`. The key test runs locally; nothing is sent. | confirmed (alg none, key), lead (expiry) | `OWASP-API02`, `OWASP-A07` (+ `OWASP-A04` for the key) |
| JWT, forged tokens | Sends tokens with `alg: none`, `alg: None`, the signature removed and the signature altered to `check_path`. Skipped (inconclusive) when `check_path` refuses the real token or answers without one. | confirmed | `OWASP-API02`, `OWASP-A07` |
| Logout | Logs one identity in, logs it out, and calls `check_path` with the old token. | confirmed if still accepted | `OWASP-API02`, `OWASP-A07` |
| BOLA | Reads each object in `objects` as its owner, then as every other identity (except those in `allowed`) and anonymously. | confirmed when the body matches the owner's, lead when only the status does | `OWASP-API01`, `OWASP-A01` (+ `OWASP-API02` anonymously) |
| Function level | Calls each `privileged_endpoints` entry as every identity whose role is not in `allowed_roles`, and anonymously. | confirmed when an allowed role gets the same kind of response, otherwise lead | `OWASP-API05`, `OWASP-A01` |
| Mass assignment | Sends `body` plus `extra_fields`, then reads `verify_path` and looks for the extra values in the objects that match `match_fields`. A pre-read first makes sure they were not already there. | confirmed | `OWASP-API03`, `OWASP-A01` |
| Password guessing | Tries `wordlist` on each account in `password_guessing.accounts`. | confirmed (the finding names the wordlist index, never the password) | `OWASP-API02`, `OWASP-A07` |
| Lockout probe | Sends `attempts` wrong passwords for one identity, then the right one. | lead if nothing pushed back | `OWASP-API02`, `OWASP-API04`, `OWASP-A07` |
| Schemathesis | Fuzzes the operations in `openapi_spec` and runs its checks (server errors, schema conformance, `ignored_auth`, ...). One finding per operation with failures. | lead | by check: auth not enforced `OWASP-API02`; server error `OWASP-API08`, `OWASP-A10`; BOLA and use after free `OWASP-API01` |
| ZAP API scan | ZAP imports `openapi_spec` and runs its injection and XSS rules against the operations. One finding per alert type. | lead (or ZAP's own "Confirmed") | `OWASP-A05` for injection and XSS CWEs |

The report (`report-<UTC time>.json`) indexes the tagged findings under `taxonomy`. The tags are the
OWASP API Security Top 10 2023 (`OWASP-API01` .. `OWASP-API10`, also written
`API1:2023`) and the OWASP Top 10:2025 for web applications (`OWASP-A01` ..
`OWASP-A10`, also written `A05:2025`).

Each API also gets a summary finding per group ("API access checks
completed", "API login checks completed", one per tool) with the request
count and whether the run stopped early.

## Order and approvals

Per API, in this order:

1. **Read-only checks:** login, JWT, BOLA, function-level reads, logout. One
   approval. They run when `permissions.active_scanning` is true and
   `require_human_approval` is false, or when a human (or `--auto-approve`)
   approves.
2. **Privileged endpoints with another method** (POST, PUT, PATCH, DELETE).
   Config validation refuses them unless `permissions.destructive_checks` is
   true, and they are **high impact**: a human at the terminal must approve,
   whatever the permissions say, and `--auto-approve` does not count.
3. **Mass assignment.** High impact: it writes to the target. The finding
   says what it changed so you can undo it.
4. **Schemathesis.** Like the read-only checks with GET only; high impact if
   `methods` lists anything that can change data.
5. **ZAP API scan.** High impact: it sends attack payloads.

Each high-impact step has a stable ID that an engagement can list in
`unattended_approvals` to let it run without a prompt (still only with
`active_scanning`, in-scope hosts and inside the time window, and every use is
in the report): `api_function_level_writes` (2), `api_mass_assignment` (3),
`schemathesis_writes` (4), `zap_api_scan` (5), `api_password_guessing` and
`api_lockout_probe` (login attacks). See
[`UNATTENDED-RUNS.md`](UNATTENDED-RUNS.md).
6. **Password guessing**, then the **lockout probe**. Both high impact, and
   last, because they can lock accounts the earlier checks use.

Every approval prompt names the API, its pinned address, the rate, and the
exact paths, accounts and counts involved.

## Guardrails

| Guardrail | How |
|---|---|
| Scope | `base_url`'s host must pass `ScopeGuard.require` (preflight checks it too). An out-of-scope API aborts the run. |
| DNS rebinding | The host is resolved once (`pin_target`) and every request goes to that checked address with the real `Host` header and TLS name. Schemathesis and ZAP never resolve it either (see below). |
| Rate | Every request, from the agent or a tool, waits on the phase's shared `RateLimiter` (`scope.rate_limit_rps`). |
| Budget | The agent's own checks stop at `max_requests` per API; Schemathesis and ZAP stop at their own `max_requests`. A stopped run is marked partial. |
| Time window | Checks stop when the engagement's time window closes. |
| Accounts | Password guessing only tries the accounts in `password_guessing.accounts`, at most `lockout_threshold - 1` passwords each (and never more than 20), at least `attempt_interval_seconds` apart. It stops on an account at the first 423, 429 or `Retry-After`. Use test accounts only, never a real user's. |
| Secrets | Passwords and tokens come from environment variables (`password_env`, `token_env`). They never appear in findings, the log, or a tool's command line; key-name redaction masks fields such as `password` and `token` anywhere in the evidence. |
| Writes | Only mass assignment and state-changing privileged endpoints write, both high impact. BOLA objects must use GET or HEAD. |

### How Schemathesis and ZAP are kept in bounds

Both tools send their own requests, so they are pointed at a **scoped proxy**
on 127.0.0.1 instead of the API:

- Schemathesis gets `--url http://127.0.0.1:<proxy>/<base path>`, ZAP gets the
  proxy as its upstream proxy and the API under a virtual name
  (`http://sa-api-1.invalid/...`). `.invalid` never resolves, so a tool that
  ignored the proxy would reach nothing.
- The proxy forwards to the pinned address at the shared rate, up to the
  tool's `max_requests`, and only for the methods in the tool's `methods`
  (GET by default; anything else needs `permissions.destructive_checks`).
  Other methods get 405, URLs matching `skip_url_patterns` get 403, and
  requests for anything else (another host, `CONNECT`, an out-of-band
  callback) get 403 and are reported.
- The identity's token is added by the proxy. ZAP never sees it; Schemathesis
  is given a random placeholder that the proxy swaps for the token, so its
  `ignored_auth` check, which drops the header, still works.
- Schemathesis also runs with `--max-redirects 0`, the proxy environment
  variables cleared, and a temporary working directory.
- `skip_url_patterns` defaults to the crawler's list (logout, sign-out,
  delete, remove, destroy, unsubscribe): logging out would revoke the
  identity's token. Add anything that changes state on a GET.

Requests the proxy refuses never reach the API. Schemathesis reports some of
them as failures of its own (for example "wrong response to undeclared
method"), so check a finding's text before reporting it.

## Configuration

```yaml
apis:
  - name: shop-api                              # letters, digits, . _ -
    base_url: "https://staging.example.com/api"  # host must be in scope
    openapi_spec: "specs/shop-openapi.json"      # local file, JSON or YAML; relative to where you run
    auth_header: Authorization                   # default
    auth_scheme: Bearer                          # default; "" sends the bare token
    login:
      path: /login
      method: post                               # default
      body: {email: "$USERNAME", password: "$PASSWORD"}
      token_field: token                         # dot path in the JSON reply, e.g. auth.token
      success_status: [200, 201]                 # default
    logout: {path: /logout, method: post}
    check_path: /me                              # GET; 2xx with a token, 401/403 without
    identities:                                  # test accounts you control
      - {name: user-a, role: user, username: a@test.example, password_env: SHOP_A_PASSWORD}
      - {name: user-b, role: user, token_env: SHOP_B_TOKEN}
      - {name: admin, role: admin, username: admin@test.example, password_env: SHOP_ADMIN_PASSWORD}
    jwt_checks: true                             # default
    max_token_lifetime_hours: 24                 # default
    jwt_secrets: []                              # extra keys to try offline
    objects:                                     # BOLA; GET or HEAD only
      - {path: /orders/1001, owner: user-a, allowed: [admin]}
    privileged_endpoints:
      - {path: /admin/users, allowed_roles: [admin]}
    mass_assignment:
      - path: /me
        method: patch                            # post, put or patch
        identity: user-a                         # leave out to send without credentials
        body: {name: "QA $RUN_ID"}
        extra_fields: {role: admin}
        verify_path: /me
        match_fields: {}                         # e.g. {username: "qa-$RUN_ID"} for a sign-up
    password_guessing:
      accounts: [qa-weak@test.example]           # 1 to 10 test accounts
      lockout_threshold: 5                       # attempts stay below this
      wordlist: [password, "123456", admin]      # default: 9 common passwords; at most 50
      attempt_interval_seconds: 2                # default
    lockout_probe: {identity: user-b, attempts: 10}   # 3 to 50; may lock the account
    schemathesis:
      enabled: true
      identity: user-a
      methods: [GET]                             # default
      max_examples: 10                           # per operation
      max_requests: 1000
      checks: []                                 # Schemathesis check names; empty runs its defaults
      command: schemathesis
      timeout_seconds: 1800
    zap_api_scan:
      enabled: true
      identity: user-a
      methods: [GET]
      max_requests: 2000
      scan_rule_ids: [...]                       # default: the injection/XSS list below
      timeout_seconds: 3600
    max_requests: 500                            # the agent's own checks
    skip_url_patterns: [...]                     # default: logout, delete, ... (regex)
```

`$RUN_ID` anywhere in a mass-assignment path, body or match value becomes a
fresh random token per run, so a check that creates a record (a sign-up) can
run again. Quote values YAML would read as numbers (`"123456"`).

Config loading is strict: unknown keys, wrong types and references to
identities that do not exist are refused. A missing `openapi_spec` file does
not block the run; Schemathesis and the ZAP API scan record it as
inconclusive.

The ZAP API scan uses `webapp.zap_command` and the default rule list in
[`WEBAPP-ACTIVE-SCAN.md`](WEBAPP-ACTIVE-SCAN.md).

## Installing Schemathesis

```bash
uv tool install --python 3.13 schemathesis
```

Schemathesis 4 needs Python 3.11 or later. `security-agent --check` lists it
when an API enables it. The integration was checked against Schemathesis
4.36.0 (`--include-method`, `--max-redirects 0`, `--report junit`,
`--report-junit-path`, `--generation-database none`); its JUnit report is
saved under `artifacts/`.

## Trying it on a lab target

[`LAB-SETUP.md`](LAB-SETUP.md) runs these checks against
[VAmPI](https://github.com/erev0s/VAmPI) on 127.0.0.1, with
`config/engagement.lab.yaml`. Expect, among others, a well-known JWT key
(`random`), BOLA on another user's book, the user dump readable without a
token, mass assignment of `admin` at sign-up, a weak admin password and no
lockout. VAmPI also has SQL injection in `GET /users/v1/{username}`; whether
the ZAP API scan reports it depends on ZAP injecting into URL path
parameters, so treat that as something to check on the first run.
