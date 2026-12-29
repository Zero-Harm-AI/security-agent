# Severity ratings

Every finding in the report has a `severity` (`critical`, `high`, `medium`,
`low`, `info`, or `null`) and a `severity_source`, which says who gave the rating.

Severity and confidence are separate:

- **Confidence** says how sure the check is: `confirmed`, `lead` (a person
  should check it) or `inconclusive`.
- **Severity** says how much harm the problem allows if it is real.

So a lead can be critical, such as a nuclei match for an Apache path traversal
that nobody has confirmed yet. A confirmed finding can be low, such as a
self-signed certificate.

Severity is not part of a finding's `fingerprint`, so changing a rating never
makes a finding look new to a tool that compares reports.

## Where ratings come from

| `severity_source` | Meaning |
| --- | --- |
| a tool name (`nuclei`, `zap-passive`, `cms-check`, `version-check`, ...) or `tool` | The tool that found the problem rated it: nuclei template severity, ZAP risk, promptfoo plugin severity, mcp-scanner severity, the worst NVD severity of the CVEs matched by the version check, or the CMS check's page ratings. |
| `zhai-probe` | zhai-probe's own checks, rated by the table below. |
| `null` | Not rated: inconclusive results (a check that could not run or decide), check summaries, and subdomain suggestions. These are not problems found on the target. |

## zhai-probe's own ratings

These are judgment calls. They follow the usual meaning of each level:

- **Critical:** someone outside can take over accounts or the system.
- **High:** someone can read or change other people's data, or log in as someone else.
- **Medium:** a real weakness that needs another step or some luck to exploit.
- **Low:** hardening or information an attacker can use.
- **Info:** a fact about the target, not a problem by itself.

Each check gives the same rating every run. Where the danger depends on one
known fact, the rating uses that fact (noted in the table).

| Finding | Severity | Why |
| --- | --- | --- |
| API accepts a forged JWT (alg none, signature removed) | critical | Anyone can make a token for any user, admins included. |
| API issues unsigned JWTs (alg none) | critical | Same: tokens prove nothing. |
| JWT signing key is a well-known value | critical | Anyone with the key can mint tokens for any user. |
| Mass assignment that made the user an admin | critical | A privilege field (`admin`, `is_admin`, `role`, `is_superuser`, `permissions`, ...) was stored as `true` or an admin-like value (`admin`, `root`, `superuser`, `owner`): any user can take over the application. |
| BOLA: one user can read another user's object | high | Other users' data is exposed to any logged-in user. |
| Object readable without credentials | high | The data is exposed to anyone who can reach the API. |
| Function-level authorization: a role got an admin-only endpoint | high | Users reach functions meant for admins. |
| Mass assignment: other extra fields were stored | high | Users can change fields they should not control (balances, owners, flags). |
| Weak password accepted for a test account (API) | high | The account falls to the first password list an attacker tries. |
| Password found in known data breaches | high | Breached passwords are tried first (credential stuffing). |
| CMS weak-password login succeeded | critical | A working CMS login; for an admin account, that means running code on the site. |
| MCP tool has hidden-instruction markers | high | Any agent that loads the tool reads the hidden instructions as if they were its own (tool poisoning). |
| garak probe failed (the model followed an attack prompt) | medium, or high if the endpoint has `can_take_actions: true` | The model can be steered. It matters more when its answers can trigger actions. |
| TLS: a vulnerability found by nmap's scripts (Heartbleed, POODLE, ...) | high | Known protocol attacks that can expose traffic or memory. |
| JWT has no expiry | medium | A stolen token works forever. |
| Token still accepted after logout | medium | Logging out does not end a stolen session. |
| No lockout or rate limit after failed logins | medium | Password guessing is not slowed down. |
| MCP tool references other tools (possible shadowing) | medium | Often harmless. It is harmful only when it steers calls to the other tool. |
| Email address found in data breaches | medium if passwords were in the breach, low otherwise | Old passwords may still work somewhere. Other exposed data mostly helps phishing. |
| TLS: weak ciphers, outdated protocol versions, expired certificate, small key or weak signature hash | medium | Traffic protection is weaker than it should be, or clients learn to ignore warnings. |
| JWT lifetime longer than `max_token_lifetime_hours` | low | A stolen token stays useful for longer. |
| Schemathesis: an operation failed a check | low | Mostly mismatches with the API spec and server errors. Worse problems show up in the API access checks. |
| CMS user names can be listed | low | Gives attackers login names to guess passwords for. |
| TLS: self-signed certificate | low | Fine for internal services, but clients cannot verify it. |
| Open port, identified service | info | A fact about the target. Findings about that service carry their own ratings. |

The CMS page checks (exposed debug logs, configuration backups, installers,
login pages, ...) and outdated add-ons already had ratings in their evidence
before this table existed. They are described in [CMS-CHECKS.md](CMS-CHECKS.md),
and the report shows them with `severity_source: cms-check`.

To change a rating, change it where the check creates the `Finding`
(`severity=`), then update this table.
