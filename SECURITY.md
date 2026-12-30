# Security policy

zero-harm-ai-probe is a security testing tool, so a bug in it can do real
harm: it could send traffic to a host nobody approved, or leak a secret it
was handed. Please report such problems privately so they can be fixed
before they are public.

## Reporting a vulnerability

Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/Zero-Harm-AI/zero-harm-ai-probe/security/advisories/new)
(the repository's **Security** tab, then **Report a vulnerability**).

Please do not open a public issue, pull request or discussion for a
vulnerability.

Include, where you can:

- the zero-harm-ai-probe version (`pip show zero-harm-ai-probe`) or commit,
  your OS and Python version, and the versions of any outside tools involved
  (nmap, OWASP ZAP, nuclei, garak, promptfoo, Schemathesis, mcp-scanner);
- the engagement config, with real hostnames, addresses and secrets replaced;
- the steps to reproduce it, and what happened compared with what you expected;
- the relevant lines of `audit.log` or the report, also with secrets removed.

You should get a first reply within 7 days. Once the problem is confirmed,
a fix and a GitHub security advisory will follow, crediting you unless you
ask not to be named.

## What counts as a vulnerability here

Reports are most useful when they show the tool breaking one of its own
guarantees, for example:

- **Scope escape:** any request, scan or DNS lookup that reaches a host,
  address or port outside the engagement scope or in its exclusions,
  including through redirects, DNS rebinding or a helper tool (nmap, ZAP,
  nuclei, garak, promptfoo, Schemathesis).
- **Approval bypass:** an action beyond the standing permissions, or a
  high-impact step, that runs without the human approval or the
  `unattended_approvals` entry it needs, or outside the time window.
- **Limit bypass:** a way past the rate limit, request budgets, or the
  method and path rules of the scoped proxy and relay.
- **Secret leakage:** credentials, tokens or other secrets from the
  config or the target that end up unredacted in reports, evidence,
  `audit.log` or console output.
- **Data leaving the machine** that the docs say stays local, such as
  promptfoo or another tool reaching a cloud service.
- **Code execution or file writes** caused by a malicious target response,
  report or config file (for example while parsing nmap XML, HAR files or
  JSON reports, or building the HTML report).

## Not in scope

- Vulnerabilities that the tool finds in a site you scanned. Report those
  to the owner of that site.
- Bugs in nmap, ZAP, nuclei, garak, promptfoo, Schemathesis, mcp-scanner or
  their templates and rules. Report those to the project concerned.
  If zero-harm-ai-probe fails to contain one of them, that is in scope.
- Findings that are wrong or missing (false positives and negatives). Open
  a normal issue for those.

## Supported versions

Only the latest release gets security fixes. The project is at an early
(0.x) stage, so fixes are not backported to older releases.

## Use only with permission

Run zero-harm-ai-probe only against systems you own or have written
permission to test. The scope and approval checks keep it inside what the
engagement config allows, but they cannot tell whether that config is
authorized.
