# Changelog

All notable changes to zero-harm-ai-probe are listed here. Versions follow
[Semantic Versioning](https://semver.org/); while the version is 0.x, a minor
release (0.2, 0.3, ...) may change config or report fields, and this file
says how.

## 0.1.0 (2026-12-31)

First public release.

- **Guardrails.** Every target is checked against the engagement scope and
  its exclusions, names are resolved once and pinned (no DNS rebinding),
  traffic is rate-limited and kept inside time windows, and anything beyond
  the standing permissions needs a person's approval. High-impact steps run
  unattended only when the engagement lists them in `unattended_approvals`.
  Every decision goes to `audit.log`, and reports are redacted.
- **Refused steps are never silent.** With no terminal to answer prompts on
  (for example `< /dev/null`), zhai-probe warns at the start and logs each
  refusal as "no terminal to ask; denied", not as a person's answer. Every
  refused check shows in the report as "not run: not approved", and a run in
  which every step was refused exits with code 3.
- **Checks.** Port and service scans (nmap); a passive web scan (crawl plus
  OWASP ZAP) and an optional active scan; API access checks, Schemathesis and
  a ZAP API scan; known CVEs with nuclei, a product version check against NVD
  data, and a TLS check; WordPress, Drupal and Joomla checks; subdomain
  suggestions from certificate transparency logs; and AI checks with garak and
  promptfoo for LLM endpoints and mcp-scanner for MCP servers.
- **Reports.** A timestamped JSON report per run, with severities, OWASP and
  MITRE ATLAS tags and stable fingerprints, and an optional HTML version
  (`--html`, `--html-from`).
- **Commands.** `zhai-probe --init` writes a starter config, `--check` lists
  the outside tools found, `--dry-run` checks a config without scanning, and
  `--version` prints the version.
