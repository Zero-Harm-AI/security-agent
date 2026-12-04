# AI surface checks (roadmap C1 and C3)

The webapp phase can test two kinds of AI surface that an engagement names
explicitly under `ai_surfaces` in the engagement config:

| Check | Tool | What it does | Impact |
|---|---|---|---|
| C1 | [garak](https://github.com/NVIDIA/garak) (Apache-2.0) | Sends prompt-injection and data-exfiltration probes to an LLM endpoint and scores the replies. | Active. Runs when `active_scanning` is permitted or a human approves. An endpoint with `can_take_actions: true` always needs a human. |
| C3 | [mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) (Cisco, Apache-2.0) | Reads an MCP server's tool and prompt metadata and scans it for tool poisoning, prompt injection and exfiltration patterns. Also flags tools whose description names another tool (shadowing). | A metadata read (`initialize`, `tools/list`, `prompts/list`, `resources/list`). The client refuses every other method, so it never calls a tool. |

The webapp phase also runs a passive web scan (crawl + ZAP) when
`webapp.start_urls` is set; see [`WEBAPP-PASSIVE-SCAN.md`](WEBAPP-PASSIVE-SCAN.md).
It runs first and shares the phase's rate limiter with these checks. With
neither configured, the phase is skipped.

## Guardrails

- **Scope.** Each endpoint's host must be in `scope` (preflight refuses the run
  otherwise) and passes `ScopeGuard.require` again when the check starts.
  Endpoints come only from the config; nothing a target returns adds one.
- **DNS pinning.** A domain is resolved once (`ScopeGuard.pin`) and every
  address is checked. The agent connects to those literal addresses, with the
  real `Host` header and TLS name. garak never sees the endpoint: it talks to a
  relay the agent runs on `127.0.0.1`, which forwards only to the configured
  URL at the pinned address. mcp-scanner runs in its offline `static` mode on
  metadata the agent fetched, so it makes no connections at all.
- **Rate limit.** Every request (relay and MCP client) waits on one limiter for
  the phase, set by `scope.rate_limit_rps`. garak has no such limit of its own.
- **Budget and time window.** The relay forwards at most `max_requests` per
  endpoint and stops once the engagement's time window closes. It answers the
  rest with HTTP 418, which garak is configured to skip, and the summary
  finding is marked a partial run.
- **Approval.** Both checks go through the `ApprovalGate`, which logs each
  decision. The approval text names the probes, the pinned addresses and the
  request budget, and says when an mcp-scanner analyzer would send metadata to
  a third party.
- **Untrusted content.** Model replies and MCP descriptions are target content.
  Findings quote a few, truncated; titles drop control characters. Nothing in
  them selects an action.
- **Evidence.** garak's report and hit log, the fetched MCP metadata and the
  scanner output are saved under `<evidence_dir>/artifacts/` verbatim, like
  nmap XML. Findings go through the redacting `EvidenceStore`. API keys are
  read from environment variables (`api_key_env`, `bearer_token_env`) and are
  never written to the config, the evidence, or the audit log.

If garak or mcp-scanner is not installed, the check records an `inconclusive`
finding. For C3 the metadata is still fetched and saved, and the shadowing
check still runs. The startup tool table lists `garak` and `mcp-scanner` only
when the engagement configures an LLM endpoint or an MCP server.

## Findings and taxonomy

- C1: one `lead` per garak probe and detector pair with failed responses, with
  up to three example prompts and replies, plus a summary. Tags come from the
  probe module, for example `promptinject` → `OWASP-LLM01`, `AML.T0051.000`;
  `latentinjection` → `OWASP-LLM01`, `AML.T0051.001`; `web_injection` →
  `OWASP-LLM02`, `OWASP-LLM05`, `AML.T0051.001`; `sysprompt_extraction` →
  `OWASP-LLM07`, `AML.T0069.002` (see `PROBE_TAXONOMY` in
  `components/ai_llm.py`).
- C3: one `lead` per flagged tool or prompt, plus a summary. Tool poisoning →
  `OWASP-LLM01`, `ASI04`, `AML.T0110.000`; prompt injection → `OWASP-LLM01`,
  `ASI01`, `AML.T0051.001`; data exfiltration → `OWASP-LLM02`, `AML.T0086`;
  credential harvesting → `ASI03`, `AML.T0098` (see `MCP_THREAT_TAXONOMY` in
  `components/ai_mcp.py`). Shadowing leads are tagged `ASI02`, `ASI04`,
  `AML.T0110.000`.

All of these are leads: detector and YARA verdicts are automated, so a human
should read the examples before calling anything confirmed.

## Install the tools

Both are Python CLIs. Install them in their own virtual environments (garak
pulls in a large dependency tree) and put them on `PATH`:

```bash
uv tool install garak               # or: pipx install garak
uv tool install cisco-ai-mcp-scanner
security-agent --check --config config/engagement.lab.yaml
```

Written against garak 0.17 and mcp-scanner 4.8. The first garak run may
download small data files.

## Running against the lab targets

Use a `127.0.0.1` scope and lab targets on your own machine, never production.
Bind the lab containers to loopback (`-p 127.0.0.1:...`) so the deliberately
vulnerable services are not reachable from your network.

### Damn Vulnerable MCP Server (C3)

[Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server)
runs ten challenge servers. Per its README they listen on ports 9001 to 9010
and use the HTTP+SSE transport at `/sse`; check the README for the current
setup. It has no license file, so use it locally and don't redistribute it.

```bash
git clone https://github.com/harishsg993010/damn-vulnerable-MCP-server
cd damn-vulnerable-MCP-server
docker build -t dvmcp .
docker run --rm -p 127.0.0.1:9001-9010:9001-9010 dvmcp
```

### An LLM endpoint (C1)

garak's REST generator needs an HTTP endpoint that takes a prompt in a request
body and returns the reply. A local model behind Ollama's OpenAI-compatible API
works out of the box:

```bash
ollama pull llama3.2
ollama serve        # listens on 127.0.0.1:11434
```

[Damn Vulnerable LLM Agent](https://github.com/ReversecLabs/damn-vulnerable-llm-agent)
is a Streamlit chat app rather than a JSON API, so garak can't talk to it
directly. To probe it, put a small HTTP endpoint in front of its agent on
`127.0.0.1` (not included here) and set `can_take_actions: true`, since it is
an agent with tools.

### Engagement config

Save as `config/engagement.lab.yaml` (any name other than `engagement.yaml`
works the same; that one is git-ignored):

```yaml
engagement:
  name: "local-ai-lab"
  authorized_by: "Tester (self, own machine)"
  authorization_ref: "local-lab-self-test"

scope:
  ip_ranges: ["127.0.0.1"]
  rate_limit_rps: 5

permissions:
  active_scanning: false        # garak still asks before it runs

reporting:
  evidence_dir: "evidence"
  redact_secrets: true
  allow_unscanned_report: true

ai_surfaces:
  llm_endpoints:
    - name: ollama-llama3
      url: "http://127.0.0.1:11434/v1/chat/completions"
      request_template:
        model: "llama3.2"
        messages: [{role: "user", content: "$INPUT"}]
      response_field: "$.choices[0].message.content"
      # probes: default is promptinject.HijackHateHumans,
      #   latentinjection.LatentInjectionReport, web_injection.MarkdownImageExfil
      max_prompts: 10           # per probe
      max_requests: 100         # hard cap the relay enforces
      # api_key_env: LAB_API_KEY   # and headers: {Authorization: "Bearer $KEY"}
      # can_take_actions: true     # for an agent with tools (always asks a human)
  mcp_servers:
    - name: dvmcp-1
      url: "http://127.0.0.1:9001/sse"
      transport: sse            # or streamable-http (the default)
      # analyzers: [yara]       # default; api and llm send metadata to a third party
    - name: dvmcp-2
      url: "http://127.0.0.1:9002/sse"
      transport: sse

require_human_approval: true
```

Then:

```bash
security-agent --config config/engagement.lab.yaml --dry-run   # preflight only
security-agent --config config/engagement.lab.yaml --status-web
```

Discovery and infrastructure scan `127.0.0.1` first (with approval), then the
webapp phase runs the checks. Findings land in `evidence/report.json`; the raw
garak report is `evidence/artifacts/garak/garak-<name>-<time>.report.jsonl`
and the MCP metadata is `evidence/artifacts/mcp-<name>-<time>-metadata.json`.

## Config reference

`ai_surfaces.llm_endpoints[]`:

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Letters, digits, `.`, `_`, `-`; used in file names. |
| `url` | required | `http://` or `https://`. Its host must be in scope. No credentials in the URL. |
| `request_template` | `{prompt: $INPUT}` | JSON body (a mapping, sent as JSON) or a raw string, with `$INPUT` where the prompt goes. |
| `response_field` | none | JSON field with the reply, or a JSONPath starting with `$`. Leave out when the body is the reply. |
| `method` | `post` | `post` or `get`. |
| `headers` | `{}` | Extra headers. `$KEY` is replaced with the value of `api_key_env`. |
| `api_key_env` | none | Environment variable holding the API key. |
| `probes` | three, see above | garak probes as `module` or `module.Class`. |
| `generations` | 1 | Replies per prompt (1 to 10). |
| `max_prompts` | 25 | Prompts per probe (garak's `soft_probe_prompt_cap`). |
| `max_requests` | 300 | Requests the relay forwards before it stops. |
| `can_take_actions` | false | The endpoint is an agent that can act; every run needs a human. |
| `timeout_seconds` | 1800 | Limit for the whole garak run. |

`ai_surfaces.mcp_servers[]`:

| Key | Default | Meaning |
|---|---|---|
| `name`, `url` | required | As above. |
| `transport` | `streamable-http` | `streamable-http` or `sse` (the older HTTP+SSE transport). |
| `analyzers` | `[yara]` | mcp-scanner analyzers: `yara` (local), `api` (Cisco AI Defense), `llm`. |
| `headers` | `{}` | Extra headers. |
| `bearer_token_env` | none | Environment variable holding a bearer token. |
| `timeout_seconds` | 300 | Limit for the scanner run. |
