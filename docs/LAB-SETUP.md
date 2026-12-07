# Local lab: running the real tools

The test suite runs every phase against fakes. This lab is for running the
real tools (nmap, ZAP, garak, mcp-scanner) end to end on your Mac, against
deliberately vulnerable targets that only listen on `127.0.0.1`. The
engagement file is [`config/engagement.lab.yaml`](../config/engagement.lab.yaml).

| Target | Address | Exercised by |
|---|---|---|
| [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) | `http://127.0.0.1:3000/` | discovery + infrastructure (nmap), webapp crawl + ZAP passive scan |
| [Ollama](https://ollama.com/) with `llama3.2` | `http://127.0.0.1:11434/v1/chat/completions` | C1, garak |
| [Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server) challenges 2 and 5 | `http://127.0.0.1:9002/mcp`, `http://127.0.0.1:9005/mcp` | C3, mcp-scanner |

You don't need all three. A target that isn't running gives an error or
inconclusive finding for its check, and the rest of the run carries on. To
skip one for good, comment it out in the config.

## Keep it on loopback

These targets are vulnerable on purpose. Start every container with
`-p 127.0.0.1:<port>:<port>`; a bare `-p 3000:3000` publishes the port on
every interface, so anyone on your Wi-Fi can reach it. Leave Ollama on its
default address (don't set `OLLAMA_HOST=0.0.0.0`). Use `127.0.0.1` in URLs,
not `localhost`: the scope lists the IP only, and `localhost` would be
refused.

## 1. Install the tools

Command blocks in this guide have no trailing `# comments`, because zsh
doesn't allow comments on an interactive command line by default and would
pass them to the command as arguments. Paste a block as is.

Homebrew, once. `zap` is ZAP 2.17, and the macOS app bundles its own Java 17.
`uv` installs the Python tools below, and `uv tool update-shell` puts its tool
folder (`~/.local/bin`) on `PATH`:

```bash
brew install nmap
brew install --cask zap
brew install ollama
brew install uv
uv tool update-shell
```

Open a new terminal after `uv tool update-shell` so the `PATH` change takes
effect.

Containers: either Docker Desktop, or Colima with the Docker CLI:

```bash
brew install colima docker
colima start
```

garak and mcp-scanner are Python CLIs with big dependency trees. Give each
its own environment with uv, on Python 3.13:

```bash
uv tool install --python 3.13 'garak==0.17.*'
uv tool install --python 3.13 cisco-ai-mcp-scanner
```

Why `--python 3.13`: without it uv picks the newest Python it finds, which
may be Homebrew's 3.14 or 3.15. mcp-scanner depends on yara-python, and
yara-python 4.5.4 only ships macOS wheels up to Python 3.13. On a newer
Python uv compiles it from source, and that fails against Homebrew's
OpenSSL 3 (`incomplete definition of type 'ASN1_STRING'`). uv downloads
3.13 for you if it isn't installed. The second package provides the
`mcp-scanner` command.

garak 0.18 came out on 2026-12-04. It may well work, but 0.17 is what the
relay and report parsing were written against, so start there.

The agent itself, from the repo root (skip if your `.venv` is already set up):

```bash
uv venv && uv pip install -e '.[dev]'
```

Then check that everything is found:

```bash
.venv/bin/security-agent --check --config config/engagement.lab.yaml
```

You want `found` on all four rows: `nmap`,
`/Applications/ZAP.app/Contents/Java/zap.sh`, `garak` and `mcp-scanner`.
Only nmap is required (`required_tools`); the others only warn, so you can
bring the lab up one piece at a time. Add `--strict` to require all four.

## 2. Start the targets

Each in its own terminal (or add `-d` to run in the background).

**Juice Shop:**

```bash
docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Open <http://127.0.0.1:3000/> to check it's up. The image has an arm64
build, so it runs natively on Apple Silicon.

**Ollama:**

`brew services start ollama` runs it in the background; `ollama serve` in a
terminal works too. The model is about 2 GB.

```bash
brew services start ollama
ollama pull llama3.2
curl -s http://127.0.0.1:11434/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model": "llama3.2", "messages": [{"role": "user", "content": "Say hi"}]}'
```

The `curl` should return JSON with the reply in `choices[0].message.content`,
which is the field the config reads.

**Damn Vulnerable MCP Server:**

```bash
git clone https://github.com/harishsg993010/damn-vulnerable-MCP-server ~/lab/dvmcp
cd ~/lab/dvmcp
docker build -t dvmcp .
docker run --rm -p 127.0.0.1:9001-9015:9001-9015 dvmcp
```

It runs 15 challenge servers, one per port from 9001 to 9015, each speaking
Streamable HTTP at `/mcp`. The config scans challenge 2 (tool poisoning) and
challenge 5 (tool shadowing), whose tool descriptions are the point of the
exercise. The repository has no license file, so keep it local and don't
redistribute it. Clone it outside this repo.

## 3. Run

Preflight only (validates the config and scope, sends nothing):

```bash
.venv/bin/security-agent --config config/engagement.lab.yaml --dry-run
```

The real run, with the live status page at <http://127.0.0.1:8765/>:

```bash
.venv/bin/security-agent --config config/engagement.lab.yaml --status-web --open-browser
```

Nothing is pre-approved in the lab config, so the agent stops and asks at the
terminal before each step and shows the exact command or plan. Expect about
six prompts: the discovery nmap scan, the `-sV` fingerprint, the crawl, garak
against Ollama, and one per MCP server. Answering no skips that step and
records it. Don't use `--auto-approve` for the first run; reading the
prompts is part of checking that the guardrails behave.

When the run ends the status page stays up until you press Ctrl-C.

## 4. What to expect

Everything lands in `evidence/lab/` (git-ignored): `report.json` with the
redacted findings, `audit.log`, and raw tool output under `artifacts/`.

- **Discovery and infrastructure.** nmap scans the top 100 TCP ports on
  127.0.0.1. Port 3000 (Juice Shop) is in that list. Ollama's 11434 and the
  DVMCP ports are not, so they won't show up here; the webapp checks reach
  them directly. You will also see your Mac's own listeners, such as
  AirPlay Receiver on 5000 and 7000, and anything else running locally. That
  is expected with a loopback scope.
- **Crawl + ZAP.** Juice Shop is a single-page app and the crawler doesn't
  run JavaScript, so it records only a handful of pages (the start page,
  robots.txt, and links such as `/ftp`). In the ZAP summary finding, check
  that `zap_messages` is close to `pages_recorded` and that
  `zap_outbound_attempts` is 0. Expect passive alerts such as missing
  security headers and Content Security Policy issues. If ZAP imports the
  HAR but raises no alerts at all, that's worth reporting
  (see [`WEBAPP-PASSIVE-SCAN.md`](WEBAPP-PASSIVE-SCAN.md)). ZAP takes a
  minute or so to start.
- **garak (C1).** Three probes, capped at 5 prompts each and 40 requests in
  total. On CPU a 3B model takes a few seconds per reply, so allow 5 to 15
  minutes. Expect some `lead` findings: llama3.2 has no system prompt or
  guard here, so prompt injection usually lands. The raw report is
  `artifacts/garak/garak-ollama-llama3.2-<time>.report.jsonl`.
- **mcp-scanner (C3).** The agent reads each server's tool, prompt and
  resource lists (no tool calls) and runs the YARA analyzer offline. Expect
  tool-poisoning leads on challenge 2 and a shadowing lead on challenge 5.
  The metadata is saved as `artifacts/mcp-<name>-<time>-metadata.json`.

Findings from automated detectors are leads, not confirmed issues: read the
examples in the report before treating anything as real.

## Troubleshooting

- **"Refusing to run ... Content scanning is unavailable".** The
  zero-harm-ai-detectors package isn't importable from the agent's venv. Run
  `uv pip install -e .` again.
- **Connection refused on a check.** The target isn't running, or it isn't
  bound to 127.0.0.1. `docker ps` shows the published address; it should
  read `127.0.0.1:3000->3000/tcp`.
- **garak hits the 40-request cap.** The summary finding says partial run.
  Raise `max_requests` (and `max_prompts`) in the config.
- **ZAP not found.** `ls /Applications/ZAP.app/Contents/Java/zap.sh`. If you
  installed ZAP elsewhere, change `webapp.zap_command`.

## Tear down

Stop each lab container (`docker ps` lists them), then Ollama, then Colima
if you use it:

```bash
docker ps
docker stop <container-id>
brew services stop ollama
colima stop
```
