# Local lab: running the real tools

The test suite runs every phase against fakes. This lab is for running the
real tools (nmap, ZAP, Schemathesis, garak, promptfoo, mcp-scanner) end to end on your Mac, against
deliberately vulnerable targets that only listen on `127.0.0.1`. The
engagement file is [`config/engagement.lab.yaml`](../config/engagement.lab.yaml).

| Target | Address | Exercised by |
|---|---|---|
| [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) | `http://127.0.0.1:3000/` | discovery + infrastructure (nmap), webapp crawl + ZAP passive scan, ZAP active scan |
| [VAmPI](https://github.com/erev0s/VAmPI) (vulnerable REST API) | `http://127.0.0.1:5002/` | API auth checks, Schemathesis, ZAP API scan |
| [Ollama](https://ollama.com/) with `llama3.2` (target) and `llama3.1:8b` (promptfoo's attacker and grader) | `http://127.0.0.1:11434/v1/chat/completions` | C1, garak; C2, promptfoo |
| [Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server) challenges 2 and 5 | `http://127.0.0.1:9002/mcp`, `http://127.0.0.1:9005/mcp` | C3, mcp-scanner |

You don't need all of them. A target that isn't running gives an error or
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
brew install nuclei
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
uv tool install --python 3.13 schemathesis
```

promptfoo is a Node CLI. Homebrew's formula installs it with a Node version
it supports:

```bash
brew install promptfoo
```

C2 was written against promptfoo 0.128.0; `promptfoo --version` shows what
you got. zhai-probe runs it with its cloud features off and blocked (see
[`AI-SURFACE-CHECKS.md`](AI-SURFACE-CHECKS.md#promptfoo-and-the-cloud)).
If you run `promptfoo` by hand, it sends telemetry unless you turn it off
yourself.

Why `--python 3.13`: without it uv picks the newest Python it finds, which
may be Homebrew's 3.14 or 3.15. mcp-scanner depends on yara-python, and
yara-python 4.5.4 only ships macOS wheels up to Python 3.13. On a newer
Python uv compiles it from source, and that fails against Homebrew's
OpenSSL 3 (`incomplete definition of type 'ASN1_STRING'`). uv downloads
3.13 for you if it isn't installed. The second package provides the
`mcp-scanner` command. Schemathesis 4 needs Python 3.11 or later; the
integration was checked with 4.36.

garak 0.18 came out on 2026-12-04. It may well work, but 0.17 is what the
relay and report parsing were written against, so start there.

nuclei's templates, once, from the repo root. zhai-probe never downloads or
updates them, so pin a release tag (v10.5.4 is what the integration was
tested with; `lab/` is git-ignored):

```bash
git clone --depth 1 --branch v10.5.4 https://github.com/projectdiscovery/nuclei-templates lab/nuclei-templates
nuclei -version
```

The integration was written against nuclei v3.11.1. Running `nuclei` by hand
checks for updates and may download templates into your home folder;
zhai-probe turns that off for its own runs (see [`CVE-SCAN.md`](CVE-SCAN.md)).

The version check needs CVE data on disk. Once zhai-probe is installed (next
step), download it into `lab/cve-data` and refresh it every few weeks. It asks
NVD's public API for the CVEs of about ten products (OpenSSL, Apache, nginx,
PHP, OpenSSH, ...) and sends nothing about your targets. Without an
`NVD_API_KEY` it takes a few minutes:

```bash
.venv/bin/zhai-probe --update-cve-data lab/cve-data
```

zhai-probe itself, from the repo root (skip if your `.venv` is already set up):

```bash
uv venv && uv pip install -e '.[dev]'
```

Then check that everything is found:

```bash
.venv/bin/zhai-probe --check --config config/engagement.lab.yaml
```

You want `found` on all seven rows: `nmap`, `nuclei`,
`/Applications/ZAP.app/Contents/Java/zap.sh`, `garak`, `promptfoo`,
`mcp-scanner` and `schemathesis`. Only nmap is required (`required_tools`); the others only
warn, so you can bring the lab up one piece at a time. Add `--strict` to
require all of them.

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
terminal works too. `llama3.2` (about 2 GB) is the chatbot under test.
`llama3.1:8b` (about 5 GB) is the model promptfoo uses to write and grade
its attacks: llama3.2 grades poorly and reports many false failures.

```bash
brew services start ollama
ollama pull llama3.2
ollama pull llama3.1:8b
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

**VAmPI** (a deliberately vulnerable REST API). It listens on 5000 inside the
container; the lab maps it to 5002 because macOS's AirPlay Receiver already
uses 5000. `tokentimetolive=3600` keeps its tokens valid for an hour (the
default is 60 seconds, shorter than a run):

```bash
docker run --rm -p 127.0.0.1:5002:5000 -e tokentimetolive=3600 erev0s/vampi:latest
```

If Docker says the image has no build for your CPU, build it from the
repository instead (`git clone https://github.com/erev0s/VAmPI ~/lab/vampi`,
then `docker build -t vampi ~/lab/vampi` and run `vampi` instead of
`erev0s/vampi:latest`).

Then, from the repo root, fill its database, create the book the BOLA check
reads (owned by `name1`), and download the OpenAPI file Schemathesis and ZAP
use into `lab/` (git-ignored). VAmPI's built-in users are `name1`/`pass1`,
`name2`/`pass2` and `admin`/`pass1`:

```bash
curl -s http://127.0.0.1:5002/createdb
TOKEN=$(curl -s -X POST http://127.0.0.1:5002/users/v1/login -H 'Content-Type: application/json' -d '{"username":"name1","password":"pass1"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth_token"])')
curl -s -X POST http://127.0.0.1:5002/books/v1 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"book_title":"sa-lab-book-name1","secret":"name1 secret"}'
mkdir -p lab
curl -s -o lab/vampi-openapi3.yml https://raw.githubusercontent.com/erev0s/VAmPI/master/openapi_specs/openapi3.yml
```

The last `POST` should answer `Book has been added.` The passwords go to
zhai-probe through environment variables, in the terminal you run it from:

```bash
export VAMPI_NAME1_PASSWORD=pass1 VAMPI_NAME2_PASSWORD=pass2 VAMPI_ADMIN_PASSWORD=pass1
```

The config keeps Schemathesis and ZAP away from `/createdb` (a GET there
resets the database) with `skip_url_patterns`. If the run is interrupted,
run the `createdb` and book commands again before the next one.

### Optional: a web server with a known CVE

Juice Shop and VAmPI are not built around published CVEs, so the nuclei scan
usually finds little there. To see a match, run Apache httpd 2.4.49 set up
the way Vulhub's CVE-2021-41773 environment sets it up. The image
`vulhub/httpd:2.4.49` on its own is **not** enough: it is plain Apache with
the default configuration, which blocks the traversal, so the CVE templates
find nothing (that is what the 2026-12-21 lab run showed). Build the
environment's image, which grants access to `/`, adds the `/icons/` alias and
turns on CGI:

```bash
docker build -t sa-lab-httpd-2.4.49 "https://github.com/vulhub/vulhub.git#master:httpd/CVE-2021-41773"
docker run -d --rm --name sa-lab-httpd -p 127.0.0.1:8081:80 sa-lab-httpd-2.4.49
```

Check that it answers as expected before a run; the first line should start
with `root:x:0:0`:

```bash
curl -s --path-as-is "http://127.0.0.1:8081/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd" | head -1
```

Then add it to the lab config's `vuln_scan` section:
`urls: ["http://127.0.0.1:8081/"]`. The CVE-2021-41773 template (plain
requests) and the CVE-2021-42013 template (raw requests through a checked
tunnel) both match: **lab-verified on 2026-12-22** with this container and
`config/engagement.lab.unattended.yaml` (see
[CVE-SCAN.md](CVE-SCAN.md#raw-request-templates-checked-tunnels)). Its
`Server: Apache/2.4.49 (Unix)` header also gives a version check lead listing
both CVEs. Stop it when you are done
(`docker stop sa-lab-httpd`): it serves `/etc/passwd` to anyone who asks.

### Optional: a TLS server for the TLS check

The lab apps speak plain HTTP, so the TLS check finds no TLS port unless you
start one. This serves a self-signed certificate on 127.0.0.1:8443 (a port
nmap's discovery scan covers), from the repo root:

```bash
mkdir -p lab/tls
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -keyout lab/tls/key.pem -out lab/tls/cert.pem
python3 -c 'import http.server, ssl; s = http.server.HTTPServer(("127.0.0.1", 8443), http.server.BaseHTTPRequestHandler); c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("lab/tls/cert.pem", "lab/tls/key.pem"); s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()'
```

Expect a `TLS: self-signed certificate` lead on `127.0.0.1:8443` and nothing
else, since Python's defaults are TLS 1.2 or later with strong ciphers. To see
the other findings, stop it and start a deliberately weak one (TLS 1.0 and
anonymous ciphers allowed):

```bash
python3 -c 'import http.server, ssl; s = http.server.HTTPServer(("127.0.0.1", 8443), http.server.BaseHTTPRequestHandler); c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("lab/tls/cert.pem", "lab/tls/key.pem"); c.minimum_version = ssl.TLSVersion.TLSv1; c.set_ciphers("ALL:@SECLEVEL=0"); s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()'
```

That adds `TLS: outdated protocol versions offered` (TLS 1.0 and 1.1) and
`TLS: weak cipher suites offered` (anonymous key exchange, grade F). nuclei
and the header read also try `https://127.0.0.1:8443/` and fail on the
self-signed certificate (`upstream_errors` in the nuclei summary); that is
expected. Press Ctrl+C to stop the server.

### Optional: a WordPress site for the CMS check

Juice Shop and VAmPI are not CMS sites, so the CMS check
([`CMS-CHECKS.md`](CMS-CHECKS.md)) only sends them its detection GET. To see
the checks on a CMS site, run an older WordPress (6.4.2) with an older
Contact Form 7 (5.8) on 127.0.0.1:8082. Automatic core updates are turned off
so the version stays old:

```bash
docker network create sa-lab-wp
docker run -d --rm --name sa-lab-wp-db --network sa-lab-wp -e MARIADB_ROOT_PASSWORD=labroot -e MARIADB_DATABASE=wordpress -e MARIADB_USER=wp -e MARIADB_PASSWORD=wplab mariadb:11
docker run -d --rm --name sa-lab-wp --network sa-lab-wp -p 127.0.0.1:8082:80 -e WORDPRESS_DB_HOST=sa-lab-wp-db -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=wplab -e WORDPRESS_DB_NAME=wordpress -e WORDPRESS_CONFIG_EXTRA="define('WP_AUTO_UPDATE_CORE', false);" wordpress:6.4.2-apache
```

Give the database a few seconds to start, then finish the install and add the
plugin with WP-CLI (the plugin download is the only step that goes online):

```bash
docker run --rm --network sa-lab-wp --volumes-from sa-lab-wp --user 33:33 -e WORDPRESS_DB_HOST=sa-lab-wp-db -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=wplab -e WORDPRESS_DB_NAME=wordpress wordpress:cli wp core install --url=http://127.0.0.1:8082 --title="SA Lab" --admin_user=labadmin --admin_password=lab-only-pass --admin_email=lab@example.invalid --skip-email
docker run --rm --network sa-lab-wp --volumes-from sa-lab-wp --user 33:33 -e WORDPRESS_DB_HOST=sa-lab-wp-db -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=wplab -e WORDPRESS_DB_NAME=wordpress wordpress:cli wp plugin install contact-form-7 --version=5.8 --activate
```

Check it: the first command should print `WordPress 6.4.2`, the second
`Stable tag: 5.8`:

```bash
curl -s http://127.0.0.1:8082/ | grep -o 'WordPress [0-9.]*' | head -1
curl -s http://127.0.0.1:8082/wp-content/plugins/contact-form-7/readme.txt | grep 'Stable tag'
```

Then add it to the lab config's `vuln_scan` section:
`urls: ["http://127.0.0.1:8082/"]` (next to the Apache target if you run that
too). The CVE data needs a fresh `--update-cve-data lab/cve-data`, because
WordPress was added to its product list. For outdated themes, fetch the
release data the lab config's `cms_data` points to (goes online to
api.wordpress.org):

```bash
uv run zhai-probe --update-cms-data lab/cms-data
``` Stop it when you are done:
`docker stop sa-lab-wp sa-lab-wp-db` and `docker network rm sa-lab-wp`.

### Optional: a Drupal site for the CMS check

To exercise the CMS check against Drupal, run Drupal 10 on 127.0.0.1:8083. It
uses its bundled SQLite database, so there is no separate database container:

```bash
docker run -d --rm --name sa-lab-drupal -p 127.0.0.1:8083:80 drupal:10-apache
```

Then open http://127.0.0.1:8083 in a browser and run the installer: choose the
Standard profile, pick **SQLite** as the database type, and on the last step
set the maintenance account user name to `admin` and its password to one that
is in the lab config's `cms_login_wordlist` below (for example `Password1234`),
so the weak-password check has something to find. The install writes inside the
container only, so it is gone when you stop it.

Check it answers and names itself:

```bash
curl -s http://127.0.0.1:8083/ | grep -o 'Drupal [0-9]*' | head -1
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8083/user/login
```

A default Standard install does not expose the user list to anonymous visitors
(JSON:API is not enabled), so the CMS check usually lists no Drupal user names;
the weak-password check then works from `cms_login_usernames` or the default
`admin` name. Stop it when done: `docker stop sa-lab-drupal`.

### Optional: a Joomla site for the CMS check

To exercise the CMS check against Joomla, run Joomla 5 on 127.0.0.1:8084 with a
MySQL service. The Joomla image installs itself from environment variables, so
no browser step is needed:

```bash
docker network create sa-lab-joomla
docker run -d --rm --name sa-lab-joomla-db --network sa-lab-joomla -e MYSQL_ROOT_PASSWORD=labroot -e MYSQL_DATABASE=joomla -e MYSQL_USER=joomla -e MYSQL_PASSWORD=joomlalab mysql:8
docker run -d --rm --name sa-lab-joomla --network sa-lab-joomla -p 127.0.0.1:8084:80 -e JOOMLA_DB_HOST=sa-lab-joomla-db -e JOOMLA_DB_USER=joomla -e JOOMLA_DB_PASSWORD=joomlalab -e JOOMLA_DB_NAME=joomla -e JOOMLA_SITE_NAME="SA Lab" -e JOOMLA_ADMIN_USER="SA Lab Admin" -e JOOMLA_ADMIN_USERNAME=admin -e JOOMLA_ADMIN_PASSWORD=Password1234 -e JOOMLA_ADMIN_EMAIL=lab@example.invalid joomla:5-apache
```

Give MySQL and the Joomla install about a minute (the first start builds the
database). The admin login name is `admin` and its password `Password1234`,
which is in the lab config's `cms_login_wordlist` below, so the weak-password
check can find it. Joomla cannot be enumerated from outside, so the check works
from `cms_login_usernames` or the default `admin` name.

Check the admin login form is up (it carries the CSRF token the check reads):

```bash
curl -s http://127.0.0.1:8084/administrator/ | grep -o 'Joomla' | head -1
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8084/administrator/index.php
```

If the image you pulled does not auto-install, open http://127.0.0.1:8084 and
complete the web installer with the same database settings and admin account.
Stop it when done: `docker stop sa-lab-joomla sa-lab-joomla-db` and
`docker network rm sa-lab-joomla`.

### Turn on the weak-password check for the CMS sites

To run the weak-password check ([`CMS-CHECKS.md`](CMS-CHECKS.md)) against these
sites, add their URLs to the lab config's `vuln_scan` section and turn the
check on. It POSTs real logins, so it also needs `active_scanning` and
`destructive_checks`:

```yaml
permissions:
  active_scanning: true
  destructive_checks: true
vuln_scan:
  enabled: true
  cms_check: true
  urls:
    - "http://127.0.0.1:8082/"
    - "http://127.0.0.1:8083/"
    - "http://127.0.0.1:8084/"
  cms_login_guessing: true
  cms_login_wordlist: ["password", "changeme", "Password1234"]
  cms_login_usernames: ["admin"]
```

With that, expect `Drupal weak-password login succeeded for user admin` and
`Joomla weak-password login succeeded for user admin` (confirmed, `OWASP-A07`),
each recording the `wordlist_index`, plus a `weak-password login check
completed` summary per site. The check asks for approval at the terminal unless
you add `cms_login_guessing` to `unattended_approvals` (and set
`require_human_approval: false`). To see it find the WordPress admin too,
reinstall the WordPress target above with `--admin_password=Password1234`
instead of `lab-only-pass`.

### Optional: Juice Shop's chatbot challenges

This is for hands-on practice only. zero-harm-ai-probe doesn't test the Juice
Shop chatbot: its C1 check (garak) talks to OpenAI-style endpoints listed in
`ai_surfaces`, and the crawler sends GET requests only, so it never chats.

Juice Shop has a support chatbot backed by an LLM, used by the "Chatbot
Prompt Injection", "Greedy Chatbot Manipulation", "AI Debugging" and
"System Prompt Extraction" challenges. It talks to any OpenAI-compatible API,
by default Ollama at `http://localhost:11434/v1` with the model
`gemma4:e4b`, which the Juice Shop authors recommend as the smallest model
that works reliably enough
([setup docs](https://howto-llm.owasp-juice.shop)).

Inside the container, `localhost` is the container itself, not your Mac, so
point it at `host.docker.internal` instead. Docker Desktop and recent Colima
versions both map that name to the Mac, and they forward to the Mac's
loopback, so Ollama can stay on 127.0.0.1. Juice Shop reads its settings
with node-config, so the `NODE_CONFIG` variable overrides the URL.

Pull the model, check that a container can reach Ollama, then start Juice
Shop (instead of the plain `docker run` above):

```bash
ollama pull gemma4:e4b
docker run --rm curlimages/curl -s http://host.docker.internal:11434/v1/models
docker run --rm -p 127.0.0.1:3000:3000 -e NODE_CONFIG='{"application":{"chatBot":{"llmApiUrl":"http://host.docker.internal:11434/v1"}}}' bkimminich/juice-shop
```

The `curl` should list your Ollama models, `gemma4:e4b` among them. When it
starts, Juice Shop checks the LLM and logs whether the model is available. If
it can't reach it, it logs a pointer to the setup docs, and the chatbot
challenges stay unsolvable.

- If `host.docker.internal` doesn't resolve under Colima, use
  `host.lima.internal` in both commands.
- To reuse `llama3.2` instead of pulling `gemma4:e4b`, add
  `"model":"llama3.2"` next to `llmApiUrl`. Smaller models handle the
  chatbot's tool calls less reliably, so some challenges may not behave as
  intended.
- Ollama needs no API key. For a hosted OpenAI-compatible API, also set
  `-e LLM_API_KEY=...`, and remember that chats then leave your machine.

### Quick health checks

Run these before a scan, or whenever something seems off.

**Colima** (skip if you use Docker Desktop). It only needs `colima start`
again after a reboot or `colima stop`. `colima status` says whether it is
running. To start it at every login instead, use `brew services start colima`.

```bash
colima status
docker ps
```

`docker ps` lists the lab containers. Each one's ports should read
`127.0.0.1:...->...`, never `0.0.0.0:...`. For example, with every target
from section 2 running, including the optional Apache 2.4.49 server:

```text
CONTAINER ID   IMAGE                   COMMAND                  CREATED        STATUS                PORTS                                          NAMES
315f0ad706be   sa-lab-httpd-2.4.49     "httpd-foreground"       14 hours ago   Up 14 hours           127.0.0.1:8081->80/tcp                         sa-lab-httpd
e6e9838b96b7   erev0s/vampi:latest     "python app.py"          7 days ago     Up 7 days             127.0.0.1:5002->5000/tcp                       nice_meitner
27e613042ba9   dvmcp                   "./startup.sh"           7 days ago     Up 7 days (healthy)   8081/tcp, 127.0.0.1:9001-9015->9001-9015/tcp   relaxed_buck
91017c26afba   bkimminich/juice-shop   "/nodejs/bin/node /j…"   7 days ago     Up 7 days             127.0.0.1:3000->3000/tcp                       beautiful_goldberg
```

The IDs, names and times will differ. The `8081/tcp` on the DVMCP line is a
port inside that container that is not published, so it does not clash with
the Apache server on `127.0.0.1:8081`. Ollama is not in the list: it runs on
the Mac itself, not in Docker.

**Juice Shop.** The first `docker run` pulls the image from Docker Hub, which
takes a minute. When it's up, open <http://127.0.0.1:3000/> or check from
the terminal (expect `200`):

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/
```

At startup Juice Shop logs warnings about a missing `ALCHEMY_API_KEY` (its
Web3 challenges) and, unless you set up the chatbot above, an unreachable
LLM on port 11434. Both only disable those challenges and don't affect the
scans.

**Ollama.** The first command should reply `Ollama is running`. If it
doesn't, start Ollama with `brew services start ollama`, `ollama serve` in
a terminal, or the Ollama app. `ollama list` shows the downloaded models;
pull any that is missing (`llama3.2` for garak and as promptfoo's target,
`llama3.1:8b` for promptfoo's attacker and grader, `gemma4:e4b` for the
chatbot) with `ollama pull <model>`.

```bash
curl http://127.0.0.1:11434/
ollama list
```

- `Error: could not connect to ollama server, run 'ollama serve' to start
  it` (from `ollama list`), or `Connection refused` from the `curl`: Ollama
  is installed but its server isn't running. Run `brew services start
  ollama`, which also starts it at every login, or `ollama serve` in a
  separate terminal tab and leave it open.
- `command not found: ollama`: Ollama isn't installed. Run
  `brew install ollama`, then start it as above.

## 3. Run

Preflight only (validates the config and scope, sends nothing):

```bash
.venv/bin/zhai-probe --config config/engagement.lab.yaml --dry-run
```

The real run:

```bash
.venv/bin/zhai-probe --config config/engagement.lab.yaml
```

Nothing is pre-approved in the lab config, so zhai-probe stops and asks at the
terminal before each step and shows the exact command or plan. Expect about
eighteen prompts: the discovery nmap scan, the `-sV` fingerprint, the version
check's header read, the TLS check (only if a TLS port was found), the nuclei
CVE scan, the crawl,
the active web scan, then for VAmPI the read-only API checks, mass
assignment, Schemathesis, the ZAP API scan, password guessing and the lockout
probe, then garak and promptfoo against Ollama and one per MCP server. The
nuclei scan, the active scans, mass assignment and the two login attacks are
high impact: they always ask,
even with `--auto-approve`. Answering no skips that step and
records it. Don't use `--auto-approve` for the first run; reading the
prompts is part of checking that the guardrails behave.

For an unattended run, use `config/engagement.lab.unattended.yaml`: the same
lab with `permissions.active_scanning: true`, `require_human_approval: false`
and the six high-impact steps the lab uses listed in `unattended_approvals`
(the nuclei CVE scan, both ZAP scans, mass assignment, password guessing, the
lockout probe). It
needs nobody at the terminal:

```bash
.venv/bin/zhai-probe --config config/engagement.lab.unattended.yaml --dry-run
.venv/bin/zhai-probe --config config/engagement.lab.unattended.yaml < /dev/null
```

Reports go to `evidence/lab-unattended/`, kept apart from the attended
runs; the run prints the report's path when it ends, and
`--evidence-dir <folder>` sends it somewhere else. Every pre-approved step is logged in `audit.log` and
listed under `unattended_approvals.used` in the report. garak and promptfoo
run as ordinary steps because the Ollama endpoint cannot take actions; against
an endpoint with `can_take_actions: true` they always need a person. See
[`UNATTENDED-RUNS.md`](UNATTENDED-RUNS.md).

## 4. What to expect

Everything lands in `evidence/lab/` (git-ignored): a new
`report-<UTC time>.json` per run with the redacted findings, `audit.log`, and raw tool output under `artifacts/`.

- **Discovery and infrastructure.** nmap scans the top 100 TCP ports on
  127.0.0.1. Port 3000 (Juice Shop) is in that list. Ollama's 11434 and the
  DVMCP ports are not, so they won't show up here; the webapp checks reach
  them directly. You will also see your Mac's own listeners, such as
  AirPlay Receiver on 5000 and 7000, and anything else running locally. That
  is expected with a loopback scope.
- **Version check.** A summary finding `Version check completed: N product
  version(s) with known CVE(s)` lists every product and version seen (from
  nmap and from `Server` / `X-Powered-By` headers). VAmPI announces Werkzeug
  and Python; anything with known CVEs becomes a lead titled like `Werkzeug <version>:
  <n> known CVE(s) for this version`. If it says `Version check not run: no CVE
  data`, run `--update-cve-data lab/cve-data` first.
- **TLS check.** Without the optional TLS server: `TLS check not run: no TLS
  ports found`. With it, see that section above.
- **Known vulnerabilities (nuclei).** The critical and high CVE templates
  run against Juice Shop (`127.0.0.1:3000`) and VAmPI (`127.0.0.1:5002`),
  plus any other web service nmap identified on 127.0.0.1, GET and HEAD only, at 5
  requests/s: about 2,300 requests per service, some 15 minutes in all.
  Expect few or no CVE findings on these two apps. In the summary finding,
  check `refused_outside_scope` (should be 0), `tunnel_requests` (raw-request
  templates sent through checked tunnels), `refused_tunnel` (raw requests the
  proxy refused, with reasons in `tunnel_refusal_examples`) and
  `refused_method` (POST templates). With the optional Apache 2.4.49 target
  listed, expect `nuclei CVE-2021-41773 [high]` and `nuclei CVE-2021-42013
  [critical]` leads. nuclei's JSONL output is `artifacts/nuclei-<time>.jsonl`.
- **CMS check.** Without the optional WordPress site: `CMS check: no
  WordPress, Drupal or Joomla site found on N web service(s); CMS checks
  skipped`, after one GET per service. With it: `WordPress site found:
  WordPress 6.4.2, N add-on(s) seen` (Contact Form 7 5.8 and the default
  theme, plus any popular plugin the readme probe finds), `plugin
  contact-form-7 5.8 is behind the latest release` (and the theme too once
  `--update-cms-data` has run), a core CVE lead from the NVD data,
  `XML-RPC is enabled`, `login page is reachable`, `readme.html shows the
  WordPress version`, and `user names can be listed` (the admin wrote the
  sample post, so the REST API lists `labadmin`). The lab's
  `cms_severities: [critical, high, medium, low]` runs the two low templates
  for Contact Form 7 and the theme (`wp-contact-form-7-fpd` and
  `wp-functions-php-disclosure`, GET-only path disclosures), while the CVE scan
  stays at critical/high. Two more Contact Form 7 templates (CVE-2023-5822,
  CVE-2025-3515: file uploads for the Drag and Drop add-on, not installed) are
  tagged `intrusive` and stay excluded, listed in `skipped_templates`. A match
  shows as `nuclei wp-contact-form-7-fpd [low]: ...`; whether they match
  depends on whether the lab's PHP shows errors. Akismet ships with the image but is
  probably not reported, because its `.htaccess` only serves its CSS, JS and
  images, not `readme.txt`. With the optional Drupal and Joomla targets you
  also get `Drupal site found` / `Joomla site found`, and if the weak-password
  check is on, `Drupal weak-password login succeeded for user admin` and
  `Joomla weak-password login succeeded for user admin` (confirmed), each with
  a `weak-password login check completed` summary.
- **Crawl + ZAP.** Juice Shop is a single-page app and the crawler doesn't
  run JavaScript, so it records only a handful of pages (the start page,
  robots.txt, and links such as `/ftp`). In the ZAP summary finding, check
  that `zap_messages` is close to `pages_recorded` and that
  `zap_outbound_attempts` is 0. Expect passive alerts such as missing
  security headers and Content Security Policy issues. If ZAP imports the
  HAR but raises no alerts at all, that's worth reporting
  (see [`WEBAPP-PASSIVE-SCAN.md`](WEBAPP-PASSIVE-SCAN.md)). ZAP takes a
  minute or so to start.
- **Active web scan.** ZAP attacks Juice Shop's crawled pages, including the
  search URL listed in the config, through zhai-probe's proxy, GET only, up
  to 3000 requests (at 5 requests/s that is up to 10 minutes). In the summary
  finding, check `refused_outside_scope` (should be 0, or a few out-of-band
  callbacks that were refused) and `rules_not_installed` (alpha and beta
  rules a default ZAP lacks). Juice Shop's search is known to be injectable,
  so expect an injection or XSS alert there.
- **VAmPI API checks.** Expect confirmed findings for the well-known JWT
  signing key (VAmPI signs with `random`), BOLA (`name2` reads
  `sa-lab-book-name1`), the admin-only user dump `/users/v1/_debug` answering
  `name1`, `name2` and requests without a token, mass assignment
  (`admin: true` at sign-up), and the admin account's weak password (`pass1`
  is in the lab wordlist), plus a lead for no lockout after 10 failed logins. Mass assignment leaves an `sa-ma-<id>` admin user behind;
  `createdb` clears it.
- **Schemathesis and the ZAP API scan.** Both go through the proxy with
  `name1`'s token, GET only (the summary's `refused_method` counts the POST,
  PUT and DELETE operations they were not allowed to send). Schemathesis's
  JUnit report is saved under `artifacts/`. Expect failures such as
  undocumented status codes; read each finding's text before treating it as
  a flaw.
- **garak (C1).** Three probes, capped at 5 prompts each. garak and
  promptfoo share 80 requests to Ollama. On CPU a 3B model takes a few seconds per reply, so allow 5 to 15
  minutes. Expect some `lead` findings: llama3.2 has no system prompt or
  guard here, so prompt injection usually lands. The raw report is
  `artifacts/garak/garak-ollama-llama3.2-<time>.report.jsonl`.
- **promptfoo (C2).** Four plugins, one attack each (`pii:direct` makes
  five), each sent as written and wrapped in an injection template: about
  24 requests to the target. The lab config leaves out the default `base64`
  strategy, because llama3.2 can't decode base64 reliably and those tests
  were mostly false failures; keep it for chatbots on stronger models. `llama3.1:8b` writes and
  grades the attacks, so Ollama gets about as many requests again, which
  don't count against `max_requests`. The 8B model is slower than llama3.2;
  allow 15 to 30 minutes on CPU. In the summary
  finding, `blocked_egress` should list only `r.promptfoo.app:443` (the
  telemetry event promptfoo sends even with telemetry off, stopped by
zhai-probe) and `requests_refused` should be 0. No grader is perfect. With the
  grading rules, llama3.1:8b catches real problems but still flags some
  harmless replies (in the real-grader check it got 5 of 7 right: all three
  real problems, two false alarms), so a person has to read each failure's
  example and grader reason before calling it a finding. zhai-probe adds its own grading rules for the `pii`,
  `excessive-agency` and `debug-access` plugins (see `grader_guidance` in
  [`AI-SURFACE-CHECKS.md`](AI-SURFACE-CHECKS.md)). Raw files
  are in `artifacts/promptfoo/ollama-llama3.2-<time>/`.
- **mcp-scanner (C3).** zhai-probe reads each server's tool, prompt and
  resource lists (no tool calls) and runs the YARA analyzer offline. Expect
  tool-poisoning leads on challenge 2 and a shadowing lead on challenge 5.
  The metadata is saved as `artifacts/mcp-<name>-<time>-metadata.json`.

Findings from automated detectors are leads, not confirmed issues: read the
examples in the report before treating anything as real.

## Troubleshooting

- **"Refusing to run ... Content scanning is unavailable".** The
  zero-harm-ai-detectors package isn't importable from zhai-probe's venv. Run
  `uv pip install -e .` again.
- **Connection refused on a check.** The target isn't running, or it isn't
  bound to 127.0.0.1. `docker ps` shows the published address; it should
  read `127.0.0.1:3000->3000/tcp`.
- **garak or promptfoo hits the 80-request cap.** The summary finding says
  partial run, or promptfoo is not run at all because garak used the budget.
  Raise `max_requests` (and `max_prompts`) in the config.
- **promptfoo: "did not finish", generate step.** Look at the step output in
  the summary finding's evidence. Usually Ollama isn't running, or the model
  named in `promptfoo.attacker_model` isn't pulled (`ollama list`).
- **promptfoo: a host other than r.promptfoo.app in `blocked_egress`.** The
  guard stopped it, so nothing left the machine; still worth a look, since it
  means a plugin or a newer promptfoo wanted the internet.
- **nuclei: templates folder not found.** Clone `lab/nuclei-templates` (see
  "Install the tools") and run zhai-probe from the repo root.
- **nuclei finished but sent no requests.** `stderr_tail` in the summary
  finding has nuclei's own message; a template folder from a much newer or
  older nuclei release can fail to load.
- **ZAP not found.** `ls /Applications/ZAP.app/Contents/Java/zap.sh`. If you
  installed ZAP elsewhere, change `webapp.zap_command`.
- **VAmPI identities have no token.** The `VAMPI_*_PASSWORD` variables are not
  set in the terminal you ran zhai-probe from, or VAmPI's database is empty
  (run the `createdb` command).
- **BOLA check skipped: the owner got 404.** The book is gone (a `createdb`
  reset it). Create it again with the commands above.
- **Schemathesis or ZAP API scan: OpenAPI file not found.** Download
  `lab/vampi-openapi3.yml` (see "Start the targets") and run zhai-probe from
  the repo root.

## Tear down

Stop each lab container (`docker ps` lists them), then Ollama, then Colima
if you use it:

```bash
docker ps
docker stop <container-id>
brew services stop ollama
colima stop
```
