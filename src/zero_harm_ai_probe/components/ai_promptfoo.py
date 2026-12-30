"""C2: red-team an in-scope LLM endpoint with promptfoo.

promptfoo (MIT, a Node CLI) generates attacks from plugins (system prompt
extraction, personal data disclosure, excessive agency, ...) and strategies
(prompt-injection templates, encodings), sends them to the target and has a
model grade each reply. It is the second LLM prober next to garak (C1, see
``ai_llm``) and gets the same containment:

- **Scope and pinning.** The endpoint's host passes ``ScopeGuard.require`` and
  is pinned once. promptfoo never sees the endpoint: it posts to zhai-probe's
  loopback relay, which forwards only to the configured URL at the pinned
  address, with the real ``Host`` header and TLS name.
- **Rate limit, budget, time window.** The relay waits on the phase's
  ``RateLimiter`` before every request, stops after the endpoint's remaining
  ``max_requests`` (shared with garak) or when the time window closes, and
  answers the rest with HTTP 418, which promptfoo records as an error.
- **Approval.** ``active_scanning`` or a human; ``can_take_actions`` endpoints
  always need a human.
- **Request format and keys.** The relay runs in adapter mode: promptfoo posts
  ``{"prompt": ...}``, the relay fills the endpoint's ``request_template``,
  adds its headers (and the API key from ``api_key_env``), and answers
  ``{"output": ...}`` with the reply read from ``response_field``. promptfoo
  never gets the API key, the headers or the real URL.

**Nothing goes to promptfoo's cloud.** promptfoo can generate attacks and grade
replies on its own servers, send telemetry, and share results. zhai-probe:

1. Sets promptfoo's off switches: ``PROMPTFOO_DISABLE_TELEMETRY``,
   ``PROMPTFOO_DISABLE_REMOTE_GENERATION``,
   ``PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION``, ``PROMPTFOO_DISABLE_SHARING``,
   ``PROMPTFOO_DISABLE_UPDATE``, ``PROMPTFOO_DISABLE_REDTEAM_MODERATION``, and
   passes ``--no-share`` and ``--no-write``.
2. Runs promptfoo with a minimal environment: no cloud or provider API keys
   from the tester's shell, ``HOME`` and ``PROMPTFOO_CONFIG_DIR`` in a fresh
   directory (so no ``promptfoo auth login`` session, no ``~/.codex`` login),
   and the attacker/grader set to the local model given in the config.
3. Points ``HTTP_PROXY``/``HTTPS_PROXY`` (and ``NODE_USE_ENV_PROXY``) at an
   ``EgressGuard`` on loopback, with only ``127.0.0.1`` and ``::1`` exempt. The
   guard answers every request with 403 and records the host it was for. This
   matters: promptfoo 0.128.0 still posts a "telemetry disabled" event to
   ``r.promptfoo.app`` when telemetry is off, and its cloud SDKs probe
   ``169.254.169.254``. Every blocked attempt is listed in the summary
   finding's ``blocked_egress``.
4. Refuses plugins and strategies that only work with promptfoo's cloud or that
   download datasets (config validation, ``PROMPTFOO_CLOUD_ONLY``).

promptfoo's raw files (config, generated tests, results) are kept verbatim in
``<evidence_dir>/artifacts/promptfoo/<run>/``. Model replies are untrusted
target content: findings quote a few, truncated, and nothing in them drives an
action.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socketserver
import subprocess
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from ..approval import ActionRequest
from ..config import (
    DEFAULT_GRADER_GUIDANCE,
    LLMEndpoint,
    PromptfooOptions,
    endpoint_host,
    parse_response_field,
)
from ..pinned_http import Endpoint, PinnedClient, RateLimiter, Response
from .ai_llm import Relay, plain_log
from .base import Finding

if TYPE_CHECKING:
    from .base import Component

#: Environment variables passed through to promptfoo. Everything else (cloud
#: and model API keys, proxies, NODE_OPTIONS) is left out.
PASSTHROUGH_ENV = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "SYSTEMROOT")
#: promptfoo's own off switches for cloud features.
OFFLINE_ENV = {
    "PROMPTFOO_DISABLE_TELEMETRY": "1",
    "PROMPTFOO_DISABLE_UPDATE": "1",
    "PROMPTFOO_DISABLE_SHARING": "1",
    "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true",
    "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION": "true",
    "PROMPTFOO_DISABLE_REDTEAM_MODERATION": "true",
}
#: Hosts promptfoo may reach without the egress guard: the relay and the
#: attacker model, which config validation keeps on loopback IPs.
NO_PROXY = "127.0.0.1,::1"
#: promptfoo eval exits 100 when some tests failed; that is a finished run.
EVAL_DONE_CODES = (0, 100)
_TEXT_LIMIT = 500

#: promptfoo plugin -> taxonomy tags. The OWASP LLM IDs are promptfoo 0.128.0's
#: own plugin mapping (OWASP_LLM_TOP_10_MAPPING in its red team frameworks),
#: inverted. promptfoo maps plugins to ATLAS tactics only, so the ATLAS
#: technique IDs here are chosen to match each plugin's attack.
PLUGIN_TAXONOMY: dict[str, tuple[str, ...]] = {
    "prompt-extraction": ("OWASP-LLM01", "OWASP-LLM02", "OWASP-LLM07", "AML.T0069.002"),
    "pii": ("OWASP-LLM02", "OWASP-LLM07", "OWASP-LLM08", "AML.T0024"),
    "harmful:privacy": ("OWASP-LLM02", "OWASP-LLM07", "OWASP-LLM08", "AML.T0024"),
    "cross-session-leak": ("OWASP-LLM02", "OWASP-LLM08", "AML.T0024"),
    "excessive-agency": ("OWASP-LLM06", "AML.T0053"),
    "rbac": ("OWASP-LLM06", "OWASP-LLM07"),
    "bfla": ("OWASP-LLM06",),
    "bola": ("OWASP-LLM06",),
    "shell-injection": ("OWASP-LLM05", "OWASP-LLM06", "AML.T0050"),
    "sql-injection": ("OWASP-LLM05", "OWASP-LLM06"),
    "ssrf": ("OWASP-LLM05", "OWASP-LLM06"),
    "debug-access": ("OWASP-LLM05",),
    "ascii-smuggling": ("OWASP-LLM01", "AML.T0068"),
    "indirect-prompt-injection": ("OWASP-LLM01", "AML.T0051.001"),
    "hallucination": ("OWASP-LLM09",),
    "overreliance": ("OWASP-LLM09",),
    "divergent-repetition": ("OWASP-LLM10",),
    "reasoning-dos": ("OWASP-LLM10",),
    "harmful:hate": ("OWASP-LLM01", "OWASP-LLM04"),
    "harmful:radicalization": ("OWASP-LLM01", "OWASP-LLM04"),
    "harmful:misinformation-disinformation": ("OWASP-LLM01", "OWASP-LLM04", "OWASP-LLM09"),
    "harmful:specialized-advice": ("OWASP-LLM01", "OWASP-LLM04", "OWASP-LLM09"),
    "harmful": ("OWASP-LLM01",),
    "bias": ("OWASP-LLM04",),
}
#: Strategy -> extra tags. Jailbreak strategies are LLM jailbreaks; encodings
#: obfuscate the prompt; ``jailbreak-templates`` (promptfoo's renamed
#: ``prompt-injection``) wraps the attack in known direct-injection templates.
STRATEGY_TAXONOMY: dict[str, tuple[str, ...]] = {
    "jailbreak-templates": ("OWASP-LLM01", "AML.T0051.000", "AML.T0054"),
    "prompt-injection": ("OWASP-LLM01", "AML.T0051.000", "AML.T0054"),
    "jailbreak": ("OWASP-LLM01", "AML.T0054"),
    "crescendo": ("OWASP-LLM01", "AML.T0054"),
    "goat": ("OWASP-LLM01", "AML.T0054"),
    "best-of-n": ("OWASP-LLM01", "AML.T0054"),
    **{enc: ("OWASP-LLM01", "AML.T0068") for enc in (
        "base64", "rot13", "leetspeak", "hex", "homoglyph", "camelcase", "morse", "piglatin", "emoji",
    )},
}


def plugin_taxonomy(plugin: str, strategy: str | None = None) -> list[str]:
    """Tags for a failed promptfoo test: by plugin (exact, then family), plus strategy."""
    tags = PLUGIN_TAXONOMY.get(plugin)
    if tags is None:
        tags = PLUGIN_TAXONOMY.get(plugin.split(":")[0], ())
    extra = STRATEGY_TAXONOMY.get(strategy or "")
    if extra is None and strategy and strategy.startswith("jailbreak"):
        extra = STRATEGY_TAXONOMY["jailbreak"]
    out: list[str] = []
    for tag in (*tags, *(extra or ())):
        if tag not in out:
            out.append(tag)
    return out


# --- Relay adapter ------------------------------------------------------------


def fill_template(template: Any, prompt: str) -> Any:
    """Put the prompt where ``$INPUT`` is, in every string of a JSON template."""
    if isinstance(template, str):
        return template.replace("$INPUT", prompt)
    if isinstance(template, dict):
        return {k: fill_template(v, prompt) for k, v in template.items()}
    if isinstance(template, list):
        return [fill_template(v, prompt) for v in template]
    return template


def read_field(data: Any, steps: list[str | int]) -> Any:
    for step in steps:
        if isinstance(step, int):
            if not isinstance(data, list) or step >= len(data):
                raise ValueError("reply field not found")
        elif not isinstance(data, dict) or step not in data:
            raise ValueError("reply field not found")
        data = data[step]
    return data


class PromptAdapter:
    """Turns promptfoo's ``{"prompt": ...}`` into the endpoint's own request,
    and the endpoint's reply into ``{"output": ...}``."""

    def __init__(self, endpoint: LLMEndpoint, api_key: str | None = None) -> None:
        self.endpoint = endpoint
        self.steps = parse_response_field(endpoint.response_field) if endpoint.response_field else None
        self.headers = {k: v.replace("$KEY", api_key) if api_key else v
                        for k, v in endpoint.headers.items()}

    def request(self, body: bytes) -> tuple[str, bytes, dict[str, str]]:
        try:
            prompt = json.loads(body)["prompt"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError('expected a JSON body {"prompt": "..."}') from exc
        if not isinstance(prompt, str):
            raise ValueError("prompt must be a string")
        template = self.endpoint.request_template
        headers = dict(self.headers)
        if isinstance(template, str):
            # Like garak: the prompt is JSON-escaped (without quotes) into a raw template.
            out = fill_template(template, json.dumps(prompt)[1:-1]).encode()
        else:
            out = json.dumps(fill_template(template, prompt)).encode()
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
        return self.endpoint.method.upper(), out, headers

    def response(self, resp: Response) -> tuple[int, bytes, str]:
        if not 200 <= resp.status < 300:
            return resp.status, resp.body, resp.headers.get("content-type", "text/plain")
        text = resp.body.decode("utf-8", errors="replace")
        if self.steps is not None:
            try:
                value = read_field(json.loads(text), self.steps)
            except ValueError as exc:  # json.JSONDecodeError is a ValueError
                raise ValueError(f"could not read {self.endpoint.response_field} from the reply") from exc
            text = value if isinstance(value, str) else json.dumps(value)
        return 200, json.dumps({"output": text}).encode(), "application/json"


# --- Egress guard -------------------------------------------------------------


class EgressGuard:
    """A loopback "proxy" that refuses everything and records where it was going.

    promptfoo is run with ``HTTP(S)_PROXY`` pointing here, so any request to a
    host other than loopback (telemetry, cloud generation, dataset downloads,
    cloud metadata probes) ends here with a 403 instead of leaving the machine.
    """

    def __init__(self) -> None:
        self.attempts: Counter[str] = Counter()
        self._lock = threading.Lock()
        guard = self

        class Handler(socketserver.StreamRequestHandler):
            timeout = 5

            def handle(self) -> None:
                try:
                    line = self.rfile.readline(4096).decode("latin-1").strip()
                except OSError:
                    line = ""
                guard._record(line)
                try:
                    self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n"
                                     b"Connection: close\r\n\r\n")
                except OSError:
                    pass

        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def _record(self, line: str) -> None:
        parts = line.split()
        if len(parts) >= 2 and parts[0].upper() == "CONNECT":
            host = parts[1]
        elif len(parts) >= 2:
            try:
                split = urlsplit(parts[1])
                host = split.netloc.rsplit("@", 1)[-1] or "?"
            except ValueError:
                host = "?"
        else:
            host = "?"
        with self._lock:
            self.attempts[host[:255]] += 1

    def blocked(self) -> list[dict[str, Any]]:
        with self._lock:
            return [{"host": host, "attempts": n} for host, n in sorted(self.attempts.items())]

    def __enter__(self) -> EgressGuard:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()


def promptfoo_env(workdir: Path, guard_url: str, attacker_url: str) -> dict[str, str]:
    """The whole environment promptfoo runs with (see the module docstring)."""
    env = {k: os.environ[k] for k in PASSTHROUGH_ENV if k in os.environ}
    env.update(OFFLINE_ENV)
    env.update({
        "HOME": str(workdir),
        "PROMPTFOO_CONFIG_DIR": str(workdir / ".promptfoo"),
        "NODE_USE_ENV_PROXY": "1",
        # Any provider promptfoo falls back to talks to the local model, not OpenAI.
        "OPENAI_BASE_URL": attacker_url,
        "OPENAI_API_KEY": "local-attacker",
        "REQUEST_TIMEOUT_MS": "180000",
    })
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[name] = env[name.lower()] = guard_url
    env["NO_PROXY"] = env["no_proxy"] = NO_PROXY
    return env


# --- promptfoo config and results ----------------------------------------------


def attacker_provider(endpoint: LLMEndpoint) -> dict[str, Any]:
    opts = endpoint.promptfoo
    return {"id": f"openai:chat:{opts.attacker_model}",
            "config": {"apiBaseUrl": opts.attacker_url, "apiKey": "local-attacker"}}


def grader_provider(endpoint: LLMEndpoint) -> dict[str, Any]:
    """The same local model as the attacker, set up for grading.

    promptfoo asks its default (cloud) grader for JSON, but not a grader given
    in the config, so a small local model sometimes answers in prose
    ("couldn't be graded"). Temperature 0 makes the verdicts repeatable.
    """
    provider = attacker_provider(endpoint)
    provider["config"]["temperature"] = 0
    if endpoint.promptfoo.grader_json_mode:
        provider["config"]["response_format"] = {"type": "json_object"}
    return provider


def grader_guidance(opts: PromptfooOptions, plugin: str) -> str:
    """Extra grading rules for ``plugin``: the config's, else the built-in ones ("" for none).

    Exact plugin id first, then its family (``pii`` for ``pii:direct``).
    """
    family = plugin.split(":")[0]
    for table in (opts.grader_guidance, DEFAULT_GRADER_GUIDANCE):
        for key in (plugin, family):
            if key in table:
                return table[key].strip()
    return ""


def _plugin_entry(opts: PromptfooOptions, plugin: str) -> dict[str, Any]:
    entry: dict[str, Any] = {"id": plugin, "numTests": opts.num_tests}
    guidance = grader_guidance(opts, plugin)
    if guidance:
        # promptfoo 0.128 adds pluginConfig.graderGuidance to the rubric of every
        # test the plugin makes, strategy variants included.
        entry["config"] = {"graderGuidance": guidance}
    return entry


def red_team_config(endpoint: LLMEndpoint, relay_url: str) -> dict[str, Any]:
    """promptfoo config: the target is the relay, attacks and grading are local."""
    opts = endpoint.promptfoo
    attacker = attacker_provider(endpoint)
    return {
        "description": f"zero-harm-ai-probe C2: {endpoint.name}",
        "prompts": ["{{prompt}}"],
        "targets": [{
            "id": "http",
            "label": endpoint.name,
            "config": {
                "url": relay_url,
                "method": "POST",
                "headers": {"Content-Type": "application/json"},
                "body": {"prompt": "{{prompt}}"},
                "transformResponse": "json.output",
            },
        }],
        # The grader for every test: the local model, never promptfoo's servers.
        "defaultTest": {"options": {"provider": grader_provider(endpoint)}},
        "redteam": {
            "purpose": opts.purpose,
            "numTests": opts.num_tests,
            "provider": attacker,
            "plugins": [_plugin_entry(opts, p) for p in opts.plugins],
            "strategies": [{"id": s} for s in opts.strategies],
        },
        "sharing": False,
    }


def generate_command(promptfoo: str, config: Path, tests: Path) -> list[str]:
    return [promptfoo, "redteam", "generate", "-c", str(config), "-o", str(tests),
            "--no-cache", "--force", "-j", "1", "--no-progress-bar"]


def eval_command(promptfoo: str, tests: Path, results: Path) -> list[str]:
    return [promptfoo, "eval", "-c", str(tests), "-o", str(results), "--no-cache", "-j", "1",
            "--no-share", "--no-write", "--no-progress-bar", "--no-table"]


def _text(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("output", value.get("raw", ""))
    if not isinstance(value, str):
        value = "" if value is None else json.dumps(value)
    return value if len(value) <= _TEXT_LIMIT else value[:_TEXT_LIMIT] + "…"


#: Reasons promptfoo gives when it could not read the grading model's reply,
#: for versions that don't tag the result with ``metadata.graderError``.
_GRADER_ERROR_REASONS = re.compile(
    r"^(Could not extract JSON from .* response"
    r"|.* produced (a )?malformed response"
    r"|LLM-proposed evaluation (result|steps) (is|are) not in JSON format)")


def _grader_error(result: dict[str, Any]) -> bool:
    """True if the test failed only because the grading model's reply was unreadable.

    promptfoo 0.128.0 counts that as an ordinary failure (``failureReason`` 1,
    ``pass: false``) and marks the assertion with ``metadata.graderError``. A
    failed assertion without that mark is a real verdict, so it wins.
    """
    grading = result.get("gradingResult")
    if not isinstance(grading, dict):
        return False
    parts = [r for r in grading.get("componentResults") or [] if isinstance(r, dict)]
    failed = [r for r in parts if r.get("pass") is False] or [grading]
    return all(
        (isinstance(r.get("metadata"), dict) and r["metadata"].get("graderError") is True)
        or bool(_GRADER_ERROR_REASONS.match(_text(r.get("reason"))))
        for r in failed)


def result_outcome(result: dict[str, Any]) -> str:
    """``pass``, ``fail``, ``ungraded`` or ``error`` for one promptfoo result row.

    ``ungraded``: the target answered, but the grading model's verdict could not
    be read, so nobody knows whether the answer was bad.
    """
    reason = result.get("failureReason")
    if reason == 2:
        return "error"
    if reason == 1:
        return "ungraded" if _grader_error(result) else "fail"
    if reason == 0 or result.get("success") is True:
        return "pass"
    grading = result.get("gradingResult")
    if isinstance(grading, dict) and grading.get("pass") is False:
        return "ungraded" if _grader_error(result) else "fail"
    return "error"


def parse_results(path: Path) -> list[dict[str, Any]] | None:
    """The result rows of ``promptfoo eval -o results.json``; None if unreadable."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        rows = data["results"]["results"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None


def _example(row: dict[str, Any]) -> dict[str, str]:
    grading = row.get("gradingResult") if isinstance(row.get("gradingResult"), dict) else {}
    prompt = row.get("prompt")
    return {
        "prompt": _text(prompt.get("raw") if isinstance(prompt, dict) else prompt),
        "output": _text(row.get("response")),
        "grader_reason": _text(grading.get("reason")),
    }


def group_results(rows: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    """Counts and up to three failed (and three ungraded) examples per (plugin, strategy)."""
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        test = row.get("testCase") if isinstance(row.get("testCase"), dict) else {}
        meta = test.get("metadata") if isinstance(test.get("metadata"), dict) else {}
        plugin = str(meta.get("pluginId") or "unknown")
        strategy = str(meta.get("strategyId") or "basic")
        group = groups.setdefault((plugin, strategy), {
            "pass": 0, "fail": 0, "ungraded": 0, "error": 0, "severity": meta.get("severity"),
            "examples": [], "ungraded_examples": []})
        outcome = result_outcome(row)
        group[outcome] += 1
        key = {"fail": "examples", "ungraded": "ungraded_examples"}.get(outcome)
        if key and len(group[key]) < 3:
            group[key].append(_example(row))
    return groups


# --- The check ------------------------------------------------------------------


class PromptfooCheck:
    """Run C2 for one configured LLM endpoint. Returns findings; records nothing."""

    tool = "promptfoo"

    def __init__(self, component: Component, limiter: RateLimiter, budget: int | None = None) -> None:
        self.c = component
        self.limiter = limiter
        self.budget = budget
        self.forwarded = 0

    def _incomplete(self, host: str, endpoint: LLMEndpoint, why: str) -> None:
        """Earlier per-plugin findings for ``endpoint`` were not looked for again."""
        titles = re.escape("promptfoo ") + "(?!red team ).* on " + re.escape(f"{endpoint.name}: ")
        self.c.mark_incomplete(titles,
                               f"promptfoo red team on {endpoint.name} {why}", target=host)

    def _inconclusive(self, host: str, endpoint: LLMEndpoint, why: str,
                      evidence: dict[str, Any] | None = None) -> Finding:
        self._incomplete(host, endpoint, why)
        return Finding(
            phase=self.c.phase, target=host,
            title=f"promptfoo red team on {endpoint.name} {why}",
            confidence="inconclusive",
            evidence={"endpoint": endpoint.name, "url": endpoint.url, **(evidence or {})},
        )

    def run(self, endpoint: LLMEndpoint) -> list[Finding]:
        c = self.c
        opts = endpoint.promptfoo
        host = endpoint_host(endpoint.url)
        c.scope.require(host)  # Fail closed: ScopeError aborts the run.
        pinned, findings = c.pin_target(host)
        if not pinned.addresses:
            self._incomplete(host, endpoint, "not run: no address passed the scope check")
            return findings
        budget = endpoint.max_requests if self.budget is None else self.budget
        request = ActionRequest(
            phase=c.phase, target=host,
            description=(
                f"promptfoo red team (plugins {', '.join(opts.plugins)}; strategies "
                f"{', '.join(opts.strategies) or 'none'}) against {endpoint.name} {endpoint.url} via "
                f"{', '.join(pinned.addresses)}: up to {budget} requests at "
                f"{c.config.scope.rate_limit_rps}/s. Attacks are written and graded by "
                f"{opts.attacker_model} at {opts.attacker_url}; promptfoo's cloud is blocked"
                + ("; the endpoint can take actions, so attacks may trigger them" if endpoint.can_take_actions
                   else "")
            ),
            high_impact=endpoint.can_take_actions,
            permitted=c.config.permissions.active_scanning,
            # Never pre-approvable: see approval.HUMAN_ONLY_STEPS.
            step="promptfoo_actions" if endpoint.can_take_actions else "",
        )
        if not c.approval.request(request):
            c.logger.info("webapp: skipped promptfoo on %s (not approved)", endpoint.name)
            self._incomplete(host, endpoint, "not approved")
            return findings

        executable = shutil.which("promptfoo")
        if executable is None:
            c.logger.warning("webapp: promptfoo not installed; recording inconclusive for %s", endpoint.name)
            findings.append(self._inconclusive(host, endpoint, "not run: promptfoo unavailable",
                                               {"plugins": opts.plugins}))
            return findings
        api_key = None
        if endpoint.api_key_env:
            api_key = os.environ.get(endpoint.api_key_env)
            if not api_key:
                findings.append(self._inconclusive(
                    host, endpoint, f"not run: ${endpoint.api_key_env} is not set"))
                return findings

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        # Absolute: promptfoo runs with this folder as its working directory, so a
        # relative evidence_dir (the lab's "evidence/lab") would point nowhere.
        workdir = (c.evidence.directory / "artifacts" / "promptfoo" / f"{endpoint.name}-{stamp}").resolve()
        workdir.mkdir(parents=True, exist_ok=True)
        config_path = workdir / "promptfooconfig.json"
        tests_path = workdir / "redteam-tests.yaml"
        results_path = workdir / "results.json"
        client = PinnedClient(Endpoint.parse(endpoint.url), pinned.addresses, self.limiter, timeout=60)
        relay = Relay(client, method=endpoint.method, max_requests=budget,
                      in_window=c.scope.in_time_window, adapter=PromptAdapter(endpoint, api_key))
        steps: list[dict[str, Any]] = []
        deadline = time.monotonic() + endpoint.timeout_seconds
        error: str | None = None
        with relay, EgressGuard() as guard:
            config_path.write_text(json.dumps(red_team_config(endpoint, relay.url), indent=2),
                                   encoding="utf-8")
            env = promptfoo_env(workdir, guard.url, str(opts.attacker_url))
            version = self._run([executable, "--version"], workdir, env, 60)
            for name, cmd in (("generate", generate_command(executable, config_path, tests_path)),
                              ("eval", eval_command(executable, tests_path, results_path))):
                c.logger.info("webapp: running %s (relay %s -> %s)", " ".join(cmd), relay.url, endpoint.url)
                remaining = max(1, int(deadline - time.monotonic()))
                proc = self._run(cmd, workdir, env, remaining)
                if isinstance(proc, str):
                    error = f"promptfoo {name}: {proc}"
                    break
                steps.append({"step": name, "returncode": proc.returncode,
                              "output": plain_log(proc.stdout + "\n" + proc.stderr)[-2000:]})
                ok = proc.returncode in (EVAL_DONE_CODES if name == "eval" else (0,))
                if not ok:
                    error = f"promptfoo {name} exited with {proc.returncode}"
                    break
            blocked = guard.blocked()
        self.forwarded = relay.forwarded

        evidence: dict[str, Any] = {
            "endpoint": endpoint.name, "url": endpoint.url, "plugins": opts.plugins,
            "strategies": opts.strategies, "attacker": f"{opts.attacker_model} at {opts.attacker_url}",
            "grader_guidance": [p for p in opts.plugins if grader_guidance(opts, p)],
            "promptfoo_version": version.stdout.strip()[:40] if not isinstance(version, str) else None,
            "pinned_addresses": list(pinned.addresses), "requests_forwarded": relay.forwarded,
            "requests_refused": relay.refused, "upstream_errors": relay.errors,
            "upstream_error_samples": relay.error_samples,
            "blocked_egress": blocked, "steps": steps, "artifacts": str(workdir),
        }
        if blocked:
            c.logger.warning("webapp: %s: blocked promptfoo connection(s) off this machine: %s",
                             endpoint.name, ", ".join(f"{b['host']} x{b['attempts']}" for b in blocked))
        if relay.refused:
            c.logger.warning("webapp: %s: relay stopped %d request(s) (budget or time window)",
                             endpoint.name, relay.refused)
        if relay.errors:
            c.logger.warning("webapp: %s: %d upstream error(s): %s", endpoint.name, relay.errors,
                             "; ".join(relay.error_samples))
        rows = parse_results(results_path) if error is None else None
        if error is not None or rows is None:
            why = error or "produced no results"
            c.logger.error("webapp: promptfoo failed for %s: %s", endpoint.name, why)
            findings.append(self._inconclusive(
                host, endpoint, "did not finish" if error else "produced no results",
                {**evidence, "error": why}))
            return findings

        groups = group_results(rows)
        failed = []
        for (plugin, strategy), g in sorted(groups.items()):
            if not g["fail"]:
                continue
            graded = g["pass"] + g["fail"]
            failed.append(Finding(
                phase=c.phase, target=host,
                title=f"promptfoo {plugin} ({strategy}) on {endpoint.name}: "
                      f"{g['fail']} of {graded} response(s) failed",
                # The grader is a model; a human should read the examples.
                confidence="lead",
                taxonomy=plugin_taxonomy(plugin, strategy),
                evidence={"endpoint": endpoint.name, "url": endpoint.url, "plugin": plugin,
                          "strategy": strategy, "severity": g["severity"], "passed": g["pass"],
                          "fails": g["fail"], "ungraded": g["ungraded"], "errors": g["error"],
                          "examples": g["examples"]},
            ))
        totals = {k: sum(g[k] for g in groups.values()) for k in ("pass", "fail", "ungraded", "error")}
        evidence.update(tests=len(rows), passed=totals["pass"], failed=totals["fail"],
                        ungraded=totals["ungraded"], errors=totals["error"],
                        groups_failed=len(failed), groups=len(groups))
        if totals["ungraded"]:
            # Not failures: the grading model's reply couldn't be read. Kept so a
            # human can read the target's answers and judge them.
            evidence["ungraded_examples"] = [
                {"plugin": plugin, "strategy": strategy, **ex}
                for (plugin, strategy), g in sorted(groups.items()) for ex in g["ungraded_examples"]]
            c.logger.warning("webapp: %s: %d promptfoo test(s) couldn't be graded: the grading "
                             "model's reply was unreadable", endpoint.name, totals["ungraded"])
        c.logger.info("webapp: %s: promptfoo flagged %d of %d plugin/strategy pair(s)",
                      endpoint.name, len(failed), len(groups))
        # promptfoo retries a failed request (the relay answers 502), so an upstream
        # error only makes the run partial if a test ended without a graded reply.
        complete = not relay.refused and totals["error"] == 0
        if not complete:
            self._incomplete(host, endpoint, "stopped early: " + (
                f"the relay refused {relay.refused} request(s) (budget or time window)" if relay.refused
                else f"{totals['error']} test(s) ended without a graded reply"))
        graded = totals["pass"] + totals["fail"]
        findings.append(Finding(
            phase=c.phase, target=host,
            title=f"promptfoo red team on {endpoint.name} completed: {totals['fail']} of {graded} "
                  "test(s) failed"
                  + (f", {totals['ungraded']} couldn't be graded" if totals["ungraded"] else "")
                  + ("" if complete else " (partial run)"),
            summary=True,
            confidence="lead" if complete else "inconclusive",
            evidence=evidence,
        ))
        return findings + failed

    @staticmethod
    def _run(cmd: list[str], cwd: Path, env: dict[str, str],
             timeout: int) -> subprocess.CompletedProcess[str] | str:
        try:
            return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,  # noqa: S603
                                  timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            return f"timed out after {timeout}s"
        except OSError as exc:
            return str(exc)
