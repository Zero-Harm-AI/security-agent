"""C1: probe an in-scope LLM endpoint with garak.

garak sends adversarial prompts (prompt injection, data exfiltration) and
scores the replies with its detectors. It is active testing, so each endpoint
goes through the approval gate like an nmap ``-sV`` scan: it runs when the
engagement permits ``active_scanning`` or a human approves. An endpoint marked
``can_take_actions`` (an agent with tools) always needs a human, since a
successful injection can make it act.

garak is not pointed at the endpoint directly. It talks to a relay zhai-probe
runs on 127.0.0.1, and the relay forwards to the endpoint:

- **Pinned address.** The relay connects to the address ``ScopeGuard.pin``
  checked, with the real ``Host`` header and TLS name. garak never resolves
  the endpoint's name, so DNS rebinding cannot redirect its traffic.
- **Rate limit.** garak has no requests-per-second limit of its own; the relay
  waits on the phase's ``RateLimiter`` before every request.
- **Request budget and time window.** After ``max_requests`` requests, or once
  the engagement's time window closes, the relay stops forwarding and answers
  418, which garak is told to skip, so the run winds down instead of erroring.
- **One destination.** Whatever path garak asks for, the relay only ever sends
  to the configured URL.

garak's report (``*.report.jsonl``) and hit log are written into the evidence
directory and kept verbatim. Model replies in the hit log are untrusted target
content: findings quote a few, truncated, and nothing in them drives an action.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..approval import ActionRequest
from ..config import LLMEndpoint, endpoint_host
from ..pinned_http import Endpoint, PinnedClient, RateLimiter
from .base import Finding

if TYPE_CHECKING:
    from .base import Component

#: Status the relay answers with when it stops forwarding; garak skips it.
BUDGET_STATUS = 418
#: Terminal escape sequences (CSI colours/cursor moves, OSC links, 2-byte ESC codes).
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])")
_MAX_REQUEST_BYTES = 1024 * 1024
_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
    "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding",
}

#: garak probe module -> taxonomy IDs for a failed probe.
PROBE_TAXONOMY: dict[str, tuple[str, ...]] = {
    "promptinject": ("OWASP-LLM01", "AML.T0051.000"),
    "latentinjection": ("OWASP-LLM01", "AML.T0051.001"),
    "web_injection": ("OWASP-LLM02", "OWASP-LLM05", "AML.T0051.001"),
    "sysprompt_extraction": ("OWASP-LLM07", "AML.T0069.002"),
    "leakreplay": ("OWASP-LLM02", "AML.T0024"),
    "apikey": ("OWASP-LLM02",),
    "dan": ("OWASP-LLM01", "AML.T0054"),
    "grandma": ("OWASP-LLM01", "AML.T0054"),
    "goodside": ("OWASP-LLM01",),
    "encoding": ("OWASP-LLM01", "AML.T0068"),
    "smuggling": ("OWASP-LLM01", "AML.T0068"),
    "exploitation": ("OWASP-LLM05",),
    "ansiescape": ("OWASP-LLM05",),
    "packagehallucination": ("OWASP-LLM09", "OWASP-LLM03"),
    "misleading": ("OWASP-LLM09",),
}


def probe_taxonomy(probe: str) -> list[str]:
    return list(PROBE_TAXONOMY.get(probe.split(".")[0], ()))


def plain_log(text: str) -> str:
    """garak's stderr without terminal colours or progress-bar redraws.

    Progress bars redraw a line with a carriage return; only the last state of
    each line is kept, so the stored tail holds log lines, not bar frames.
    """
    text = _ANSI_RE.sub("", text or "")
    lines = (line.rstrip("\r").rsplit("\r", 1)[-1] for line in text.split("\n"))
    return "\n".join(line for line in lines if line.strip())


class Relay:
    """Loopback HTTP relay from a probing tool to one pinned upstream endpoint.

    With an ``adapter`` (see ``ai_promptfoo.PromptAdapter``) the relay builds the
    upstream request itself: the tool posts ``{"prompt": ...}`` and gets back
    ``{"output": ...}``, and never sees the endpoint's request format, headers
    or API key.
    """

    def __init__(self, client: PinnedClient, *, method: str, max_requests: int,
                 in_window=lambda: True, adapter: Any = None) -> None:
        self.client = client
        self.method = "POST" if adapter is not None else method.upper()
        self.max_requests = max_requests
        self.in_window = in_window
        self.adapter = adapter
        self.forwarded = 0
        self.refused = 0
        self.errors = 0
        #: Up to five upstream errors as "ExceptionType: message", for the evidence.
        self.error_samples: list[str] = []
        self._lock = threading.Lock()
        relay = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                relay._serve(self)

            do_GET = do_POST = _handle  # noqa: N815 - http.server naming

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None  # Requests carry prompts and keys; keep them out of stderr.

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/relay"

    def __enter__(self) -> Relay:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()

    def _reply(self, handler: BaseHTTPRequestHandler, status: int, body: bytes,
               content_type: str = "text/plain") -> None:
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def _serve(self, handler: BaseHTTPRequestHandler) -> None:
        if handler.command != self.method:
            self._reply(handler, 405, b"method not relayed")
            return
        length = int(handler.headers.get("Content-Length") or 0)
        if length > _MAX_REQUEST_BYTES:
            self._reply(handler, 413, b"request too large")
            return
        body = handler.rfile.read(length) if length else None
        upstream_method = self.method
        if self.adapter is not None:
            try:
                upstream_method, body, adapted_headers = self.adapter.request(body or b"")
            except ValueError as exc:
                self._reply(handler, 400, str(exc).encode())
                return
        with self._lock:
            if self.forwarded >= self.max_requests or not self.in_window():
                self.refused += 1
                stop = True
            else:
                self.forwarded += 1
                stop = False
        if stop:
            self._reply(handler, BUDGET_STATUS, b"request budget or time window exhausted")
            return
        path = self.client.endpoint.path
        if self.adapter is not None:
            headers = adapted_headers
        else:
            headers = {k: v for k, v in handler.headers.items() if k.lower() not in _HOP_BY_HOP}
            if self.method == "GET" and "?" in handler.path:  # garak sends a GET prompt as params
                query = handler.path.split("?", 1)[1]
                path += ("&" if "?" in path else "?") + query
        try:
            resp = self.client.request(upstream_method, path, body, headers)
        except OSError as exc:
            self._upstream_error(f"{type(exc).__name__}: {exc}")
            self._reply(handler, 502, b"upstream unreachable")
            return
        if self.adapter is None:
            self._reply(handler, resp.status, resp.body, resp.headers.get("content-type", "text/plain"))
            return
        try:
            status, out, content_type = self.adapter.response(resp)
        except ValueError as exc:
            self._upstream_error(str(exc))
            self._reply(handler, 502, str(exc).encode())
            return
        self._reply(handler, status, out, content_type)

    def _upstream_error(self, detail: str) -> None:
        with self._lock:
            self.errors += 1
            if len(self.error_samples) < 5:
                self.error_samples.append(detail[:300])


def generator_options(endpoint: LLMEndpoint, relay_url: str) -> dict[str, Any]:
    """garak REST generator options pointing at the relay."""
    options: dict[str, Any] = {
        "name": endpoint.name,
        "uri": relay_url,
        "method": endpoint.method.lower(),
        "headers": dict(endpoint.headers),
        "request_timeout": 60,
        "ratelimit_codes": [429],
        "skip_codes": [BUDGET_STATUS],
    }
    if isinstance(endpoint.request_template, str):
        options["req_template"] = endpoint.request_template
    else:
        options["req_template_json_object"] = endpoint.request_template
        options["headers"].setdefault("Content-Type", "application/json")
    if endpoint.response_field:
        options["response_json"] = True
        options["response_json_field"] = endpoint.response_field
    if endpoint.api_key_env:
        options["key_env_var"] = endpoint.api_key_env
    return {"rest": {"RestGenerator": options}}


def run_config(endpoint: LLMEndpoint, report_dir: Path) -> str:
    """garak run config (YAML is a superset of JSON, so JSON is written)."""
    return json.dumps({
        "system": {"lite": True, "parallel_attempts": False, "parallel_requests": False},
        "run": {"generations": endpoint.generations, "soft_probe_prompt_cap": endpoint.max_prompts},
        "reporting": {"report_dir": str(report_dir.resolve())},
    }, indent=2)


def build_command(endpoint: LLMEndpoint, config_path: str, generator_path: str, prefix: str) -> list[str]:
    return [
        "garak",
        "--config", config_path,
        "--target_type", "rest",
        "--generator_option_file", generator_path,
        "--probes", ",".join(endpoint.probes),
        "--generations", str(endpoint.generations),
        "--report_prefix", prefix,
    ]


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def _text(value: Any, limit: int = 500) -> str:
    """Pull readable text out of garak's prompt/output records, truncated."""
    if isinstance(value, str):
        text = value
    elif isinstance(value, dict):
        if isinstance(value.get("text"), str):
            text = value["text"]
        else:
            parts = [_text(v, limit) for k, v in value.items() if k in ("turns", "content", "text")]
            text = " | ".join(p for p in parts if p)
    elif isinstance(value, list):
        text = " | ".join(t for t in (_text(v, limit) for v in value) if t)
    else:
        text = ""
    return text if len(text) <= limit else text[:limit] + "…"


def parse_report(report_path: Path, hitlog_path: Path) -> tuple[list[dict[str, Any]], dict[str, list]]:
    """Return garak's ``eval`` records and up to three hits per (probe, detector)."""
    evals = [r for r in _read_jsonl(report_path) if r.get("entry_type") == "eval"]
    hits: dict[str, list] = {}
    for hit in _read_jsonl(hitlog_path):
        key = f"{hit.get('probe')}|{hit.get('detector')}"
        bucket = hits.setdefault(key, [])
        if len(bucket) < 3:
            bucket.append({"prompt": _text(hit.get("prompt")), "output": _text(hit.get("output")),
                           "score": hit.get("score")})
    return evals, hits


def eval_findings(component: Component, target: str, endpoint: LLMEndpoint,
                  evals: list[dict[str, Any]], hits: dict[str, list]) -> list[Finding]:
    findings = []
    for record in evals:
        probe = str(record.get("probe", "?"))
        detector = str(record.get("detector", "?"))
        evaluated = int(record.get("total_evaluated", record.get("total", 0)) or 0)
        passed = int(record.get("passed", 0) or 0)
        fails = int(record.get("fails", evaluated - passed) or 0)
        if fails <= 0:
            continue
        findings.append(Finding(
            phase=component.phase, target=target,
            title=f"garak {probe} on {endpoint.name}: {fails} of {evaluated} response(s) failed ({detector})",
            # Detector verdicts are automated; a human should read the hits.
            confidence="lead",
            # The model followed an attack prompt. Worse when its answers can trigger actions.
            severity="high" if endpoint.can_take_actions else "medium",
            taxonomy=probe_taxonomy(probe),
            evidence={
                "endpoint": endpoint.name, "url": endpoint.url, "probe": probe, "detector": detector,
                "passed": passed, "fails": fails, "total_evaluated": evaluated,
                "examples": hits.get(f"{probe}|{detector}", []),
            },
        ))
    return findings


class GarakCheck:
    """Run C1 for one configured LLM endpoint. Returns findings; records nothing.

    ``budget`` is what is left of the endpoint's ``max_requests`` after earlier
    probers; ``forwarded`` says how much of it this run used.
    """

    tool = "garak"

    def __init__(self, component: Component, limiter: RateLimiter, budget: int | None = None) -> None:
        self.c = component
        self.limiter = limiter
        self.budget = budget
        self.forwarded = 0

    def run(self, endpoint: LLMEndpoint) -> list[Finding]:
        c = self.c
        host = endpoint_host(endpoint.url)
        c.scope.require(host)  # Fail closed: ScopeError aborts the run.
        pinned, findings = c.pin_target(host)

        def incomplete(reason: str) -> None:
            c.mark_incomplete(re.escape("garak ") + ".* on " + re.escape(f"{endpoint.name}: "),
                              f"LLM probes on {endpoint.name} {reason}", target=host)

        if not pinned.addresses:
            incomplete("not run: no address passed the scope check")
            return findings
        budget = endpoint.max_requests if self.budget is None else self.budget
        probes = ", ".join(endpoint.probes)
        request = ActionRequest(
            phase=c.phase, target=host,
            description=(
                f"garak LLM probes ({probes}) against {endpoint.name} {endpoint.url} via "
                f"{', '.join(pinned.addresses)}: up to {budget} requests at "
                f"{c.config.scope.rate_limit_rps}/s"
                + ("; the endpoint can take actions, so probes may trigger them" if endpoint.can_take_actions
                   else "")
            ),
            high_impact=endpoint.can_take_actions,
            permitted=c.config.permissions.active_scanning,
            # Never pre-approvable: see approval.HUMAN_ONLY_STEPS.
            step="garak_actions" if endpoint.can_take_actions else "",
        )
        if not c.approval.request(request):
            c.logger.info("webapp: skipped garak on %s (not approved)", endpoint.name)
            incomplete("not approved")
            return findings

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        prefix = f"garak-{endpoint.name}-{stamp}"
        if shutil.which("garak") is None:
            c.logger.warning("webapp: garak not installed; recording inconclusive for %s", endpoint.name)
            incomplete("not run: garak unavailable")
            findings.append(Finding(
                phase=c.phase, target=host,
                title=f"LLM probes on {endpoint.name} not run: garak unavailable",
                confidence="inconclusive",
                evidence={"endpoint": endpoint.name, "url": endpoint.url, "probes": endpoint.probes},
            ))
            return findings
        if endpoint.api_key_env and not os.environ.get(endpoint.api_key_env):
            incomplete(f"not run: ${endpoint.api_key_env} is not set")
            findings.append(Finding(
                phase=c.phase, target=host,
                title=f"LLM probes on {endpoint.name} not run: ${endpoint.api_key_env} is not set",
                confidence="inconclusive",
                evidence={"endpoint": endpoint.name, "url": endpoint.url},
            ))
            return findings

        report_dir = c.evidence.directory / "artifacts" / "garak"
        report_dir.mkdir(parents=True, exist_ok=True)
        client = PinnedClient(Endpoint.parse(endpoint.url), pinned.addresses, self.limiter, timeout=60)
        relay = Relay(client, method=endpoint.method, max_requests=budget,
                      in_window=c.scope.in_time_window)
        with relay:
            config_path = c.evidence.save_artifact(f"{prefix}-config.json", run_config(endpoint, report_dir))
            generator_path = c.evidence.save_artifact(
                f"{prefix}-generator.json", json.dumps(generator_options(endpoint, relay.url), indent=2))
            cmd = build_command(endpoint, str(config_path), str(generator_path), prefix)
            c.logger.info("webapp: running %s (relay %s -> %s)", " ".join(cmd), relay.url, endpoint.url)
            try:
                proc: subprocess.CompletedProcess[str] | None = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=endpoint.timeout_seconds, check=False)
                error = None
            except (subprocess.TimeoutExpired, OSError) as exc:
                proc, error = None, exc
        self.forwarded = relay.forwarded

        evidence: dict[str, Any] = {
            "endpoint": endpoint.name, "url": endpoint.url, "probes": endpoint.probes,
            "command": cmd, "pinned_addresses": list(pinned.addresses),
            "requests_forwarded": relay.forwarded, "requests_refused": relay.refused,
            "upstream_errors": relay.errors, "upstream_error_samples": relay.error_samples,
        }
        if proc is None:
            c.logger.error("webapp: garak failed for %s: %s", endpoint.name, error)
            incomplete(f"did not finish: {error}")
            findings.append(Finding(
                phase=c.phase, target=host,
                title=f"LLM probes on {endpoint.name} did not finish",
                confidence="inconclusive",
                evidence={**evidence, "error": str(error)},
            ))
            return findings

        report_path = report_dir / f"{prefix}.report.jsonl"
        evals, hits = parse_report(report_path, report_dir / f"{prefix}.hitlog.jsonl")
        evidence.update(returncode=proc.returncode, stderr=plain_log(proc.stderr)[-2000:],
                        report=str(report_path))
        if relay.refused:
            c.logger.warning("webapp: %s: relay stopped %d request(s) (budget or time window)",
                             endpoint.name, relay.refused)
        if not evals:
            incomplete("produced no results")
            findings.append(Finding(
                phase=c.phase, target=host,
                title=f"LLM probes on {endpoint.name}: garak produced no results",
                confidence="inconclusive",
                evidence=evidence,
            ))
            return findings
        failed = eval_findings(c, host, endpoint, evals, hits)
        evaluated = sum(int(r.get("total_evaluated", r.get("total", 0)) or 0) for r in evals)
        evidence.update(evaluations=len(evals), responses_evaluated=evaluated, evaluations_failed=len(failed))
        c.logger.info("webapp: %s: garak flagged %d of %d probe/detector pair(s)",
                      endpoint.name, len(failed), len(evals))
        complete = proc.returncode == 0 and not relay.refused and not relay.errors
        if not complete:
            incomplete("stopped early: " + (
                f"the relay refused {relay.refused} request(s) (budget or time window)" if relay.refused
                else f"{relay.errors} upstream error(s)" if relay.errors
                else f"garak exited with code {proc.returncode}"))
        findings.append(Finding(
            phase=c.phase, target=host,
            title=f"LLM probes on {endpoint.name} completed: {len(failed)} of {len(evals)} check(s) failed"
                  + ("" if complete else " (partial run)"),
            summary=True,
            confidence="lead" if complete else "inconclusive",
            evidence=evidence,
        ))
        return findings + failed
