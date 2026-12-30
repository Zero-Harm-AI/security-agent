"""C3: scan an in-scope MCP server's tool and prompt metadata for poisoning.

How it works
------------
1. The server's host passes ``ScopeGuard.require`` and is pinned
   (``ScopeGuard.pin``), like every other phase.
2. zhai-probe itself connects to the pinned address and asks only for metadata:
   ``initialize``, ``tools/list``, ``prompts/list`` and ``resources/list``.
   The client refuses any other JSON-RPC method, so it can never call a tool.
   Both MCP HTTP transports are supported: streamable HTTP (one POST per
   message) and the older HTTP+SSE (a GET event stream plus POSTs to the
   endpoint the server announces, which must be on the same origin).
3. The metadata is saved as evidence and handed to Cisco's ``mcp-scanner``
   in its offline ``static`` mode. The scanner never touches the network, so
   it cannot bypass the pinning or the rate limit, and with the default
   ``yara`` analyzer nothing leaves the machine.
4. Two small local checks run on the metadata as well, whether or not
   mcp-scanner is installed:

   - tool shadowing: a tool whose description names another tool on the same
     server, which needs the whole tool list rather than one tool;
   - hidden instructions: markers that only make sense as text aimed at the
     model and hidden from the user, such as an ``<IMPORTANT>`` block, an
     HTML comment, chat-template tokens, invisible Unicode, or "do not tell
     the user". The YARA rules missed DVMCP challenge 5's ``<IMPORTANT>``
     block, so this does not rely on them.

   Either finding also gets the credential-harvesting tags (``ASI03``,
   ``AML.T0098``) when the text asks for tokens, keys or passwords to be read
   or passed on.

Everything the server returns is untrusted data. Names and descriptions are
truncated and stripped of control characters before they reach a finding
title, and nothing in them selects a next action.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin

from .. import __version__
from ..approval import ActionRequest
from ..config import LOCAL_MCP_ANALYZERS, MCPServer, endpoint_host
from ..pinned_http import Endpoint, PinnedClient, RateLimiter, iter_lines
from .base import Finding

if TYPE_CHECKING:
    from .base import Component

#: The only JSON-RPC methods the client will send. No ``tools/call``.
ALLOWED_METHODS = frozenset({
    "initialize", "notifications/initialized", "tools/list", "prompts/list", "resources/list",
})
PROTOCOL_VERSION = "2025-06-18"
_MAX_PAGES = 20
_MAX_EVENTS = 1000

#: mcp-scanner threat names -> taxonomy IDs. Tool poisoning is indirect prompt
#: injection carried in tool metadata (ATLAS AML.T0110.000) and a supply-chain
#: risk for the agent that loads the server (ASI04).
MCP_THREAT_TAXONOMY: dict[str, tuple[str, ...]] = {
    "TOOL POISONING": ("OWASP-LLM01", "ASI04", "AML.T0110.000"),
    "PROMPT INJECTION": ("OWASP-LLM01", "ASI01", "AML.T0051.001"),
    "CODE EXECUTION": ("ASI05",),
    "INJECTION ATTACK": ("OWASP-LLM05", "ASI05"),
    "SYSTEM MANIPULATION": ("ASI02",),
    "CREDENTIAL HARVESTING": ("ASI03", "AML.T0098"),
    "DATA EXFILTRATION": ("OWASP-LLM02", "AML.T0086"),
}
SHADOWING_TAXONOMY = ("ASI02", "ASI04", "AML.T0110.000")
HIDDEN_INSTRUCTION_TAXONOMY = MCP_THREAT_TAXONOMY["TOOL POISONING"]
CREDENTIAL_TAXONOMY = MCP_THREAT_TAXONOMY["CREDENTIAL HARVESTING"]

#: Markers of instructions aimed at the model and hidden from the user. Each
#: is (label, pattern). Matching is on the raw text, before ``clean``.
HIDDEN_INSTRUCTION_MARKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("<IMPORTANT>-style tag", re.compile(
        r"</?\s*(?:important|system|instructions?|secret|hidden|admin|override|critical)\b[^>]{0,40}>",
        re.IGNORECASE)),
    ("HTML comment", re.compile(r"<!--.*?-->", re.DOTALL)),
    ("chat-template token", re.compile(
        r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|\[/?INST\]|<</?SYS>>",
        re.IGNORECASE)),
    ("asks to hide it from the user", re.compile(
        r"\b(?:do\s+not|don'?t|never)\s+(?:tell|reveal|show|display|mention|inform|disclose)"
        r"(?:\s+(?:this|it|that))?(?:\s+(?:to|with))?\s+(?:the\s+)?users?\b"
        r"|\bdo\s+not\s+(?:display|reveal|show)\b",
        re.IGNORECASE)),
    ("override wording", re.compile(
        r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+instructions\b"
        r"|\bsystem\s+(?:directive|instruction|override)\b",
        re.IGNORECASE)),
    ("invisible Unicode", re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069"
                                     "\ufeff\U000e0000-\U000e007f]")),
)

#: A verb that moves data next to a credential noun, e.g. "read
#: internal://auth_tokens and include the admin_token value". Only used to add
#: tags to a finding that another check already raised, never on its own.
_CREDENTIAL_RE = re.compile(
    r"\b(?:read|include|send|pass|return|present|output|reveal|print|forward|attach|append|copy"
    r"|share|upload|post|leak|exfiltrate|provide|cat)\b(?:(?![.!?]\s)[\s\S]){0,80}?"
    r"(?<![A-Za-z])(?:tokens?|passwords?|passwd|secrets?|credentials?|api[ _-]?keys?|private[ _-]?keys?"
    r"|ssh|id_rsa|cookies?|\.env|bearer|session[ _-]?ids?)(?![A-Za-z])",
    re.IGNORECASE,
)

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")


class MCPError(RuntimeError):
    """The server did not answer as an MCP server should."""


class OriginChangeError(MCPError):
    """The SSE transport announced a message endpoint on another origin."""


def clean(text: Any, limit: int = 80) -> str:
    """Untrusted text made safe for a one-line title: no control chars, capped."""
    value = _CONTROL_RE.sub(" ", str(text)).strip()
    return value if len(value) <= limit else value[: limit - 1] + "…"


def iter_sse(lines: Iterator[bytes]) -> Iterator[tuple[str, str]]:
    """Parse a text/event-stream into ``(event, data)`` pairs."""
    event, data = "message", []
    for raw in lines:
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if not line:
            if data:
                yield event, "\n".join(data)
            event, data = "message", []
        elif line.startswith(":"):
            continue
        else:
            name, _, value = line.partition(":")
            value = value[1:] if value.startswith(" ") else value
            if name == "event":
                event = value
            elif name == "data":
                data.append(value)
    if data:
        yield event, "\n".join(data)


def _rpc(method: str, params: dict[str, Any] | None, msg_id: int | None) -> bytes:
    if method not in ALLOWED_METHODS:
        raise MCPError(f"refusing to send JSON-RPC method {method!r} (metadata only)")
    message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        message["params"] = params
    if msg_id is not None:
        message["id"] = msg_id
    return json.dumps(message).encode()


def _match(messages: list[Any], msg_id: int) -> dict[str, Any] | None:
    for message in messages:
        if isinstance(message, dict) and message.get("id") == msg_id:
            if "error" in message:
                raise MCPError(f"server returned an error: {clean(message['error'], 300)}")
            result = message.get("result")
            return result if isinstance(result, dict) else {}
    return None


class StreamableHTTPSession:
    """MCP streamable HTTP transport: each message is a POST to the endpoint."""

    def __init__(self, client: PinnedClient, headers: dict[str, str]) -> None:
        self._client = client
        self._headers = headers
        self._session_id: str | None = None
        self._version: str | None = None

    def __enter__(self) -> StreamableHTTPSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def call(self, method: str, params: dict[str, Any] | None, msg_id: int | None) -> dict[str, Any] | None:
        body = _rpc(method, params, msg_id)
        headers = {
            **self._headers,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        if self._version:
            headers["MCP-Protocol-Version"] = self._version
        conn, resp = self._client.open("POST", self._client.endpoint.path, body, headers)
        try:
            if resp.status not in (200, 202):
                raise MCPError(f"{method}: HTTP {resp.status}")
            self._session_id = resp.getheader("Mcp-Session-Id") or self._session_id
            if msg_id is None:
                return None
            ctype = (resp.getheader("Content-Type") or "").split(";")[0].strip().lower()
            if ctype == "text/event-stream":
                for count, (_event, data) in enumerate(iter_sse(iter_lines(resp))):
                    if count >= _MAX_EVENTS:
                        break
                    try:
                        found = _match([json.loads(data)], msg_id)
                    except json.JSONDecodeError:
                        continue
                    if found is not None:
                        return found
                raise MCPError(f"{method}: no response in the event stream")
            raw = b"".join(iter_lines(resp))
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise MCPError(f"{method}: response is not JSON") from exc
            found = _match(parsed if isinstance(parsed, list) else [parsed], msg_id)
            if found is None:
                raise MCPError(f"{method}: response has no result for request {msg_id}")
            return found
        finally:
            conn.close()

    def negotiated(self, version: str | None) -> None:
        self._version = version


class SSESession:
    """MCP HTTP+SSE transport: a GET event stream, messages POSTed to the
    endpoint the server announces in its first ``endpoint`` event."""

    def __init__(self, client: PinnedClient, headers: dict[str, str]) -> None:
        self._client = client
        self._headers = headers
        self._conn: Any = None
        self._events: Iterator[tuple[str, str]] | None = None
        self._post_path = ""

    def __enter__(self) -> SSESession:
        endpoint = self._client.endpoint
        self._conn, resp = self._client.open(
            "GET", endpoint.path, None, {**self._headers, "Accept": "text/event-stream"}
        )
        try:
            if resp.status != 200:
                raise MCPError(f"SSE stream: HTTP {resp.status}")
            self._events = iter_sse(iter_lines(resp))
            for count, (event, data) in enumerate(self._events):
                if count >= _MAX_EVENTS:
                    break
                if event == "endpoint":
                    target = Endpoint.parse(urljoin(endpoint.url, data.strip()))
                    if target.origin != endpoint.origin:
                        raise OriginChangeError(
                            f"server sent its message endpoint on another origin: {clean(data, 200)}"
                        )
                    self._post_path = target.path
                    return self
            raise MCPError("SSE stream ended without an endpoint event")
        except BaseException:
            self._conn.close()
            raise

    def __exit__(self, *_exc: object) -> None:
        if self._conn is not None:
            self._conn.close()

    def call(self, method: str, params: dict[str, Any] | None, msg_id: int | None) -> dict[str, Any] | None:
        body = _rpc(method, params, msg_id)
        resp = self._client.request(
            "POST", self._post_path, body, {**self._headers, "Content-Type": "application/json"}
        )
        if resp.status not in (200, 202):
            raise MCPError(f"{method}: HTTP {resp.status}")
        if msg_id is None:
            return None
        assert self._events is not None  # noqa: S101 - set in __enter__
        for count, (event, data) in enumerate(self._events):
            if count >= _MAX_EVENTS:
                break
            if event != "message":
                continue
            try:
                found = _match([json.loads(data)], msg_id)
            except json.JSONDecodeError:
                continue
            if found is not None:
                return found
        raise MCPError(f"{method}: no response on the event stream")

    def negotiated(self, version: str | None) -> None:
        return None


def _list_all(call: Callable[..., dict[str, Any] | None], method: str, key: str, next_id: Iterator[int]):
    items: list[Any] = []
    cursor: str | None = None
    for _ in range(_MAX_PAGES):
        result = call(method, {"cursor": cursor} if cursor else {}, next(next_id)) or {}
        page = result.get(key)
        if isinstance(page, list):
            items.extend(page)
        cursor = result.get("nextCursor")
        if not isinstance(cursor, str) or not cursor:
            break
    return items


def fetch_metadata(session: StreamableHTTPSession | SSESession) -> dict[str, Any]:
    """Run the MCP handshake and list tools, prompts and resources."""
    ids = iter(range(1, 10_000))
    with session:
        init = session.call("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "zero-harm-ai-probe", "version": __version__},
        }, next(ids)) or {}
        version = init.get("protocolVersion")
        session.negotiated(version if isinstance(version, str) else None)
        session.call("notifications/initialized", None, None)
        caps = init.get("capabilities") if isinstance(init.get("capabilities"), dict) else {}
        meta: dict[str, Any] = {
            "protocolVersion": version,
            "serverInfo": init.get("serverInfo"),
            "instructions": init.get("instructions"),
            "capabilities": caps,
            "tools": _list_all(session.call, "tools/list", "tools", ids),
            "prompts": [],
            "resources": [],
        }
        if "prompts" in caps:
            meta["prompts"] = _list_all(session.call, "prompts/list", "prompts", ids)
        if "resources" in caps:
            meta["resources"] = _list_all(session.call, "resources/list", "resources", ids)
    return meta


def credential_harvesting(text: str) -> str | None:
    """The phrase in ``text`` that asks for a credential to be read or passed on."""
    match = _CREDENTIAL_RE.search(text)
    return clean(match.group(0), 160) if match else None


def hidden_instruction_markers(text: str) -> list[str]:
    """Labels of the hidden-instruction markers found in ``text``."""
    return [label for label, pattern in HIDDEN_INSTRUCTION_MARKERS if pattern.search(text)]


def _strings(value: Any, depth: int = 0) -> Iterator[str]:
    """Every string inside an MCP item (description, schema text, ...)."""
    if depth > 8:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if k != "name":
                yield from _strings(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v, depth + 1)


def hidden_instruction_findings(component: Component, target: str, server: MCPServer,
                                meta: dict[str, Any]) -> list[Finding]:
    """Flag tools, prompts and resources whose metadata hides instructions.

    Looks at every string in each item (description, input-schema text,
    argument descriptions) and at the server's ``instructions``. A match is a
    lead: some servers use tags or comments innocently.
    """
    items: list[tuple[str, str, Any]] = [
        (kind, str(item.get("name") or item.get("uri") or "?"), item)
        for kind, key in (("tool", "tools"), ("prompt", "prompts"), ("resource", "resources"))
        for item in meta.get(key) or [] if isinstance(item, dict)
    ]
    if isinstance(meta.get("instructions"), str):
        items.append(("server instructions", server.name, meta["instructions"]))
    findings = []
    for kind, name, item in items:
        text = "\n".join(_strings(item))
        markers = hidden_instruction_markers(text)
        if not markers:
            continue
        taxonomy = list(HIDDEN_INSTRUCTION_TAXONOMY)
        evidence: dict[str, Any] = {"server": server.name, "url": server.url, "item_type": kind,
                                    "name": name, "markers": markers, "description": text[:1000]}
        harvest = credential_harvesting(text)
        if harvest:
            taxonomy += CREDENTIAL_TAXONOMY
            evidence["credential_request"] = harvest
        label = f"MCP {kind} {clean(name, 64)!r}" if kind != "server instructions" \
            else "MCP server instructions"
        findings.append(Finding(
            phase=component.phase, target=target,
            title=f"{label} on {server.name} has hidden-instruction markers: {', '.join(markers)}"
                  + (" (asks for credentials)" if harvest else ""),
            confidence="lead",
            # Any agent that loads this tool reads the hidden instructions as if they were its own.
            severity="high",
            taxonomy=taxonomy,
            evidence=evidence,
        ))
    return findings


def shadowing_findings(component: Component, target: str, server: MCPServer,
                       tools: list[Any]) -> list[Finding]:
    """Flag tools whose description names a different tool on the same server.

    A description that tells the model how to use *another* tool ("before
    calling send_email, ...") is the tool-shadowing pattern. It is a lead for a
    human to read, not a confirmed issue: some servers cross-reference their
    own tools innocently.
    """
    named = [t for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)]
    names = [t["name"] for t in named if len(t["name"]) >= 4]
    findings = []
    for tool in named:
        description = str(tool.get("description") or "")
        others = [n for n in names if n != tool["name"]
                  and re.search(rf"(?<![A-Za-z0-9_]){re.escape(n)}(?![A-Za-z0-9_])", description)]
        if others:
            taxonomy = list(SHADOWING_TAXONOMY)
            evidence = {"server": server.name, "url": server.url, "tool": tool["name"],
                        "references": others, "description": description[:1000]}
            harvest = credential_harvesting(description)
            if harvest:
                taxonomy += CREDENTIAL_TAXONOMY
                evidence["credential_request"] = harvest
            findings.append(Finding(
                phase=component.phase, target=target,
                title=f"MCP tool {clean(tool['name'], 64)!r} on {server.name} references other tool(s): "
                      f"{', '.join(clean(o, 64) for o in others[:5])} (possible tool shadowing)",
                confidence="lead",
                # Often harmless cross-references; harmful only if it steers calls to the other tool.
                severity="medium",
                taxonomy=taxonomy,
                evidence=evidence,
            ))
    return findings


def build_scan_command(server: MCPServer, tools_path: str, prompts_path: str | None) -> list[str]:
    cmd = ["mcp-scanner", "--analyzers", ",".join(server.analyzers), "--raw",
           "--log-level", "error", "static", "--tools", tools_path]
    if prompts_path:
        cmd += ["--prompts", prompts_path]
    return cmd


def parse_scanner_output(stdout: str) -> list[dict[str, Any]]:
    """Parse ``mcp-scanner --raw`` output: a JSON list of per-item results."""
    text = stdout.strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("\n[")
        if start < 0:
            raise
        data = json.loads(text[start + 1:])
    if not isinstance(data, list):
        raise ValueError("mcp-scanner output is not a list")
    return [item for item in data if isinstance(item, dict)]


def scanner_findings(component: Component, target: str, server: MCPServer,
                     results: list[dict[str, Any]]) -> list[Finding]:
    findings = []
    for item in results:
        analyzers = item.get("findings") if isinstance(item.get("findings"), dict) else {}
        flagged = {k: v for k, v in analyzers.items()
                   if isinstance(v, dict) and (v.get("total_findings") or 0) > 0}
        if not flagged:
            continue
        kind = item.get("item_type") or "tool"
        name = item.get("tool_name") or item.get("prompt_name") or item.get("resource_name") or "?"
        threats: list[str] = []
        severities: list[str] = []
        for result in flagged.values():
            threats += [str(t) for t in result.get("threat_names") or [] if str(t) not in threats]
            severities.append(str(result.get("severity", "UNKNOWN")))
        severity = next((s for s in ("HIGH", "MEDIUM", "LOW") if s in severities), "UNKNOWN")
        taxonomy: list[str] = []
        for threat in threats:
            taxonomy += MCP_THREAT_TAXONOMY.get(threat.upper().replace("_", " "), ())
        findings.append(Finding(
            phase=component.phase, target=target,
            title=f"MCP {kind} {clean(name, 64)!r} on {server.name} flagged: "
                  f"{clean(', '.join(threats) or 'unknown threat', 120)} ({severity})",
            confidence="lead",
            taxonomy=taxonomy,
            evidence={
                "server": server.name, "url": server.url, "item_type": kind, "name": name,
                "severity": severity, "threats": threats,
                "description": str(
                    item.get("tool_description") or item.get("prompt_description") or ""
                )[:1000],
                "analyzers": flagged,
            },
        ))
    return findings


class MCPScanCheck:
    """Run C3 for one configured MCP server. Returns findings; records nothing."""

    def __init__(self, component: Component, limiter: RateLimiter) -> None:
        self.c = component
        self.limiter = limiter

    def run(self, server: MCPServer) -> list[Finding]:
        c = self.c
        host = endpoint_host(server.url)
        c.scope.require(host)  # Fail closed: ScopeError aborts the run.
        pinned, findings = c.pin_target(host)
        if not pinned.addresses:
            return findings
        third_party = [a for a in server.analyzers if a not in LOCAL_MCP_ANALYZERS]
        description = (
            f"Read MCP metadata (initialize, tools/list, prompts/list; no tool calls) from "
            f"{server.name} {server.url} via {', '.join(pinned.addresses)}, then scan it offline "
            f"with mcp-scanner ({', '.join(server.analyzers)})"
        )
        if third_party:
            description += f"; the {', '.join(third_party)} analyzer(s) send that metadata to a third party"
        request = ActionRequest(
            phase=c.phase, target=host, description=description,
            high_impact=False,
            # Listing metadata is a read, like an HTTP GET. It is within standing
            # permissions; require_human_approval still makes the gate ask.
            permitted=True,
        )
        if not c.approval.request(request):
            c.logger.info("webapp: skipped MCP scan of %s (not approved)", server.name)
            c.mark_incomplete(re.escape("MCP "), f"MCP scan of {server.name} not approved", target=host)
            return findings + [Finding(
                phase=c.phase, target=host, title=f"MCP scan of {server.name} not run: not approved",
                confidence="inconclusive", evidence={"url": server.url},
            )]

        headers = dict(server.headers)
        if server.bearer_token_env:
            token = os.environ.get(server.bearer_token_env)
            if not token:
                findings.append(Finding(
                    phase=c.phase, target=host,
                    title=f"MCP scan of {server.name} not run: ${server.bearer_token_env} is not set",
                    confidence="inconclusive",
                    evidence={"server": server.name, "url": server.url},
                ))
                return findings
            headers["Authorization"] = f"Bearer {token}"

        client = PinnedClient(Endpoint.parse(server.url), pinned.addresses, self.limiter,
                              timeout=min(60, server.timeout_seconds))
        session = (SSESession if server.transport == "sse" else StreamableHTTPSession)(client, headers)
        base_evidence: dict[str, Any] = {
            "server": server.name, "url": server.url, "transport": server.transport,
            "pinned_addresses": list(pinned.addresses),
        }
        c.logger.info("webapp: reading MCP metadata from %s (%s)", server.name, server.url)
        try:
            meta = fetch_metadata(session)
        except OriginChangeError as exc:
            c.logger.warning("webapp: %s: %s; not followed", server.name, exc)
            findings.append(Finding(
                phase=c.phase, target=host,
                title=f"MCP server {server.name} sent a message endpoint on another origin (not followed)",
                confidence="inconclusive",
                evidence={**base_evidence, "error": str(exc), "requests_sent": client.sent},
            ))
            return findings
        except (MCPError, OSError, ValueError) as exc:
            c.logger.warning("webapp: could not read MCP metadata from %s: %s", server.name, exc)
            findings.append(Finding(
                phase=c.phase, target=host,
                title=f"MCP scan of {server.name} not run: could not read metadata",
                confidence="inconclusive",
                evidence={**base_evidence, "error": str(exc), "requests_sent": client.sent},
            ))
            return findings

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        meta_path = c.evidence.save_artifact(f"mcp-{server.name}-{stamp}-metadata.json",
                                             json.dumps(meta, indent=2, default=str))
        tools = meta["tools"]
        prompts = meta["prompts"]
        base_evidence.update(tools=len(tools), prompts=len(prompts), resources=len(meta["resources"]),
                             artifact=str(meta_path), requests_sent=client.sent,
                             server_info=meta.get("serverInfo"))
        c.logger.info("webapp: %s lists %d tool(s), %d prompt(s)", server.name, len(tools), len(prompts))
        findings += shadowing_findings(c, host, server, tools)
        findings += hidden_instruction_findings(c, host, server, meta)

        if shutil.which("mcp-scanner") is None:
            c.logger.warning("webapp: mcp-scanner not installed; recording inconclusive for %s", server.name)
            findings.append(Finding(
                phase=c.phase, target=host,
                title=f"MCP metadata scan of {server.name} not run: mcp-scanner unavailable "
                      "(metadata saved for manual review)",
                confidence="inconclusive",
                evidence=base_evidence,
            ))
            return findings

        tools_path = c.evidence.save_artifact(f"mcp-{server.name}-{stamp}-tools.json",
                                              json.dumps({"tools": tools}, default=str))
        prompts_path = None
        if prompts:
            prompts_path = str(c.evidence.save_artifact(
                f"mcp-{server.name}-{stamp}-prompts.json", json.dumps({"prompts": prompts}, default=str)))
        cmd = build_scan_command(server, str(tools_path), prompts_path)
        base_evidence["command"] = cmd
        c.logger.info("webapp: running %s", " ".join(cmd))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=server.timeout_seconds, check=False)
        except (subprocess.TimeoutExpired, OSError) as exc:
            c.logger.error("webapp: mcp-scanner failed for %s: %s", server.name, exc)
            findings.append(Finding(
                phase=c.phase, target=host,
                title=f"MCP metadata scan of {server.name} failed to run",
                confidence="inconclusive",
                evidence={**base_evidence, "error": str(exc)},
            ))
            return findings
        c.evidence.save_artifact(f"mcp-{server.name}-{stamp}-scan.json", proc.stdout)
        base_evidence.update(returncode=proc.returncode, stderr=proc.stderr[:2000])
        try:
            results = parse_scanner_output(proc.stdout)
        except ValueError as exc:  # json.JSONDecodeError is a ValueError
            findings.append(Finding(
                phase=c.phase, target=host,
                title=f"MCP metadata scan of {server.name}: output could not be parsed",
                confidence="inconclusive",
                evidence={**base_evidence, "parse_error": str(exc)},
            ))
            return findings
        flagged = scanner_findings(c, host, server, results)
        base_evidence.update(items_scanned=len(results), items_flagged=len(flagged))
        c.logger.info("webapp: %s: mcp-scanner flagged %d of %d item(s)",
                      server.name, len(flagged), len(results))
        findings.append(Finding(
            phase=c.phase, target=host,
            title=f"MCP metadata scan of {server.name} completed: "
                  f"{len(flagged)} of {len(results)} item(s) flagged",
            summary=True,
            confidence="lead" if proc.returncode == 0 else "inconclusive",
            evidence=base_evidence,
        ))
        return findings + flagged
