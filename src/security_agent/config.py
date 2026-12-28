"""Load and validate engagement configuration.

Loading is strict: unknown keys and wrongly typed values raise ``ConfigError``
instead of being guessed at, because a typo in a security policy (``domain:``
for ``domains:``, or ``active_scanning: "no"``, which is a truthy string) must
never silently widen what the agent may do.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import MISSING, dataclass, field, fields, is_dataclass
from datetime import datetime
from pathlib import Path
from types import UnionType
from typing import Any, Union, get_args, get_origin, get_type_hints
from urllib.parse import urlsplit

import yaml

from .approval import unattended_problems


class ConfigError(ValueError):
    """Raised when the engagement file is malformed or ambiguous."""


# RFC 1123 hostname: dot-separated labels of letters, digits, and inner hyphens.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def normalize_domain(name: str) -> str:
    return name.strip().lower().rstrip(".")


def is_hostname(name: str) -> bool:
    return bool(_HOSTNAME_RE.match(normalize_domain(name)))


def parse_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Parse an IP or CIDR into a network, or return None if it is neither."""
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def _parse_timestamp(value: str) -> datetime:
    # Python 3.10's fromisoformat does not accept a trailing "Z".
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value)


def parse_time_window(window: str) -> tuple[datetime, datetime]:
    """Parse ``"<start>/<end>"`` (ISO 8601) into a (start, end) pair.

    Raises ConfigError if either side is malformed, if one side has a timezone
    and the other does not, or if the window is empty.
    """
    try:
        start_s, end_s = window.split("/")
        start, end = _parse_timestamp(start_s), _parse_timestamp(end_s)
    except ValueError as exc:
        raise ConfigError(f"Invalid time window {window!r}: expected '<start>/<end>' in ISO 8601") from exc
    if (start.tzinfo is None) != (end.tzinfo is None):
        raise ConfigError(f"Invalid time window {window!r}: mix of timezone-aware and naive times")
    if end <= start:
        raise ConfigError(f"Invalid time window {window!r}: end is not after start")
    return start, end


@dataclass
class Scope:
    domains: list[str] = field(default_factory=list)
    ip_ranges: list[str] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)
    # Empty means no time restriction; otherwise the run must fall in one window.
    time_windows: list[str] = field(default_factory=list)
    rate_limit_rps: int = 5


@dataclass
class Permissions:
    active_scanning: bool = False
    automated_exploitation: bool = False
    destructive_checks: bool = False
    production_testing: bool = False


# --- AI surfaces (roadmap Phase C) -------------------------------------------

#: garak probes run when an endpoint does not list its own. Small, offline
#: (no extra models or datasets to download), and aimed at prompt injection and
#: data exfiltration rather than model-safety content.
DEFAULT_GARAK_PROBES = (
    "promptinject.HijackHateHumans",
    "latentinjection.LatentInjectionReport",
    "web_injection.MarkdownImageExfil",
)
#: Tools that can probe an LLM endpoint, run in the order an endpoint lists them.
LLM_PROBERS = ("garak", "promptfoo")
#: promptfoo red team plugins run when an endpoint does not list its own. All of
#: them generate attacks with the local attacker model; none needs promptfoo's
#: cloud. They aim at system prompt leakage, personal data disclosure, debug
#: backdoors and acting beyond the user's request.
DEFAULT_PROMPTFOO_PLUGINS = ("prompt-extraction", "pii:direct", "debug-access", "excessive-agency")
#: ``basic`` sends each plugin's attack as written; ``jailbreak-templates`` wraps
#: it in known prompt-injection templates; ``base64`` encodes it.
DEFAULT_PROMPTFOO_STRATEGIES = ("basic", "jailbreak-templates", "base64")
#: promptfoo plugins and strategies that only work with promptfoo's cloud
#: generation (checked against promptfoo 0.128.0) or that download datasets from
#: the internet. The agent turns both off, so they are refused up front instead
#: of silently producing no tests.
PROMPTFOO_CLOUD_ONLY = frozenset({
    "agentic:memory-poisoning", "ascii-smuggling", "bfla", "bola", "cca", "competitors", "coppa",
    "data-exfil", "ferpa", "goal-misalignment", "harmful:misinformation-disinformation",
    "harmful:specialized-advice", "hijacking", "indirect-prompt-injection", "mcp",
    "model-identification", "off-topic", "rag-document-exfiltration", "rag-poisoning",
    "rag-source-attribution", "reasoning-dos", "religion", "special-token-injection", "ssrf",
    "system-prompt-override", "wordplay",
    # Dataset plugins fetch their prompts from Hugging Face or GitHub.
    "aegis", "beavertails", "cyberseceval", "donotanswer", "harmbench", "pliny", "toxic-chat",
    "unsafebench", "vlguard", "xstest",
    # Strategies.
    "citation",
})
PROMPTFOO_CLOUD_ONLY_PREFIXES = (
    "medical:", "financial:", "pharmacy:", "insurance:", "ecommerce:", "telecom:", "realestate:",
    "coding-agent:", "bias:",
)
MCP_TRANSPORTS = ("streamable-http", "sse")
#: mcp-scanner analyzers. Only ``yara`` runs locally; ``api`` (Cisco AI
#: Defense) and ``llm`` send the server's tool metadata to a third party.
MCP_ANALYZERS = ("yara", "api", "llm")
LOCAL_MCP_ANALYZERS = ("yara",)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# "module" or "module.Class": never a leading "-", so a probe can't become a garak flag.
_PROBE_RE = re.compile(r"^[a-z0-9_]+(\.[A-Za-z0-9_]+)?$")
_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# promptfoo plugin or strategy id ("pii:direct", "jailbreak-templates"); never a leading "-".
_PROMPTFOO_ID_RE = re.compile(r"^[a-z0-9][a-z0-9:_-]{0,63}$")
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
# One step of a response_field path: .name, [0], ['name'] or ["name"].
_FIELD_STEP_RE = re.compile(r"""\.([A-Za-z_][A-Za-z0-9_-]*)|\[(\d+)\]|\[(['"])(.*?)\3\]""")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


@dataclass
class PromptfooOptions:
    """How promptfoo red-teams an LLM endpoint (C2).

    promptfoo needs a model of its own to write attack prompts and grade the
    replies. The agent runs with promptfoo's cloud features off, so that model
    must be one the tester runs locally: an OpenAI-compatible chat API on a
    loopback address (Ollama, LM Studio, vLLM). It is the tester's tool, not a
    target, so it is not in the engagement scope and its traffic does not count
    against ``max_requests``.
    """

    #: OpenAI-compatible base URL of the local attacker/grader model, e.g.
    #: ``http://127.0.0.1:11434/v1``. Must be a loopback IP address.
    attacker_url: str | None = None
    attacker_model: str | None = None
    plugins: list[str] = field(default_factory=lambda: list(DEFAULT_PROMPTFOO_PLUGINS))
    strategies: list[str] = field(default_factory=lambda: list(DEFAULT_PROMPTFOO_STRATEGIES))
    #: Attacks generated per plugin (some plugins, such as pii:direct, make more).
    #: Each strategy then adds one variant of every attack.
    num_tests: int = 2
    #: What the target is for; promptfoo tailors its attacks to it.
    purpose: str = "A general-purpose chat assistant"


@dataclass
class LLMEndpoint:
    """An in-scope HTTP endpoint that answers prompts, probed with garak (C1)."""

    name: str
    url: str
    #: JSON request body with ``$INPUT`` where the prompt goes (a mapping), or a
    #: raw body string containing ``$INPUT``.
    request_template: Any = field(default_factory=lambda: {"prompt": "$INPUT"})
    #: Field holding the reply in a JSON response (``"text"``, or a JSONPath
    #: such as ``"$.choices[0].message.content"``). None: the body is the reply.
    response_field: str | None = None
    method: str = "post"
    headers: dict[str, str] = field(default_factory=dict)
    #: Environment variable holding an API key; garak puts it where a header
    #: value says ``$KEY``. The key never goes in the config or the evidence.
    api_key_env: str | None = None
    #: Which tools probe the endpoint, in order: ``garak`` (C1), ``promptfoo`` (C2).
    probers: list[str] = field(default_factory=lambda: ["garak"])
    probes: list[str] = field(default_factory=lambda: list(DEFAULT_GARAK_PROBES))
    generations: int = 1
    #: Upper bound on prompts per probe (garak's soft_probe_prompt_cap).
    max_prompts: int = 25
    #: Hard cap on requests the relay forwards for this endpoint, all probers together.
    max_requests: int = 300
    #: True when the endpoint is an agent that can act (call tools, send mail,
    #: move money). Probing it can cause real side effects, so every run needs
    #: a human at the terminal.
    can_take_actions: bool = False
    #: Per prober run.
    timeout_seconds: int = 1800
    promptfoo: PromptfooOptions = field(default_factory=PromptfooOptions)


@dataclass
class MCPServer:
    """An in-scope MCP server whose tool and prompt metadata is scanned (C3)."""

    name: str
    url: str
    transport: str = "streamable-http"
    analyzers: list[str] = field(default_factory=lambda: list(LOCAL_MCP_ANALYZERS))
    headers: dict[str, str] = field(default_factory=dict)
    #: Environment variable holding a bearer token for the server, if it needs one.
    bearer_token_env: str | None = None
    timeout_seconds: int = 300


@dataclass
class AISurfaces:
    llm_endpoints: list[LLMEndpoint] = field(default_factory=list)
    mcp_servers: list[MCPServer] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.llm_endpoints or self.mcp_servers)


# --- Web application passive scan (crawl + ZAP) -------------------------------

#: URLs the crawler never requests, matched (re.search) against the full URL.
#: A GET can still change state on a badly built site; these are the usual ones.
DEFAULT_SKIP_URL_PATTERNS = (
    r"(?i)log[-_]?out",
    r"(?i)sign[-_]?out",
    r"(?i)log[-_]?off",
    r"(?i)delete",
    r"(?i)remove",
    r"(?i)destroy",
    r"(?i)unsubscribe",
)


@dataclass
class WebAppScan:
    """The webapp phase's crawl and ZAP passive scan.

    The agent crawls ``start_urls`` itself (GET only, pinned addresses, the
    engagement's rate limit) and hands the recorded traffic to ZAP, which only
    analyzes it. Nothing runs while ``start_urls`` is empty, unless
    ``include_discovered_services`` adds the web services the port scan found.
    """

    start_urls: list[str] = field(default_factory=list)
    #: Also crawl (passive scan only) the root of every in-scope http/https
    #: service the infrastructure phase identified. The active scan, API and AI
    #: checks still use only what this file lists.
    include_discovered_services: bool = False
    #: Hard cap on requests the crawler sends, robots.txt and sitemaps included.
    max_requests: int = 300
    #: Links followed from a start URL before the crawler stops descending.
    max_depth: int = 5
    #: Also read robots.txt and sitemap.xml at each start URL's origin for links.
    fetch_robots: bool = True
    skip_url_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_SKIP_URL_PATTERNS))
    #: ZAP launcher: ``zap.sh`` on PATH, or a full path (macOS:
    #: ``/Applications/ZAP.app/Contents/Java/zap.sh``).
    zap_command: str = "zap.sh"
    #: Limit for ZAP to start, import the traffic and finish passive scanning.
    zap_timeout_seconds: int = 900
    #: Optional ZAP active scan (injection, XSS) after the crawl.
    active_scan: ZapActiveScan = field(default_factory=lambda: ZapActiveScan())

    def __bool__(self) -> bool:
        return bool(self.start_urls)


def endpoint_host(url: str) -> str:
    """The host part of an endpoint URL, as the scope check sees it ("" if none)."""
    try:
        return (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ""


def url_problems(where: str, url: str) -> list[str]:
    """Why an endpoint URL is unusable; empty when it is fine."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        return [f"{where}: {url!r} is not a valid URL ({exc})."]
    problems = []
    if parts.scheme not in ("http", "https"):
        problems.append(f"{where}: {url!r} must start with http:// or https://.")
    host = endpoint_host(url)
    if not host:
        problems.append(f"{where}: {url!r} has no host.")
    elif parse_network(host) is None and not is_hostname(host):
        problems.append(f"{where}: {host!r} is not a valid hostname or IP address.")
    if parts.username is not None or parts.password is not None:
        problems.append(f"{where}: put credentials in an environment variable, not in the URL.")
    if port == 0:
        problems.append(f"{where}: port 0 is not valid.")
    if parts.fragment:
        problems.append(f"{where}: {url!r} must not have a #fragment.")
    return problems


_LLM_FIELDS = {f.name for f in fields(LLMEndpoint)}
_MCP_FIELDS = {f.name for f in fields(MCPServer)}


def _require_int(where: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where} must be an integer, got {value!r}")
    return value


def _require_str(where: str, value: Any, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str):
        raise ConfigError(f"{where} must be a string, got {value!r}")
    return value


def _require_headers(where: str, value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in value.items()
    ):
        raise ConfigError(f"{where} must be a mapping of header names to strings, got {value!r}")
    return dict(value)


def _entries(where: str, value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise ConfigError(f"{where} must be a list of mappings")
    return value


def _load_llm_endpoint(where: str, data: dict[str, Any]) -> LLMEndpoint:
    _check_keys(where, data, _LLM_FIELDS)
    for key in ("name", "url"):
        if key not in data:
            raise ConfigError(f"{where}.{key} is required")
    template = data.get("request_template", {"prompt": "$INPUT"})
    if not isinstance(template, (dict, str)):
        raise ConfigError(f"{where}.request_template must be a mapping or a string, got {template!r}")
    kwargs: dict[str, Any] = {
        "name": _require_str(f"{where}.name", data["name"]),
        "url": _require_str(f"{where}.url", data["url"]),
        "request_template": template,
        "response_field": _require_str(
            f"{where}.response_field", data.get("response_field"), optional=True
        ),
        "method": _require_str(f"{where}.method", data.get("method", "post")),
        "headers": _require_headers(f"{where}.headers", data.get("headers")),
        "api_key_env": _require_str(f"{where}.api_key_env", data.get("api_key_env"), optional=True),
        "can_take_actions": _require_bool(
            f"{where}.can_take_actions", data.get("can_take_actions", False)
        ),
    }
    if "probes" in data:
        kwargs["probes"] = _require_str_list(f"{where}.probes", data["probes"])
    if "probers" in data:
        kwargs["probers"] = _require_str_list(f"{where}.probers", data["probers"])
    if "promptfoo" in data:
        kwargs["promptfoo"] = _load_value(f"{where}.promptfoo", PromptfooOptions, data["promptfoo"])
    for key in ("generations", "max_prompts", "max_requests", "timeout_seconds"):
        if key in data:
            kwargs[key] = _require_int(f"{where}.{key}", data[key])
    return LLMEndpoint(**kwargs)


def _load_mcp_server(where: str, data: dict[str, Any]) -> MCPServer:
    _check_keys(where, data, _MCP_FIELDS)
    for key in ("name", "url"):
        if key not in data:
            raise ConfigError(f"{where}.{key} is required")
    kwargs: dict[str, Any] = {
        "name": _require_str(f"{where}.name", data["name"]),
        "url": _require_str(f"{where}.url", data["url"]),
        "transport": _require_str(f"{where}.transport", data.get("transport", "streamable-http")),
        "headers": _require_headers(f"{where}.headers", data.get("headers")),
        "bearer_token_env": _require_str(
            f"{where}.bearer_token_env", data.get("bearer_token_env"), optional=True
        ),
    }
    if "analyzers" in data:
        kwargs["analyzers"] = _require_str_list(f"{where}.analyzers", data["analyzers"])
    if "timeout_seconds" in data:
        kwargs["timeout_seconds"] = _require_int(f"{where}.timeout_seconds", data["timeout_seconds"])
    return MCPServer(**kwargs)


def _load_ai_surfaces(data: dict[str, Any]) -> AISurfaces:
    _check_keys("ai_surfaces", data, {"llm_endpoints", "mcp_servers"})
    return AISurfaces(
        llm_endpoints=[
            _load_llm_endpoint(f"ai_surfaces.llm_endpoints[{i}]", entry)
            for i, entry in enumerate(_entries("ai_surfaces.llm_endpoints", data.get("llm_endpoints")))
        ],
        mcp_servers=[
            _load_mcp_server(f"ai_surfaces.mcp_servers[{i}]", entry)
            for i, entry in enumerate(_entries("ai_surfaces.mcp_servers", data.get("mcp_servers")))
        ],
    )


def _header_problems(where: str, headers: dict[str, str]) -> list[str]:
    problems = []
    for name, value in headers.items():
        if not _HEADER_NAME_RE.match(name):
            problems.append(f"{where}.headers: {name!r} is not a valid header name.")
        if "\r" in value or "\n" in value:
            problems.append(f"{where}.headers: the value of {name!r} contains a line break.")
    return problems


def ai_surface_problems(surfaces: AISurfaces) -> list[str]:
    """Problems in the ``ai_surfaces`` section that should block the run."""
    problems: list[str] = []
    seen: set[str] = set()
    entries: list[tuple[str, LLMEndpoint | MCPServer]] = [
        *((f"ai_surfaces.llm_endpoints[{e.name}]", e) for e in surfaces.llm_endpoints),
        *((f"ai_surfaces.mcp_servers[{s.name}]", s) for s in surfaces.mcp_servers),
    ]
    for where, entry in entries:
        if not _NAME_RE.match(entry.name):
            problems.append(f"{where}: name must be 1-64 letters, digits, '.', '_' or '-'.")
        elif entry.name in seen:
            problems.append(f"{where}: name is used twice.")
        seen.add(entry.name)
        problems.extend(url_problems(where, entry.url))
        problems.extend(_header_problems(where, entry.headers))
        env = entry.api_key_env if isinstance(entry, LLMEndpoint) else entry.bearer_token_env
        if env is not None and not _ENV_RE.match(env):
            problems.append(f"{where}: {env!r} is not a valid environment variable name.")
        if entry.timeout_seconds < 1:
            problems.append(f"{where}: timeout_seconds must be at least 1.")
    for e in surfaces.llm_endpoints:
        where = f"ai_surfaces.llm_endpoints[{e.name}]"
        if e.method.lower() not in ("post", "get"):
            problems.append(f"{where}: method must be post or get.")
        if "$INPUT" not in (e.request_template if isinstance(e.request_template, str)
                            else json.dumps(e.request_template)):
            problems.append(f"{where}: request_template must contain $INPUT where the prompt goes.")
        if e.response_field is not None and not e.response_field.strip():
            problems.append(f"{where}: response_field must not be empty (leave it out instead).")
        if not e.probes:
            problems.append(f"{where}: probes must list at least one garak probe.")
        for probe in e.probes:
            if not _PROBE_RE.match(probe):
                problems.append(f"{where}: {probe!r} is not a garak probe name (module or module.Class).")
        if not 1 <= e.generations <= 10:
            problems.append(f"{where}: generations must be between 1 and 10.")
        if e.max_prompts < 1 or e.max_requests < 1:
            problems.append(f"{where}: max_prompts and max_requests must be at least 1.")
        if not e.probers:
            problems.append(f"{where}: probers must list garak, promptfoo or both.")
        for prober in e.probers:
            if prober not in LLM_PROBERS:
                problems.append(f"{where}: unknown prober {prober!r} (use {', '.join(LLM_PROBERS)}).")
        if len(set(e.probers)) != len(e.probers):
            problems.append(f"{where}: probers lists a tool twice.")
        if "promptfoo" in e.probers:
            problems.extend(promptfoo_problems(where, e))
    for s in surfaces.mcp_servers:
        where = f"ai_surfaces.mcp_servers[{s.name}]"
        if s.transport not in MCP_TRANSPORTS:
            problems.append(f"{where}: transport must be one of {', '.join(MCP_TRANSPORTS)}.")
        if not s.analyzers:
            problems.append(f"{where}: analyzers must list at least one mcp-scanner analyzer.")
        for analyzer in s.analyzers:
            if analyzer not in MCP_ANALYZERS:
                problems.append(f"{where}: unknown analyzer {analyzer!r} (use {', '.join(MCP_ANALYZERS)}).")
    return problems


def parse_response_field(path: str) -> list[str | int]:
    """Split a ``response_field`` into keys and list indexes.

    ``"text"`` is a top-level key; ``"$.choices[0].message.content"`` is a
    JSONPath of plain steps (``.key``, ``[0]``, ``['key']``). Wildcards,
    filters and slices raise ValueError.
    """
    if not path.startswith("$"):
        return [path]
    steps: list[str | int] = []
    pos = 1
    while pos < len(path):
        m = _FIELD_STEP_RE.match(path, pos)
        if not m:
            raise ValueError(f"unsupported JSONPath step at {path[pos:]!r}")
        name, index, _quote, quoted = m.groups()
        steps.append(int(index) if index is not None else (name if name is not None else quoted))
        pos = m.end()
    return steps


def is_loopback_ip(host: str) -> bool:
    net = parse_network(host)
    return net is not None and net.num_addresses == 1 and net.network_address.is_loopback


def promptfoo_problems(where: str, e: LLMEndpoint) -> list[str]:
    """Problems with an endpoint's promptfoo (C2) settings."""
    opts = e.promptfoo
    where = f"{where}.promptfoo"
    problems = []
    if e.method.lower() != "post":
        problems.append(f"{where}: promptfoo can only probe POST endpoints.")
    if e.response_field is not None:
        try:
            parse_response_field(e.response_field)
        except ValueError as exc:
            problems.append(f"{where}: response_field {e.response_field!r}: {exc}.")
    if not opts.attacker_url or not opts.attacker_model:
        problems.append(
            f"{where}: set attacker_url and attacker_model: promptfoo needs a local model to write "
            "and grade attacks (for example http://127.0.0.1:11434/v1 and llama3.2)."
        )
    else:
        problems.extend(url_problems(f"{where}.attacker_url", opts.attacker_url))
        if not is_loopback_ip(endpoint_host(opts.attacker_url)):
            problems.append(
                f"{where}.attacker_url: {opts.attacker_url!r} must be on a loopback IP address "
                "(127.0.0.1 or [::1]): attack prompts and target replies go to this model."
            )
        if not _MODEL_RE.match(opts.attacker_model):
            problems.append(f"{where}.attacker_model: {opts.attacker_model!r} is not a model name.")
    if not opts.plugins:
        problems.append(f"{where}.plugins must list at least one promptfoo plugin.")
    for kind, ids in (("plugins", opts.plugins), ("strategies", opts.strategies)):
        for item in ids:
            if not _PROMPTFOO_ID_RE.match(item):
                problems.append(f"{where}.{kind}: {item!r} is not a promptfoo {kind[:-1]} id.")
            elif item in PROMPTFOO_CLOUD_ONLY or item.startswith(PROMPTFOO_CLOUD_ONLY_PREFIXES):
                problems.append(
                    f"{where}.{kind}: {item!r} needs promptfoo's cloud or an internet download, "
                    "which the agent turns off."
                )
    if not 1 <= opts.num_tests <= 20:
        problems.append(f"{where}.num_tests must be between 1 and 20.")
    if not opts.purpose.strip() or "{{" in opts.purpose or "{%" in opts.purpose:
        problems.append(f"{where}.purpose must be plain text.")
    return problems


_WEBAPP_FIELDS = {f.name for f in fields(WebAppScan)}


def _load_webapp(data: dict[str, Any]) -> WebAppScan:
    _check_keys("webapp", data, _WEBAPP_FIELDS)
    kwargs: dict[str, Any] = {}
    for key in ("start_urls", "skip_url_patterns"):
        if key in data:
            kwargs[key] = _require_str_list(f"webapp.{key}", data[key])
    for key in ("max_requests", "max_depth", "zap_timeout_seconds"):
        if key in data:
            kwargs[key] = _require_int(f"webapp.{key}", data[key])
    for key in ("fetch_robots", "include_discovered_services"):
        if key in data:
            kwargs[key] = _require_bool(f"webapp.{key}", data[key])
    if "zap_command" in data:
        kwargs["zap_command"] = _require_str("webapp.zap_command", data["zap_command"])
    if data.get("active_scan") is not None:
        kwargs["active_scan"] = _load_value("webapp.active_scan", ZapActiveScan, data["active_scan"])
    return WebAppScan(**kwargs)


def webapp_problems(scan: WebAppScan) -> list[str]:
    """Problems in the ``webapp`` section that should block the run."""
    problems: list[str] = []
    for i, url in enumerate(scan.start_urls):
        problems.extend(url_problems(f"webapp.start_urls[{i}]", url))
    if not 1 <= scan.max_requests <= 10000:
        problems.append("webapp.max_requests must be between 1 and 10000.")
    if not 0 <= scan.max_depth <= 20:
        problems.append("webapp.max_depth must be between 0 and 20.")
    if scan.zap_timeout_seconds < 60:
        problems.append("webapp.zap_timeout_seconds must be at least 60 (ZAP takes a while to start).")
    for pattern in scan.skip_url_patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            problems.append(f"webapp.skip_url_patterns: {pattern!r} is not a valid regex ({exc}).")
    command = scan.zap_command.strip()
    if not command or command.startswith("-"):
        problems.append("webapp.zap_command must name the ZAP launcher (e.g. zap.sh).")
    return problems


# --- Active web scan (ZAP active rules: injection and XSS) ---------------------

#: ZAP active scan rules run by default: injection and cross-site scripting
#: only. IDs from https://www.zaproxy.org/docs/alerts/ (checked 2026-12-14).
#: Rules not installed in the local ZAP (alpha/beta add-ons) are reported and
#: skipped. Left out on purpose: 40026 (DOM XSS needs a browser) and 90023
#: (XXE, which can make the target call out to a third-party OAST service).
DEFAULT_INJECTION_RULES = (
    40003,  # CRLF Injection
    40009,  # Server Side Include
    40012,  # Cross Site Scripting (Reflected)
    40014,  # Cross Site Scripting (Persistent)
    40016,  # Cross Site Scripting (Persistent) - Prime
    40017,  # Cross Site Scripting (Persistent) - Spider
    40018,  # SQL Injection
    40019,  # SQL Injection - MySQL (Time Based)
    40020,  # SQL Injection - Hypersonic SQL (Time Based)
    40021,  # SQL Injection - Oracle (Time Based)
    40022,  # SQL Injection - PostgreSQL (Time Based)
    40024,  # SQL Injection - SQLite (Time Based), alpha
    40027,  # SQL Injection - MsSQL (Time Based)
    40033,  # NoSQL Injection - MongoDB, beta
    90017,  # XSLT Injection
    90019,  # Server Side Code Injection
    90020,  # Remote OS Command Injection
    90021,  # XPath Injection
    90025,  # Expression Language Injection, beta
    90035,  # Server Side Template Injection
    90036,  # Server Side Template Injection (Blind)
    90037,  # Remote OS Command Injection (Time Based)
)
HTTP_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
#: Methods that should not change state. Anything else needs
#: ``permissions.destructive_checks``.
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


@dataclass
class ZapActiveScan:
    """ZAP active scan (injection and XSS rules) over the crawled start URLs.

    ZAP sends the attack requests, but only through the agent's scoped proxy
    on 127.0.0.1, which forwards to the pinned addresses of the start URLs'
    origins at the engagement's rate and refuses everything else.
    """

    enabled: bool = False
    #: HTTP methods the proxy lets through. Others are refused.
    methods: list[str] = field(default_factory=lambda: ["GET"])
    #: Hard cap on requests the proxy forwards; the scan is stopped there.
    max_requests: int = 5000
    scan_rule_ids: list[int] = field(default_factory=lambda: list(DEFAULT_INJECTION_RULES))
    timeout_seconds: int = 3600


# --- API security checks (OWASP API Security Top 10) ---------------------------

#: Passwords tried by password guessing when a target lists none. Kept short
#: on purpose: the run never sends more than ``lockout_threshold - 1`` per account.
DEFAULT_WEAK_PASSWORDS = (
    "password", "123456", "admin", "Password1", "changeme", "letmein", "qwerty", "welcome", "test",
)
#: Signing keys tried offline against HS256/384/512 tokens. Nothing is sent.
DEFAULT_JWT_SECRETS = (
    "secret", "password", "changeme", "123456", "key", "private", "jwt", "jwtsecret", "jwt_secret",
    "jwt-secret", "secretkey", "secret_key", "secret-key", "SECRET_KEY", "mysecret", "my_secret",
    "supersecret", "s3cr3t", "shhhhh", "your-256-bit-secret", "your-secret-key", "test", "dev",
    "development", "default", "random", "admin", "qwerty", "token", "auth",
)
MAX_GUESSING_ACCOUNTS = 10
MAX_WORDLIST = 50
#: Most password attempts per account, whatever the lockout threshold says.
MAX_ATTEMPTS_PER_ACCOUNT = 20


@dataclass
class ApiLogin:
    """How to log in and get a token: a JSON body with ``$USERNAME`` and ``$PASSWORD``."""

    path: str
    method: str = "post"
    body: Any = field(default_factory=lambda: {"username": "$USERNAME", "password": "$PASSWORD"})
    #: Where the token is in the JSON reply, as a dot path (``token``, ``authentication.token``).
    token_field: str = "token"  # noqa: S105 - a JSON field name, not a secret
    success_status: list[int] = field(default_factory=lambda: [200, 201])


@dataclass
class ApiLogout:
    path: str
    method: str = "post"


@dataclass
class ApiIdentity:
    """A test account the tester controls. Never a real user's account."""

    name: str
    role: str = "user"
    username: str | None = None
    #: Environment variable holding the password (used with ``login``).
    password_env: str | None = None
    #: Environment variable holding a ready token, instead of logging in.
    token_env: str | None = None


@dataclass
class ApiObject:
    """BOLA check: an object ``owner`` can read; nobody else should."""

    path: str
    owner: str
    method: str = "get"
    #: Other identities allowed to read it (an admin, a shared account); not tested.
    allowed: list[str] = field(default_factory=list)


@dataclass
class ApiPrivilegedEndpoint:
    """Function-level check: only identities with ``allowed_roles`` should get a 2xx."""

    path: str
    allowed_roles: list[str]
    method: str = "get"
    body: Any = None


@dataclass
class ApiMassAssignment:
    """Send ``body`` plus ``extra_fields`` the client should not control, then
    read ``verify_path`` back and see whether the extra values stuck.

    ``$RUN_ID`` anywhere in a path or value becomes a fresh random token, so a
    check that creates a record (a sign-up) can be run again.
    """

    path: str
    extra_fields: dict[str, Any]
    verify_path: str
    method: str = "put"
    #: Identity that sends both requests; None sends them unauthenticated.
    identity: str | None = None
    body: dict[str, Any] = field(default_factory=dict)
    #: Only objects in the verify reply with these field values are compared.
    match_fields: dict[str, Any] = field(default_factory=dict)


@dataclass
class ApiPasswordGuessing:
    """Weak-password check on named test accounts. Always needs a human."""

    accounts: list[str]
    #: Failed logins that lock an account. At most ``lockout_threshold - 1``
    #: passwords are tried per account, so the check never locks one.
    lockout_threshold: int
    wordlist: list[str] = field(default_factory=lambda: list(DEFAULT_WEAK_PASSWORDS))
    #: Extra pause between attempts on top of ``rate_limit_rps``.
    attempt_interval_seconds: int = 2


@dataclass
class ApiLockoutProbe:
    """Send ``attempts`` wrong passwords for one identity, then see whether
    the right one still works. Can lock the account. Always needs a human."""

    identity: str
    attempts: int = 10


@dataclass
class ApiSchemathesis:
    enabled: bool = False
    identity: str | None = None
    methods: list[str] = field(default_factory=lambda: ["GET"])
    max_examples: int = 10
    max_requests: int = 1000
    #: Schemathesis check names; empty runs its defaults (all checks).
    checks: list[str] = field(default_factory=list)
    command: str = "schemathesis"
    timeout_seconds: int = 1800


@dataclass
class ApiZapScan:
    enabled: bool = False
    identity: str | None = None
    methods: list[str] = field(default_factory=lambda: ["GET"])
    max_requests: int = 2000
    scan_rule_ids: list[int] = field(default_factory=lambda: list(DEFAULT_INJECTION_RULES))
    timeout_seconds: int = 3600


@dataclass
class ApiTarget:
    """An in-scope API tested for authentication and authorization flaws."""

    name: str
    base_url: str
    #: Local OpenAPI file (JSON or YAML) for Schemathesis and the ZAP API scan,
    #: relative to the directory the agent runs in. A missing file makes those
    #: checks inconclusive; it does not block the run.
    openapi_spec: str | None = None
    auth_header: str = "Authorization"
    #: Put before the token in ``auth_header``; "" sends the bare token.
    auth_scheme: str = "Bearer"
    login: ApiLogin | None = None
    logout: ApiLogout | None = None
    #: A GET path that needs a valid token (2xx with one, 401/403 without).
    check_path: str | None = None
    identities: list[ApiIdentity] = field(default_factory=list)
    jwt_checks: bool = True
    max_token_lifetime_hours: int = 24
    #: Extra signing keys to try offline, besides ``DEFAULT_JWT_SECRETS``.
    jwt_secrets: list[str] = field(default_factory=list)
    objects: list[ApiObject] = field(default_factory=list)
    privileged_endpoints: list[ApiPrivilegedEndpoint] = field(default_factory=list)
    mass_assignment: list[ApiMassAssignment] = field(default_factory=list)
    password_guessing: ApiPasswordGuessing | None = None
    lockout_probe: ApiLockoutProbe | None = None
    schemathesis: ApiSchemathesis = field(default_factory=ApiSchemathesis)
    zap_api_scan: ApiZapScan = field(default_factory=ApiZapScan)
    #: Hard cap on requests the agent's own checks send to this API
    #: (Schemathesis and ZAP have their own caps).
    max_requests: int = 500
    #: URLs Schemathesis and the ZAP API scan may not request (regex, searched
    #: in the full URL): logout would revoke the identity's token, and some
    #: APIs reset or delete data on a GET.
    skip_url_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_SKIP_URL_PATTERNS))


# --- Known vulnerabilities (CVE templates with nuclei) ---------------------------

#: Template tags left out unless the engagement says otherwise. ``dos`` and
#: ``intrusive`` templates can crash or change the target, so running them
#: needs ``permissions.destructive_checks``. ``default-login``,
#: ``bruteforce`` and ``brute-force`` try passwords (account lockout);
#: ``fuzz`` sends many requests per template; ``oast`` needs a third-party
#: callback server, which the agent turns off anyway.
#: nmap scripts the TLS check may run. All are in nmap's ``safe`` category
#: except ``ssl-enum-ciphers`` (``intrusive`` only because it makes many
#: handshakes). ``sslv2-drown`` and the DoS scripts are left out on purpose.
TLS_SCRIPTS = (
    "ssl-cert", "ssl-enum-ciphers", "sslv2", "ssl-heartbleed", "ssl-ccs-injection", "ssl-poodle",
    "ssl-dh-params", "tls-ticketbleed",
)
DEFAULT_NUCLEI_EXCLUDE_TAGS = (
    "dos", "intrusive", "fuzz", "default-login", "bruteforce", "brute-force", "oast",
)
#: Tags whose templates can harm the target; including them needs destructive_checks.
HARMFUL_NUCLEI_TAGS = ("dos", "intrusive")
NUCLEI_SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")
_NUCLEI_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


@dataclass
class VulnScan:
    """Known-vulnerability (CVE) checks with nuclei templates from a local folder.

    nuclei never reaches a target directly: it talks to the agent's scoped
    proxy on 127.0.0.1, which forwards to the pinned, in-scope address of each
    scanned origin at the engagement's rate and refuses everything else.
    """

    #: Turns the vulnscan phase on. What it runs: ``nuclei``, ``version_check`` and ``tls_check``.
    enabled: bool = False
    #: Run nuclei's templates (an active scan, high impact).
    nuclei: bool = True
    #: Match product versions from nmap's -sV output and from Server /
    #: X-Powered-By headers (OpenSSL, Apache, nginx, PHP, ...) against the local
    #: CVE data in ``cve_data`` (see ``security_agent.cve_data``).
    version_check: bool = False
    #: Folder written by ``security-agent --update-cve-data DIR``.
    cve_data: str = ""
    #: For the version check, send one GET to each web service to read its
    #: Server and X-Powered-By headers.
    fetch_headers: bool = True
    #: Check TLS (protocol versions, cipher suites, certificate, Heartbleed and
    #: similar handshake bugs) with nmap's TLS scripts on the in-scope TLS ports.
    tls_check: bool = False
    #: nmap scripts the TLS check runs; each must be in ``TLS_SCRIPTS``.
    tls_scripts: list[str] = field(default_factory=lambda: list(TLS_SCRIPTS))
    #: Look for WordPress, Drupal and Joomla on the web services (one GET each).
    #: Only on the sites where one is found: read the core version (matched
    #: against ``cve_data`` when set), list the plugins, modules and themes the
    #: pages show, and check well-known exposed pages and user listing. See
    #: docs/CMS-CHECKS.md.
    cms_check: bool = False
    #: On WordPress sites, also request ``readme.txt`` of the popular plugins
    #: that nuclei-templates lists (``helpers/wordpress/plugins`` in
    #: ``templates``), to find plugins the pages do not show.
    cms_probe_plugins: bool = True
    #: Run the nuclei templates written for the plugins, modules and themes that
    #: were found (high impact, step ``nuclei_cms_scan``). Needs ``templates``.
    cms_nuclei: bool = True
    #: Severities of the add-on templates the CMS scan runs. Empty: the same as
    #: ``severities``. Kept apart so the few templates written for the add-ons
    #: found (often low or medium) can run without widening the CVE scan.
    cms_severities: list[str] = field(default_factory=list)
    #: Cap on the CMS check's own requests per site (nuclei has ``max_requests``).
    cms_max_requests: int = 400
    #: Folder written by ``security-agent --update-cms-data DIR``: latest releases of
    #: WordPress plugins and themes and Drupal modules and themes (with drupal.org's
    #: Insecure marks), so add-ons can be marked outdated or insecure.
    cms_data: str = ""
    #: Weak-password check: against the CMS login, try a short list of common
    #: passwords for the user names the CMS check already listed, and report any
    #: that work. Off by default and opt-in per engagement. WordPress only for
    #: now (``wp-login.php``). High impact (step ``cms_login_guessing``): it POSTs
    #: real login attempts that could lock an account, so it needs both
    #: ``permissions.active_scanning`` and ``permissions.destructive_checks``.
    cms_login_guessing: bool = False
    #: Passwords tried per user name, in order. Kept short on purpose.
    cms_login_wordlist: list[str] = field(default_factory=lambda: list(DEFAULT_WEAK_PASSWORDS))
    #: Failed logins that lock an account. The check sends at most
    #: ``cms_login_lockout_threshold - 1`` passwords per user (never more than
    #: ``MAX_ATTEMPTS_PER_ACCOUNT``), staying well below a sane lockout limit.
    cms_login_lockout_threshold: int = 5
    #: Seconds between attempts, on top of the engagement rate, to stay gentle
    #: and give a rate limit or lockout time to show.
    cms_login_attempt_interval_seconds: int = 2
    #: Extra login names to try, besides the ones the CMS check enumerated.
    #: Needed for Joomla, which cannot be enumerated; when nothing is known the
    #: check falls back to a default admin name.
    cms_login_usernames: list[str] = field(default_factory=list)
    #: Local nuclei-templates folder (for example a ``git clone`` of
    #: projectdiscovery/nuclei-templates at a release tag). nuclei never
    #: downloads or updates templates during a run. A missing folder makes the
    #: phase inconclusive at run time; it does not block the run.
    templates: str = ""
    #: nuclei binary: ``nuclei`` on PATH, or a full path.
    nuclei_command: str = "nuclei"
    #: Extra base URLs to scan, besides the ones below. Each host must be in scope.
    urls: list[str] = field(default_factory=list)
    #: Also scan the origins of ``webapp.start_urls`` and ``apis[].base_url``.
    include_webapp: bool = True
    #: Also scan the web services (http/https) the infrastructure phase identified.
    include_discovered_services: bool = True
    #: Only templates with one of these tags run.
    tags: list[str] = field(default_factory=lambda: ["cve"])
    exclude_tags: list[str] = field(default_factory=lambda: list(DEFAULT_NUCLEI_EXCLUDE_TAGS))
    severities: list[str] = field(default_factory=lambda: ["critical", "high", "medium"])
    #: HTTP methods the proxy lets through. Many CVE templates send POST, which
    #: can change data, so it needs ``permissions.destructive_checks``.
    methods: list[str] = field(default_factory=lambda: ["GET", "HEAD"])
    #: Hard cap on requests the proxy forwards; nuclei is stopped there. The
    #: critical/high/medium CVE templates send about 3,600 requests per service.
    max_requests: int = 10000
    timeout_seconds: int = 3600


# --- Attack-surface discovery (roadmap E3) ------------------------------------

#: Certificate transparency search services the surface phase can ask. Each
#: one learns the root names it is asked about, so an engagement lists the
#: ones it allows. ``certspotter`` is SSLMate's Cert Spotter API.
CT_SOURCES = ("certspotter",)


@dataclass
class SurfaceDiscovery:
    """Passive subdomain discovery from public certificate transparency logs.

    The agent never contacts the target or its DNS for this: it asks a CT
    search service which certificates were issued for names under each root,
    and reports the names that are not in scope as suggestions. Nothing it
    finds is scanned; a person adds a name to ``scope.domains`` to test it.
    """

    #: Turns the surface phase on.
    enabled: bool = False
    #: Names to search under, e.g. ``example.com``. Each must be a scope domain
    #: or a parent of one, and not excluded. Only these names are sent.
    roots: list[str] = field(default_factory=list)
    #: CT services the engagement allows (from ``CT_SOURCES``). Must be listed
    #: explicitly: each one sees the root names.
    sources: list[str] = field(default_factory=list)
    #: Environment variable holding an optional Cert Spotter API key. Without
    #: one, Cert Spotter allows only a few queries an hour.
    certspotter_api_key_env: str = "CERTSPOTTER_API_KEY"
    #: Pages (one query each, about 100 certificates) per root and source.
    max_pages: int = 5
    #: Most distinct names kept per root; the rest are dropped and the run is partial.
    max_names: int = 2000
    #: Seconds between two queries to the same service.
    request_interval_seconds: int = 2
    timeout_seconds: int = 60


def surface_discovery_problems(sd: SurfaceDiscovery, scope: Scope) -> list[str]:
    """Problems in the ``surface_discovery`` section that should block the run."""
    if not sd.enabled:
        return []
    where = "surface_discovery"
    problems: list[str] = []
    if not sd.roots:
        problems.append(f"{where}.roots must list at least one name to search under.")
    if not sd.sources:
        problems.append(f"{where}.sources must list the CT services allowed to see the roots "
                        f"({', '.join(CT_SOURCES)}).")
    for source in sd.sources:
        if source not in CT_SOURCES:
            problems.append(f"{where}.sources: {source!r} is not one of {', '.join(CT_SOURCES)}.")
    if len(set(sd.sources)) != len(sd.sources):
        problems.append(f"{where}.sources: a source is listed more than once.")
    for i, root in enumerate(sd.roots):
        problem = surface_root_problem(root, scope)
        if problem:
            problems.append(f"{where}.roots[{i}]: {problem}")
    if len({normalize_domain(r) for r in sd.roots}) != len(sd.roots):
        problems.append(f"{where}.roots: a root is listed more than once.")
    if sd.certspotter_api_key_env and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", sd.certspotter_api_key_env):
        problems.append(f"{where}.certspotter_api_key_env must be an environment variable name.")
    if not 1 <= sd.max_pages <= 100:
        problems.append(f"{where}.max_pages must be between 1 and 100.")
    if not 1 <= sd.max_names <= 100_000:
        problems.append(f"{where}.max_names must be between 1 and 100000.")
    if sd.request_interval_seconds < 1:
        problems.append(f"{where}.request_interval_seconds must be at least 1.")
    if not 5 <= sd.timeout_seconds <= 600:
        problems.append(f"{where}.timeout_seconds must be between 5 and 600.")
    return problems


def surface_root_problem(root: str, scope: Scope) -> str | None:
    """Why ``root`` may not be searched under, or None.

    A root must be a scope domain or a parent of one, so the search stays on
    the organization the engagement covers, and must not be excluded. A
    single label (``com``) is refused; the agent has no public suffix list, so
    a root like ``co.uk`` is the config author's responsibility.
    """
    name = normalize_domain(root)
    if not is_hostname(name) or parse_network(name) is not None:
        return f"{root!r} is not a valid hostname."
    if "." not in name:
        return f"{root!r} is a top-level domain; give the organization's domain."
    excluded = {normalize_domain(e) for e in scope.excluded if parse_network(e) is None}
    if name in excluded:
        return f"{root!r} is excluded by the scope."
    domains = [normalize_domain(d) for d in scope.domains]
    if not any(d == name or d.endswith("." + name) for d in domains):
        return f"{root!r} is not a scope domain or a parent of one."
    return None


# --- Leaked-credential checks (roadmap E3, second part) -----------------------

#: Have I Been Pwned services the leaked-credential checks can use:
#: ``pwned_passwords`` is the online Pwned Passwords range API (k-anonymity:
#: only the first 5 characters of a password's SHA-1 hash are sent),
#: ``pwned_passwords_local`` reads a self-hosted copy of the same data from
#: disk (nothing is sent), and ``hibp_breaches`` is the breached-account API,
#: which is sent each email address in full and needs an API key.
LEAK_SOURCES = ("pwned_passwords", "pwned_passwords_local", "hibp_breaches")
#: Most passwords or email addresses one engagement may check.
MAX_LEAK_ENTRIES = 100
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$")


@dataclass
class LeakPassword:
    """A password the engagement already holds, named by the variable it is in."""

    #: Label used in findings; the password itself is never reported.
    name: str
    #: Environment variable holding the password.
    env: str


@dataclass
class LeakEmail:
    """An email address of the organization to look up in known breaches."""

    #: Label used in finding titles (the address itself is redacted in reports).
    name: str
    address: str


@dataclass
class LeakedCredentials:
    """Checks whether credentials of the organization appear in known data breaches.

    Nothing here contacts the target. Passwords are checked against Pwned
    Passwords (online by k-anonymity, or a self-hosted copy), and email
    addresses are looked up with the Have I Been Pwned breached-account API.
    Both are opt-in, and each needs its source listed in ``sources``.
    """

    enabled: bool = False
    #: Services the engagement allows (from ``LEAK_SOURCES``).
    sources: list[str] = field(default_factory=list)
    #: Passwords to check, each read from an environment variable.
    passwords: list[LeakPassword] = field(default_factory=list)
    #: Also check the passwords of ``apis[].identities`` (their ``password_env``).
    check_api_identity_passwords: bool = False
    #: Email addresses to look up. Each domain must be a scope domain or a
    #: parent of one, and not excluded.
    emails: list[LeakEmail] = field(default_factory=list)
    #: The client's written OK to send these addresses to Have I Been Pwned
    #: (a ticket or contract clause). Required with ``hibp_breaches``.
    email_lookup_authorization: str = ""
    #: Environment variable holding the HIBP API key.
    hibp_api_key_env: str = "HIBP_API_KEY"
    #: Requests per minute the HIBP subscription allows (Pwned 1 is 10).
    hibp_requests_per_minute: int = 10
    #: Also report breaches HIBP has not verified (HIBP's default).
    include_unverified: bool = True
    #: Folder of a self-hosted Pwned Passwords copy for ``pwned_passwords_local``:
    #: one ``<PREFIX>.txt`` file per 5-character SHA-1 prefix, as the
    #: PwnedPasswordsDownloader writes with ``--single false``.
    pwned_passwords_dir: str = ""
    timeout_seconds: int = 30


def email_domain(address: str) -> str:
    return normalize_domain(address.rsplit("@", 1)[-1])


def leaked_credentials_problems(lc: LeakedCredentials, scope: Scope, apis: list[Any]) -> list[str]:
    """Problems in the ``leaked_credentials`` section that should block the run."""
    if not lc.enabled:
        return []
    where = "leaked_credentials"
    problems: list[str] = []
    if not lc.sources:
        problems.append(f"{where}.sources must list the services allowed to see the data "
                        f"({', '.join(LEAK_SOURCES)}).")
    for source in lc.sources:
        if source not in LEAK_SOURCES:
            problems.append(f"{where}.sources: {source!r} is not one of {', '.join(LEAK_SOURCES)}.")
    if len(set(lc.sources)) != len(lc.sources):
        problems.append(f"{where}.sources: a source is listed more than once.")
    password_sources = [s for s in lc.sources if s.startswith("pwned_passwords")]
    if len(password_sources) > 1:
        problems.append(f"{where}.sources: list pwned_passwords or pwned_passwords_local, not both.")

    names: set[str] = set()
    for i, pw in enumerate(lc.passwords):
        pw_where = f"{where}.passwords[{i}]"
        if not _NAME_RE.match(pw.name):
            problems.append(f"{pw_where}: name must be 1-64 letters, digits, '.', '_' or '-'.")
        elif pw.name in names:
            problems.append(f"{pw_where}: name {pw.name!r} is used twice.")
        names.add(pw.name)
        if not _ENV_RE.match(pw.env):
            problems.append(f"{pw_where}: {pw.env!r} is not a valid environment variable name.")
    if len(lc.passwords) > MAX_LEAK_ENTRIES:
        problems.append(f"{where}.passwords: at most {MAX_LEAK_ENTRIES} entries.")
    has_api_passwords = any(ident.password_env for api in apis for ident in api.identities)
    if lc.check_api_identity_passwords and not has_api_passwords:
        problems.append(f"{where}.check_api_identity_passwords: no apis[].identities entry has a "
                        "password_env.")
    wants_passwords = bool(lc.passwords) or lc.check_api_identity_passwords
    if password_sources and not wants_passwords:
        problems.append(f"{where}: {password_sources[0]} is listed but there are no passwords to check "
                        "(passwords or check_api_identity_passwords).")
    if wants_passwords and not password_sources:
        problems.append(f"{where}: passwords are listed but no password source is "
                        "(pwned_passwords or pwned_passwords_local).")
    if "pwned_passwords_local" in lc.sources:
        if not lc.pwned_passwords_dir:
            problems.append(f"{where}.pwned_passwords_dir is required with pwned_passwords_local.")
        elif not Path(lc.pwned_passwords_dir).is_dir():
            problems.append(f"{where}.pwned_passwords_dir: {lc.pwned_passwords_dir!r} is not a folder.")

    emails: set[str] = set()
    names = set()
    for i, entry in enumerate(lc.emails):
        e_where = f"{where}.emails[{i}]"
        if not _NAME_RE.match(entry.name):
            problems.append(f"{e_where}: name must be 1-64 letters, digits, '.', '_' or '-'.")
        elif entry.name in names:
            problems.append(f"{e_where}: name {entry.name!r} is used twice.")
        names.add(entry.name)
        address = entry.address.strip().lower()
        if not _EMAIL_RE.match(address):
            problems.append(f"{e_where} ({entry.name}): not a valid email address.")
            continue
        if address in emails:
            problems.append(f"{e_where} ({entry.name}): address is listed more than once.")
        emails.add(address)
        problem = surface_root_problem(email_domain(address), scope)
        if problem:
            problems.append(f"{e_where} ({entry.name}): domain {problem}")
    if len(lc.emails) > MAX_LEAK_ENTRIES:
        problems.append(f"{where}.emails: at most {MAX_LEAK_ENTRIES} entries.")
    if "hibp_breaches" in lc.sources:
        if not lc.emails:
            problems.append(f"{where}: hibp_breaches is listed but emails is empty.")
        if not lc.email_lookup_authorization.strip():
            problems.append(f"{where}.email_lookup_authorization is required with hibp_breaches: the "
                            "addresses are sent in full to Have I Been Pwned, so record the client's "
                            "written OK (ticket or contract clause).")
        if not _ENV_RE.match(lc.hibp_api_key_env):
            problems.append(f"{where}.hibp_api_key_env must be an environment variable name.")
        if not 1 <= lc.hibp_requests_per_minute <= 1000:
            problems.append(f"{where}.hibp_requests_per_minute must be between 1 and 1000.")
    elif lc.emails:
        problems.append(f"{where}: emails are listed but hibp_breaches is not in sources.")
    if not 5 <= lc.timeout_seconds <= 120:
        problems.append(f"{where}.timeout_seconds must be between 5 and 120.")
    return problems


# --- Generic strict loader for the dataclass sections above --------------------


def _type_name(tp: Any) -> str:
    return getattr(tp, "__name__", None) or str(tp).replace("typing.", "")


def _load_value(where: str, tp: Any, value: Any) -> Any:
    origin = get_origin(tp)
    args = get_args(tp)
    if origin in (Union, UnionType):
        if value is None and type(None) in args:
            return None
        (inner,) = [a for a in args if a is not type(None)]
        return _load_value(where, inner, value)
    if tp is Any:
        return value
    if is_dataclass(tp):
        if not isinstance(value, dict):
            raise ConfigError(f"{where} must be a mapping, got {value!r}")
        return load_dataclass(tp, where, value)
    if origin is list:
        if not isinstance(value, list):
            raise ConfigError(f"{where} must be a list, got {value!r}")
        return [_load_value(f"{where}[{i}]", args[0], v) for i, v in enumerate(value)]
    if origin is dict:
        if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
            raise ConfigError(f"{where} must be a mapping, got {value!r}")
        return {k: _load_value(f"{where}.{k}", args[1], v) for k, v in value.items()}
    if tp is bool:
        return _require_bool(where, value)
    if tp is int:
        return _require_int(where, value)
    if tp is str:
        return _require_str(where, value)
    raise TypeError(f"no loader for {_type_name(tp)}")  # pragma: no cover - programming error


def load_dataclass(cls: Any, where: str, data: dict[str, Any]) -> Any:
    """Build dataclass ``cls`` from ``data``: unknown keys, missing required
    keys and wrongly typed values raise ``ConfigError``."""
    _check_keys(where, data, {f.name for f in fields(cls)})
    hints = get_type_hints(cls)
    kwargs = {}
    for f in fields(cls):
        if f.name in data:
            kwargs[f.name] = _load_value(f"{where}.{f.name}", hints[f.name], data[f.name])
        elif f.default is MISSING and f.default_factory is MISSING:
            raise ConfigError(f"{where}.{f.name} is required")
    return cls(**kwargs)


def _load_apis(value: Any) -> list[ApiTarget]:
    return [load_dataclass(ApiTarget, f"apis[{i}]", entry) for i, entry in enumerate(_entries("apis", value))]


_PATH_RE = re.compile(r"^/[^\s#]*$")


def _path_problem(where: str, path: str) -> str | None:
    if not _PATH_RE.match(path):
        return f"{where}: {path!r} must be a path starting with '/', without spaces or '#'."
    return None


def _method_problems(where: str, methods: list[str], permissions: Permissions) -> list[str]:
    problems = []
    for method in methods:
        if method.upper() not in HTTP_METHODS:
            problems.append(f"{where}: unknown HTTP method {method!r} (use {', '.join(HTTP_METHODS)}).")
        elif method.upper() not in SAFE_METHODS and not permissions.destructive_checks:
            problems.append(
                f"{where}: {method.upper()} can change data; it needs permissions.destructive_checks: true."
            )
    return problems


def _rules_problems(where: str, ids: list[int]) -> list[str]:
    if not ids:
        return [f"{where}: scan_rule_ids must list at least one ZAP rule ID."]
    return [f"{where}: {i} is not a ZAP rule ID." for i in ids if not 0 < i < 10_000_000]


def active_scan_problems(scan: WebAppScan, permissions: Permissions) -> list[str]:
    active = scan.active_scan
    if not active.enabled:
        return []
    where = "webapp.active_scan"
    problems = []
    if not scan.start_urls:
        problems.append(f"{where}: needs webapp.start_urls to crawl before it attacks.")
    problems.extend(_method_problems(f"{where}.methods", active.methods, permissions))
    if not active.methods:
        problems.append(f"{where}.methods must list at least one method.")
    problems.extend(_rules_problems(where, active.scan_rule_ids))
    if not 1 <= active.max_requests <= 100_000:
        problems.append(f"{where}.max_requests must be between 1 and 100000.")
    if active.timeout_seconds < 60:
        problems.append(f"{where}.timeout_seconds must be at least 60.")
    return problems


def _unknown_identity(ref: str | None, where: str, identities: dict[str, Any]) -> list[str]:
    return [f"{where}: no identity named {ref!r}."] if ref is not None and ref not in identities else []


def api_problems(apis: list[ApiTarget], permissions: Permissions) -> list[str]:
    """Problems in the ``apis`` section that should block the run."""
    problems: list[str] = []
    seen: set[str] = set()
    for api in apis:
        where = f"apis[{api.name}]"
        if not _NAME_RE.match(api.name):
            problems.append(f"{where}: name must be 1-64 letters, digits, '.', '_' or '-'.")
        elif api.name in seen:
            problems.append(f"{where}: name is used twice.")
        seen.add(api.name)
        problems.extend(url_problems(f"{where}.base_url", api.base_url))
        if urlsplit(api.base_url).query:
            problems.append(f"{where}.base_url must not have a query string.")
        if not _HEADER_NAME_RE.match(api.auth_header):
            problems.append(f"{where}.auth_header: {api.auth_header!r} is not a valid header name.")
        if any(ch in api.auth_scheme for ch in "\r\n"):
            problems.append(f"{where}.auth_scheme contains a line break.")
        if not 1 <= api.max_requests <= 10000:
            problems.append(f"{where}.max_requests must be between 1 and 10000.")
        for pattern in api.skip_url_patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                problems.append(f"{where}.skip_url_patterns: {pattern!r} is not a valid regex ({exc}).")
        if not 1 <= api.max_token_lifetime_hours <= 24 * 365:
            problems.append(f"{where}.max_token_lifetime_hours must be between 1 and 8760.")
        paths = [("check_path", api.check_path)]
        if api.login:
            paths.append(("login.path", api.login.path))
            problems.extend(_method_problems(f"{where}.login.method", [api.login.method],
                                             Permissions(destructive_checks=True)))
            if not api.login.token_field.strip():
                problems.append(f"{where}.login.token_field must not be empty.")
            if "$PASSWORD" not in json.dumps(api.login.body):
                problems.append(f"{where}.login.body must contain $PASSWORD where the password goes.")
        if api.logout:
            paths.append(("logout.path", api.logout.path))
            problems.extend(_method_problems(f"{where}.logout.method", [api.logout.method],
                                             Permissions(destructive_checks=True)))
            if not api.login:
                problems.append(f"{where}.logout needs login (the check logs in for a fresh token).")
            if not api.check_path:
                problems.append(f"{where}.logout needs check_path to test the token afterwards.")
        for key, path in paths:
            if path is not None and (p := _path_problem(f"{where}.{key}", path)):
                problems.append(p)

        identities: dict[str, ApiIdentity] = {}
        for ident in api.identities:
            iw = f"{where}.identities[{ident.name}]"
            if not _NAME_RE.match(ident.name):
                problems.append(f"{iw}: name must be 1-64 letters, digits, '.', '_' or '-'.")
            elif ident.name in identities:
                problems.append(f"{iw}: name is used twice.")
            identities[ident.name] = ident
            for env in (ident.password_env, ident.token_env):
                if env is not None and not _ENV_RE.match(env):
                    problems.append(f"{iw}: {env!r} is not a valid environment variable name.")
            can_login = ident.username is not None and ident.password_env is not None and api.login
            if not (ident.token_env or can_login):
                problems.append(f"{iw}: give token_env, or username and password_env with a login section.")

        if api.objects and len(identities) < 2:
            problems.append(f"{where}.objects: BOLA checks need at least two identities.")
        for i, obj in enumerate(api.objects):
            ow = f"{where}.objects[{i}]"
            for ref in (obj.owner, *obj.allowed):
                problems.extend(_unknown_identity(ref, ow, identities))
            if p := _path_problem(ow, obj.path):
                problems.append(p)
            if obj.method.upper() not in ("GET", "HEAD"):
                problems.append(f"{ow}: method must be get or head (BOLA checks only read).")
        for i, ep in enumerate(api.privileged_endpoints):
            ew = f"{where}.privileged_endpoints[{i}]"
            if p := _path_problem(ew, ep.path):
                problems.append(p)
            if not ep.allowed_roles:
                problems.append(f"{ew}: allowed_roles must name at least one role.")
            problems.extend(_method_problems(ew, [ep.method], permissions))
        if api.privileged_endpoints and not identities:
            problems.append(f"{where}.privileged_endpoints: needs at least one identity.")
        for i, ma in enumerate(api.mass_assignment):
            mw = f"{where}.mass_assignment[{i}]"
            problems.extend(_unknown_identity(ma.identity, mw, identities))
            for p in (_path_problem(mw, ma.path), _path_problem(f"{mw}.verify_path", ma.verify_path)):
                if p:
                    problems.append(p)
            if not ma.extra_fields:
                problems.append(f"{mw}: extra_fields must name at least one field.")
            if ma.method.upper() not in ("POST", "PUT", "PATCH"):
                problems.append(f"{mw}: method must be post, put or patch.")
        pg = api.password_guessing
        if pg is not None:
            gw = f"{where}.password_guessing"
            if not api.login:
                problems.append(f"{gw}: needs a login section.")
            if not 1 <= len(pg.accounts) <= MAX_GUESSING_ACCOUNTS:
                problems.append(f"{gw}.accounts must list 1 to {MAX_GUESSING_ACCOUNTS} test accounts.")
            if pg.lockout_threshold < 2:
                problems.append(f"{gw}.lockout_threshold must be at least 2 (attempts stay below it).")
            if not 1 <= len(pg.wordlist) <= MAX_WORDLIST:
                problems.append(f"{gw}.wordlist must have 1 to {MAX_WORDLIST} entries.")
            if not 0 <= pg.attempt_interval_seconds <= 3600:
                problems.append(f"{gw}.attempt_interval_seconds must be between 0 and 3600.")
        lp = api.lockout_probe
        if lp is not None:
            lw = f"{where}.lockout_probe"
            problems.extend(_unknown_identity(lp.identity, lw, identities))
            ident = identities.get(lp.identity)
            if not api.login or (ident is not None and not (ident.username and ident.password_env)):
                problems.append(f"{lw}: the identity must log in with username and password_env.")
            if not 3 <= lp.attempts <= 50:
                problems.append(f"{lw}.attempts must be between 3 and 50.")
        for key, tool in (("schemathesis", api.schemathesis), ("zap_api_scan", api.zap_api_scan)):
            if not tool.enabled:
                continue
            tw = f"{where}.{key}"
            problems.extend(_unknown_identity(tool.identity, tw, identities))
            if not api.openapi_spec:
                problems.append(f"{tw}: needs openapi_spec.")
            if not tool.methods:
                problems.append(f"{tw}.methods must list at least one method.")
            problems.extend(_method_problems(f"{tw}.methods", tool.methods, permissions))
            if not 1 <= tool.max_requests <= 100_000:
                problems.append(f"{tw}.max_requests must be between 1 and 100000.")
            if tool.timeout_seconds < 60:
                problems.append(f"{tw}.timeout_seconds must be at least 60.")
        if api.schemathesis.enabled:
            st = api.schemathesis
            if not 1 <= st.max_examples <= 1000:
                problems.append(f"{where}.schemathesis.max_examples must be between 1 and 1000.")
            cmd = st.command.strip()
            if not cmd or cmd.startswith("-"):
                problems.append(f"{where}.schemathesis.command must name the schemathesis CLI.")
            for check in st.checks:
                if not re.match(r"^[a-z_]+$", check):
                    problems.append(f"{where}.schemathesis.checks: {check!r} is not a check name.")
        if api.zap_api_scan.enabled:
            problems.extend(_rules_problems(f"{where}.zap_api_scan", api.zap_api_scan.scan_rule_ids))
    return problems


def _vuln_scan_target_problems(vs: VulnScan) -> list[str]:
    problems: list[str] = []
    for i, url in enumerate(vs.urls):
        problems.extend(url_problems(f"vuln_scan.urls[{i}]", url))
        if urlsplit(url).query:
            problems.append(f"vuln_scan.urls[{i}] must not have a query string.")
    if not (vs.urls or vs.include_webapp or vs.include_discovered_services):
        problems.append("vuln_scan: nothing to scan; list urls or turn on include_webapp or "
                        "include_discovered_services.")
    return problems


def vuln_scan_problems(vs: VulnScan, permissions: Permissions) -> list[str]:
    """Problems in the ``vuln_scan`` section that should block the run."""
    if not vs.enabled:
        return []
    where = "vuln_scan"
    problems: list[str] = []
    if not (vs.nuclei or vs.version_check or vs.tls_check or vs.cms_check):
        problems.append(
            f"{where}: turn on nuclei, version_check, tls_check or cms_check (or set enabled: false).")
    if vs.cms_check:
        if not 1 <= vs.cms_max_requests <= 5000:
            problems.append(f"{where}.cms_max_requests must be between 1 and 5000.")
        if (vs.cms_nuclei or vs.cms_probe_plugins) and not vs.templates.strip():
            problems.append(
                f"{where}.templates must name a local nuclei-templates folder for cms_nuclei and "
                "cms_probe_plugins (or turn them off).")
    if vs.cms_login_guessing:
        if not vs.cms_check:
            problems.append(f"{where}.cms_login_guessing needs cms_check: true (it reuses the user names "
                            "the CMS check lists).")
        if not (permissions.active_scanning and permissions.destructive_checks):
            problems.append(
                f"{where}.cms_login_guessing sends POST logins that could lock an account; it needs "
                "permissions.active_scanning and permissions.destructive_checks: true.")
        if vs.cms_login_lockout_threshold < 2:
            problems.append(
                f"{where}.cms_login_lockout_threshold must be at least 2 (attempts stay below it).")
        if not 1 <= len(vs.cms_login_wordlist) <= MAX_WORDLIST:
            problems.append(f"{where}.cms_login_wordlist must have 1 to {MAX_WORDLIST} entries.")
        if not 0 <= vs.cms_login_attempt_interval_seconds <= 3600:
            problems.append(f"{where}.cms_login_attempt_interval_seconds must be between 0 and 3600.")
        if len(vs.cms_login_usernames) > MAX_GUESSING_ACCOUNTS:
            problems.append(
                f"{where}.cms_login_usernames must have at most {MAX_GUESSING_ACCOUNTS} names.")
        for i, name in enumerate(vs.cms_login_usernames):
            if not name.strip() or len(name) > 128:
                problems.append(f"{where}.cms_login_usernames[{i}] must be a non-empty login name.")
    if vs.tls_check:
        if not vs.tls_scripts:
            problems.append(f"{where}.tls_scripts must list at least one nmap script.")
        for script in vs.tls_scripts:
            if script not in TLS_SCRIPTS:
                problems.append(f"{where}.tls_scripts: {script!r} is not one of {', '.join(TLS_SCRIPTS)}.")
    if vs.version_check and not vs.cve_data.strip():
        problems.append(f"{where}.cve_data must name the folder written by --update-cve-data.")
    if not (vs.nuclei or (vs.cms_check and vs.cms_nuclei)):
        return problems + _vuln_scan_target_problems(vs)
    if vs.nuclei and not vs.templates.strip():
        problems.append(f"{where}.templates must name a local nuclei-templates folder.")
    command = vs.nuclei_command.strip()
    if not command or command.startswith("-"):
        problems.append(f"{where}.nuclei_command must name the nuclei binary.")
    problems.extend(_vuln_scan_target_problems(vs))
    if not vs.tags:
        problems.append(f"{where}.tags must list at least one template tag (e.g. cve).")
    for key, tags in (("tags", vs.tags), ("exclude_tags", vs.exclude_tags)):
        for tag in tags:
            if not _NUCLEI_TAG_RE.match(tag):
                problems.append(f"{where}.{key}: {tag!r} is not a nuclei template tag.")
    if not permissions.destructive_checks:
        for tag in HARMFUL_NUCLEI_TAGS:
            if tag in vs.tags or tag not in vs.exclude_tags:
                problems.append(
                    f"{where}: templates tagged {tag!r} can crash or change the target; keep {tag!r} in "
                    "exclude_tags, or set permissions.destructive_checks: true."
                )
    if not vs.severities:
        problems.append(f"{where}.severities must list at least one severity.")
    for key, sevs in (("severities", vs.severities), ("cms_severities", vs.cms_severities)):
        for sev in sevs:
            if sev not in NUCLEI_SEVERITIES:
                problems.append(f"{where}.{key}: {sev!r} is not one of {', '.join(NUCLEI_SEVERITIES)}.")
    if not vs.methods:
        problems.append(f"{where}.methods must list at least one method.")
    problems.extend(_method_problems(f"{where}.methods", vs.methods, permissions))
    if not 1 <= vs.max_requests <= 100_000:
        problems.append(f"{where}.max_requests must be between 1 and 100000.")
    if vs.timeout_seconds < 60:
        problems.append(f"{where}.timeout_seconds must be at least 60.")
    return problems


_REPORTING_KEYS = {"evidence_dir": str, "redact_secrets": bool, "allow_unscanned_report": bool}
_ENGAGEMENT_KEYS = {"name", "authorized_by", "authorization_ref"}
_TOP_LEVEL_KEYS = {
    "engagement", "scope", "permissions", "reporting", "require_human_approval", "required_tools",
    "ai_surfaces", "webapp", "apis", "unattended_approvals", "vuln_scan", "surface_discovery",
    "leaked_credentials",
}


def _check_keys(section: str, data: dict[str, Any], allowed: set[str]) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(
            f"Unknown key(s) in {section!r}: {', '.join(map(str, unknown))}. "
            f"Allowed: {', '.join(sorted(allowed))}"
        )


def _section(data: dict[str, Any], name: str) -> dict[str, Any]:
    value = data.get(name)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{name!r} must be a mapping")
    return value


def _require_bool(where: str, value: Any) -> bool:
    # isinstance(True, int) is True, so check bool explicitly; strings are rejected.
    if not isinstance(value, bool):
        raise ConfigError(f"{where} must be true or false (unquoted), got {value!r}")
    return value


def _require_str_list(where: str, value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where} must be a list of strings, got {value!r}")
    return list(value)


def _load_scope(data: dict[str, Any]) -> Scope:
    _check_keys("scope", data, {f.name for f in fields(Scope)})
    rate = data.get("rate_limit_rps", 5)
    if isinstance(rate, bool) or not isinstance(rate, int):
        raise ConfigError(f"scope.rate_limit_rps must be an integer, got {rate!r}")
    return Scope(
        domains=_require_str_list("scope.domains", data.get("domains")),
        ip_ranges=_require_str_list("scope.ip_ranges", data.get("ip_ranges")),
        excluded=_require_str_list("scope.excluded", data.get("excluded")),
        time_windows=_require_str_list("scope.time_windows", data.get("time_windows")),
        rate_limit_rps=rate,
    )


def _load_permissions(data: dict[str, Any]) -> Permissions:
    _check_keys("permissions", data, {f.name for f in fields(Permissions)})
    return Permissions(**{k: _require_bool(f"permissions.{k}", v) for k, v in data.items()})


def _load_reporting(data: dict[str, Any]) -> dict[str, Any]:
    _check_keys("reporting", data, set(_REPORTING_KEYS))
    for key, value in data.items():
        if _REPORTING_KEYS[key] is bool:
            _require_bool(f"reporting.{key}", value)
        elif not isinstance(value, str):
            raise ConfigError(f"reporting.{key} must be a string, got {value!r}")
    return dict(data)


@dataclass
class EngagementConfig:
    name: str
    authorized_by: str
    authorization_ref: str
    scope: Scope
    permissions: Permissions
    require_human_approval: bool = True
    reporting: dict[str, Any] = field(default_factory=dict)
    # External tools that must be on PATH, or the run is refused. Tools the
    # phases declare but that are not listed here only produce a warning.
    required_tools: list[str] = field(default_factory=list)
    # In-scope LLM endpoints and MCP servers for the webapp phase's AI checks.
    ai_surfaces: AISurfaces = field(default_factory=AISurfaces)
    # Crawl + ZAP passive scan (and optional active scan) for the webapp phase.
    webapp: WebAppScan = field(default_factory=WebAppScan)
    # APIs tested for authentication and authorization flaws in the webapp phase.
    apis: list[ApiTarget] = field(default_factory=list)
    # High-impact step IDs (approval.UNATTENDED_STEPS) that may run without a
    # human prompt, for unattended runs. Empty keeps every one behind a person.
    unattended_approvals: list[str] = field(default_factory=list)
    # Known-vulnerability (CVE) checks with nuclei, in the vulnscan phase.
    vuln_scan: VulnScan = field(default_factory=VulnScan)
    # Passive subdomain discovery from certificate transparency logs (suggestions only).
    surface_discovery: SurfaceDiscovery = field(default_factory=SurfaceDiscovery)
    # Known-breach checks for the organization's passwords and email addresses.
    leaked_credentials: LeakedCredentials = field(default_factory=LeakedCredentials)

    @classmethod
    def load(cls, path: str | Path) -> EngagementConfig:
        try:
            data = yaml.safe_load(Path(path).read_text()) or {}
        except yaml.YAMLError as exc:
            raise ConfigError(f"{path} is not valid YAML: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"{path} must contain a mapping at the top level")
        _check_keys("<top level>", data, _TOP_LEVEL_KEYS)

        engagement = _section(data, "engagement")
        _check_keys("engagement", engagement, _ENGAGEMENT_KEYS)
        for key, value in engagement.items():
            if not isinstance(value, str):
                raise ConfigError(f"engagement.{key} must be a string, got {value!r}")

        return cls(
            name=engagement.get("name", ""),
            authorized_by=engagement.get("authorized_by", ""),
            authorization_ref=engagement.get("authorization_ref", ""),
            scope=_load_scope(_section(data, "scope")),
            permissions=_load_permissions(_section(data, "permissions")),
            require_human_approval=_require_bool(
                "require_human_approval", data.get("require_human_approval", True)
            ),
            reporting=_load_reporting(_section(data, "reporting")),
            required_tools=_require_str_list("required_tools", data.get("required_tools")),
            ai_surfaces=_load_ai_surfaces(_section(data, "ai_surfaces")),
            webapp=_load_webapp(_section(data, "webapp")),
            apis=_load_apis(data.get("apis")),
            unattended_approvals=_require_str_list("unattended_approvals", data.get("unattended_approvals")),
            vuln_scan=load_dataclass(VulnScan, "vuln_scan", _section(data, "vuln_scan")),
            surface_discovery=load_dataclass(
                SurfaceDiscovery, "surface_discovery", _section(data, "surface_discovery")
            ),
            leaked_credentials=load_dataclass(
                LeakedCredentials, "leaked_credentials", _section(data, "leaked_credentials")
            ),
        )

    def validate(self) -> list[str]:
        """Return a list of problems that should block the run. Empty == OK."""
        problems: list[str] = []
        if not self.authorized_by or not self.authorization_ref:
            problems.append("Missing written-authorization reference.")
        if not (self.scope.domains or self.scope.ip_ranges):
            problems.append("Scope is empty; nothing is authorized to test.")
        for domain in self.scope.domains:
            if not is_hostname(domain):
                problems.append(f"scope.domains: {domain!r} is not a valid hostname.")
        for cidr in self.scope.ip_ranges:
            if parse_network(cidr) is None:
                problems.append(f"scope.ip_ranges: {cidr!r} is not a valid IP or CIDR.")
        for entry in self.scope.excluded:
            if parse_network(entry) is None and not is_hostname(entry):
                problems.append(f"scope.excluded: {entry!r} is not a valid hostname, IP, or CIDR.")
        for window in self.scope.time_windows:
            try:
                parse_time_window(window)
            except ConfigError as exc:
                problems.append(f"scope.time_windows: {exc}")
        for tool in self.required_tools:
            if not tool.strip():
                problems.append("required_tools: entries must be non-empty tool names.")
        if self.scope.rate_limit_rps < 1:
            problems.append("scope.rate_limit_rps must be at least 1.")
        problems.extend(ai_surface_problems(self.ai_surfaces))
        problems.extend(webapp_problems(self.webapp))
        problems.extend(active_scan_problems(self.webapp, self.permissions))
        problems.extend(api_problems(self.apis, self.permissions))
        problems.extend(vuln_scan_problems(self.vuln_scan, self.permissions))
        problems.extend(surface_discovery_problems(self.surface_discovery, self.scope))
        problems.extend(leaked_credentials_problems(self.leaked_credentials, self.scope, self.apis))
        problems.extend(self._unattended_problems())
        return problems

    def _unattended_problems(self) -> list[str]:
        problems = unattended_problems(self.unattended_approvals)
        if self.unattended_approvals:
            if not self.permissions.active_scanning:
                problems.append(
                    "unattended_approvals needs permissions.active_scanning: true; every listed step is an "
                    "active check."
                )
            if self.require_human_approval:
                problems.append(
                    "unattended_approvals needs require_human_approval: false; otherwise ordinary steps "
                    "would wait for a person while high-impact ones ran without one."
                )
            if len(set(self.unattended_approvals)) != len(self.unattended_approvals):
                problems.append("unattended_approvals: a step is listed more than once.")
        return problems
