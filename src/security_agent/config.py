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
from dataclasses import dataclass, field, fields
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml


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
MCP_TRANSPORTS = ("streamable-http", "sse")
#: mcp-scanner analyzers. Only ``yara`` runs locally; ``api`` (Cisco AI
#: Defense) and ``llm`` send the server's tool metadata to a third party.
MCP_ANALYZERS = ("yara", "api", "llm")
LOCAL_MCP_ANALYZERS = ("yara",)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# "module" or "module.Class": never a leading "-", so a probe can't become a garak flag.
_PROBE_RE = re.compile(r"^[a-z0-9_]+(\.[A-Za-z0-9_]+)?$")
_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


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
    probes: list[str] = field(default_factory=lambda: list(DEFAULT_GARAK_PROBES))
    generations: int = 1
    #: Upper bound on prompts per probe (garak's soft_probe_prompt_cap).
    max_prompts: int = 25
    #: Hard cap on requests the relay forwards for this endpoint.
    max_requests: int = 300
    #: True when the endpoint is an agent that can act (call tools, send mail,
    #: move money). Probing it can cause real side effects, so every run needs
    #: a human at the terminal.
    can_take_actions: bool = False
    timeout_seconds: int = 1800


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
    analyzes it. Nothing runs while ``start_urls`` is empty.
    """

    start_urls: list[str] = field(default_factory=list)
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
    if "fetch_robots" in data:
        kwargs["fetch_robots"] = _require_bool("webapp.fetch_robots", data["fetch_robots"])
    if "zap_command" in data:
        kwargs["zap_command"] = _require_str("webapp.zap_command", data["zap_command"])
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


_REPORTING_KEYS = {"evidence_dir": str, "redact_secrets": bool, "allow_unscanned_report": bool}
_ENGAGEMENT_KEYS = {"name", "authorized_by", "authorization_ref"}
_TOP_LEVEL_KEYS = {
    "engagement", "scope", "permissions", "reporting", "require_human_approval", "required_tools",
    "ai_surfaces", "webapp",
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
    # Crawl + ZAP passive scan for the webapp phase.
    webapp: WebAppScan = field(default_factory=WebAppScan)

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
        return problems
