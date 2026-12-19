"""A loopback HTTP proxy that lets attack tools reach only pinned, in-scope origins.

Active tools (ZAP's active scanner, Schemathesis) send their own requests. They
are never pointed at the target directly. They talk to this proxy on
127.0.0.1, and the proxy sends each request on through ``PinnedClient``, so
the guardrails hold for every request the tool makes:

- **Routes, not hosts.** Each target origin gets a *virtual* authority, such
  as ``sa-target-1.invalid``. A tool asks for ``http://sa-target-1.invalid/x``
  (as a forward proxy request) or for ``/x`` on the proxy's own address (as a
  reverse proxy, for one default route); the proxy sends it to the real
  origin's pinned address with the real ``Host`` header and TLS name. The
  ``.invalid`` top-level domain never resolves (RFC 6761), so a tool that
  ignored its proxy setting would fail rather than reach anything.
- **Everything else is refused.** A request for any other authority, and
  every ``CONNECT``, is answered 403 and recorded: it means the tool tried to
  reach something outside the engagement. A ``CONNECT`` to a routed virtual
  authority is counted separately (``refused_tunnel``): the tool wanted a raw
  tunnel to an in-scope site, which would skip every check here.
- **Methods and skip patterns.** Only the configured methods are forwarded;
  others get 405. URLs matching a skip pattern (logout, delete, a reset
  endpoint, matched against the real URL) get 403.
- **Rate, budget and time window.** Every forwarded request waits on the
  phase's shared ``RateLimiter``. After ``max_requests``, or once the time
  window closes, the proxy answers 429 and sets ``exhausted``; the caller
  stops the tool.
- **Credentials stay out of argv.** A route can add a test identity's
  ``Authorization`` header to every request, or swap a placeholder value the
  tool was given for the real token, so tokens never appear on a command
  line or in a tool's own logs.

Redirects are not followed here. A ``Location`` that points at a routed
origin is rewritten to its virtual URL, so a tool that follows it still comes
back through the proxy.
"""

from __future__ import annotations

import http.client
import re
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .pinned_http import PinnedClient

#: Largest request body the proxy accepts from a tool.
MAX_REQUEST_BYTES = 1024 * 1024
#: A refused request's unread body is read and dropped up to this size before
#: the reply, so closing the socket does not reset the connection and lose the
#: reply. Larger bodies are not read; the client may then see a reset.
MAX_DRAIN_BYTES = 8 * MAX_REQUEST_BYTES
#: Seconds a client may stall while sending a request.
CLIENT_TIMEOUT_SECONDS = 30
#: Refused requests kept as examples.
MAX_EXAMPLES = 20
_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te",
    "trailers", "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding",
}


@dataclass
class Route:
    """One virtual authority and the pinned client for the real origin behind it."""

    authority: str
    client: PinnedClient
    #: ``(header, value)`` to add to every request, e.g. ``("Authorization", "Bearer ...")``.
    auth: tuple[str, str] | None = None
    #: When set, ``auth`` is applied only by replacing this placeholder wherever
    #: the tool sent it in that header, so a tool can still test requests
    #: without credentials.
    placeholder: str | None = None

    @property
    def virtual_origin(self) -> str:
        return f"http://{self.authority}"

    @property
    def real_origin(self) -> str:
        e = self.client.endpoint
        host = f"[{e.host}]" if ":" in e.host else e.host
        default = 443 if e.scheme == "https" else 80
        return f"{e.scheme}://{host}" + ("" if e.port == default else f":{e.port}")

    def to_real(self, url: str) -> str:
        """Map a virtual URL back to the target's real URL (for findings)."""
        rest = _strip_origin(url, self.virtual_origin)
        return url if rest is None else self.real_origin + rest


def _strip_origin(url: str, origin: str) -> str | None:
    """The rest of ``url`` after ``origin`` (path, query), or None if it is another origin."""
    if not url.lower().startswith(origin.lower()):
        return None
    rest = url[len(origin):]
    return rest if rest == "" or rest[0] in "/?" else None


def virtual_authority(index: int, label: str = "target") -> str:
    return f"sa-{label}-{index}.invalid"


def _authority(netloc: str) -> str:
    netloc = netloc.lower()
    return netloc[:-3] if netloc.endswith(":80") else netloc


def _drain_body(h: BaseHTTPRequestHandler) -> None:
    """Read and drop the request body if it has not been read yet.

    Closing a socket with unread data makes the kernel send a reset, and the
    client can lose the reply (seen on macOS with a refused 1 MiB POST). Chunked
    and oversized bodies are left unread.
    """
    if getattr(h, "body_consumed", False):
        return
    h.body_consumed = True  # type: ignore[attr-defined]
    if "chunked" in (h.headers.get("Transfer-Encoding") or "").lower():
        return
    try:
        remaining = int(h.headers.get("Content-Length") or 0)
    except ValueError:
        return
    if not 0 < remaining <= MAX_DRAIN_BYTES:
        return
    try:
        while remaining > 0:
            chunk = h.rfile.read(min(65536, remaining))
            if not chunk:
                return
            remaining -= len(chunk)
    except OSError:
        return


class ScopedProxy:
    """Loopback forward/reverse proxy limited to ``routes``. Use as a context manager."""

    def __init__(
        self,
        routes: Iterable[Route],
        *,
        methods: Iterable[str],
        max_requests: int,
        in_window: Callable[[], bool] = lambda: True,
        default_route: Route | None = None,
        skip_patterns: Iterable[str] = (),
    ) -> None:
        self.routes = {_authority(r.authority): r for r in routes}
        self.default_route = default_route
        self.methods = {m.upper() for m in methods}
        self.max_requests = max_requests
        self.in_window = in_window
        self.forwarded = 0
        self.errors = 0
        self.refused_method = 0
        self.refused_skip = 0
        self.skip_examples: list[str] = []
        self._skip = [re.compile(p) for p in skip_patterns]
        self.refused_budget = 0
        self.exhausted = False
        #: Requests for anything outside the routes (or CONNECT): "METHOD target".
        self.outside: list[str] = []
        self.outside_count = 0
        self.method_examples: list[str] = []
        #: ``CONNECT`` to a routed (virtual) authority: a tool wanted a raw
        #: tunnel to an in-scope site (nuclei does this for ``unsafe`` raw
        #: requests). Refused too, since a tunnel would skip every check here,
        #: but counted apart from requests for other sites.
        self.refused_tunnel = 0
        self._lock = threading.Lock()
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            timeout = CLIENT_TIMEOUT_SECONDS

            def _handle(self) -> None:
                proxy._serve(self)

            def __getattr__(self, name: str) -> Any:
                # Every method (TRACE, QUERY, made-up ones) gets the same handling, so
                # the proxy answers 405 itself rather than http.server's 501, which a
                # tool would blame on the target.
                if name.startswith("do_"):
                    return self._handle
                raise AttributeError(name)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None  # Requests carry tokens and payloads; keep them out of stderr.

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def base_url(self) -> str:
        """Reverse-proxy origin for the default route."""
        return f"http://127.0.0.1:{self.port}"

    def to_real(self, url: str) -> str:
        for route in self.routes.values():
            mapped = route.to_real(url)
            if mapped != url:
                return mapped
        if self.default_route and (rest := _strip_origin(url, self.base_url)) is not None:
            return self.default_route.real_origin + rest
        return url

    def text_to_real(self, text: str) -> str:
        """Replace every proxy or virtual origin in free text (tool output) with the real one."""
        for route in self.routes.values():
            text = text.replace(route.virtual_origin, route.real_origin)
        if self.default_route:
            text = text.replace(self.base_url, self.default_route.real_origin)
        return text

    def summary(self) -> dict[str, Any]:
        return {
            "requests_forwarded": self.forwarded, "upstream_errors": self.errors,
            "refused_method": self.refused_method, "method_examples": list(self.method_examples),
            "refused_skip_pattern": self.refused_skip, "skip_examples": list(self.skip_examples),
            "refused_budget_or_window": self.refused_budget, "budget_exhausted": self.exhausted,
            "refused_outside_scope": self.outside_count, "outside_examples": list(self.outside),
            "refused_tunnel": self.refused_tunnel,
            "max_requests": self.max_requests, "methods": sorted(self.methods),
        }

    def __enter__(self) -> ScopedProxy:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()

    # --- Request handling ------------------------------------------------------

    def _route_for(self, target: str) -> tuple[Route | None, str]:
        """Return the route and the origin-form path for a request target."""
        if target.startswith("/"):
            return self.default_route, target
        try:
            parts = urlsplit(target)
        except ValueError:
            return None, ""
        if parts.scheme.lower() != "http" or not parts.netloc:
            return None, ""
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        authority = _authority(parts.netloc)
        if authority in (f"127.0.0.1:{self.port}", f"localhost:{self.port}"):
            return self.default_route, path
        return self.routes.get(authority), path

    def _reply(self, h: BaseHTTPRequestHandler, status: int, body: bytes = b"",
               headers: Iterable[tuple[str, str]] = ()) -> None:
        _drain_body(h)
        h.send_response(status)
        for name, value in headers:
            h.send_header(name, value)
        h.send_header("Content-Length", str(len(body)))
        h.send_header("Connection", "close")
        h.end_headers()
        if h.command != "HEAD" and body:
            h.wfile.write(body)
        h.close_connection = True

    def _serve(self, h: BaseHTTPRequestHandler) -> None:
        method = h.command.upper()
        if method == "CONNECT" and _authority(h.path) in self.routes:
            with self._lock:
                self.refused_tunnel += 1
            return self._reply(h, 403, b"refused: tunnels are not allowed; send plain proxy requests\n")
        route, path = (None, "") if method == "CONNECT" else self._route_for(h.path)
        if route is None:
            with self._lock:
                self.outside_count += 1
                example = f"{method} {h.path}"[:200]
                if len(self.outside) < MAX_EXAMPLES and example not in self.outside:
                    self.outside.append(example)
            return self._reply(h, 403, b"refused: outside the engagement scope\n")
        if method not in self.methods:
            with self._lock:
                self.refused_method += 1
                example = f"{method} {path.split('?')[0]}"[:200]
                if len(self.method_examples) < MAX_EXAMPLES and example not in self.method_examples:
                    self.method_examples.append(example)
            allow = [("Allow", ", ".join(sorted(self.methods)))]
            return self._reply(h, 405, b"refused: method not allowed by the engagement\n", allow)
        real_url = route.real_origin + path
        if any(p.search(real_url) for p in self._skip):
            with self._lock:
                self.refused_skip += 1
                example = f"{method} {real_url}"[:200]
                if len(self.skip_examples) < MAX_EXAMPLES and example not in self.skip_examples:
                    self.skip_examples.append(example)
            return self._reply(h, 403, b"refused: matches a skip pattern\n")
        with self._lock:
            if self.forwarded >= self.max_requests or not self.in_window():
                self.refused_budget += 1
                self.exhausted = True
                stop = True
            else:
                self.forwarded += 1
                stop = False
        if stop:
            return self._reply(h, 429, b"refused: request budget used or time window closed\n")
        if "chunked" in (h.headers.get("Transfer-Encoding") or "").lower():
            return self._reply(h, 411, b"refused: send a Content-Length\n")
        try:
            length = int(h.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_REQUEST_BYTES:
            return self._reply(h, 413, b"refused: request body too large\n")
        body = h.rfile.read(length) if length else None
        h.body_consumed = True  # type: ignore[attr-defined]
        headers = {k: v for k, v in h.headers.items() if k.lower() not in _HOP_BY_HOP}
        if route.auth is not None:
            name, value = route.auth
            current = next((k for k in headers if k.lower() == name.lower()), None)
            if route.placeholder is None:
                if current is not None:
                    del headers[current]
                headers[name] = value
            elif current is not None and route.placeholder in headers[current]:
                headers[current] = value
        try:
            resp = route.client.request(method, path, body=body, headers=headers)
        except (OSError, http.client.HTTPException) as exc:
            with self._lock:
                self.errors += 1
            return self._reply(h, 502, f"upstream error: {type(exc).__name__}\n".encode())
        out = []
        for name, value in resp.headers.items():
            if name in _HOP_BY_HOP:
                continue
            if name == "location":
                value = self._virtual_location(value)
            out.append((name, value))
        self._reply(h, resp.status, resp.body, out)

    def _virtual_location(self, value: str) -> str:
        for r in self.routes.values():
            if (rest := _strip_origin(value, r.real_origin)) is not None:
                return r.virtual_origin + rest
        if self.default_route and (rest := _strip_origin(value, self.default_route.real_origin)) is not None:
            return self.base_url + rest
        return value
