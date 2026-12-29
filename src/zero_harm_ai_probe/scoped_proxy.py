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
  every ``CONNECT`` to one, is answered 403 and recorded: it means the tool
  tried to reach something outside the engagement.
- **Checked tunnels (opt-in).** nuclei sends raw-request templates
  (``unsafe: true``) through a ``CONNECT`` tunnel. With ``allow_tunnels``, a
  ``CONNECT`` to a routed virtual authority is accepted, but the bytes inside
  are not piped blindly: the proxy reads each request out of the tunnel,
  checks its framing, method, skip patterns, budget and window like any other
  request, waits on the rate limiter, and only then writes that request's
  exact bytes to a connection to the pinned address. A request that cannot be
  framed unambiguously (no ``Content-Length`` agreement, ``Transfer-Encoding``,
  folded or malformed headers, a full URL or ``host:port`` as the target, a
  ``Host`` other than the route's) is refused (``refused_tunnel``) and ends the tunnel.
  Without ``allow_tunnels``, or for a route that injects credentials, every
  ``CONNECT`` to a routed authority is refused and counted in
  ``refused_tunnel``.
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
import socket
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
#: Request line plus headers of one request inside a tunnel.
MAX_TUNNEL_HEAD_BYTES = 64 * 1024
MAX_TUNNEL_HEADERS = 100
#: Bytes relayed back from the target over one tunnel; the tunnel is closed after that.
MAX_TUNNEL_RESPONSE_BYTES = 5 * 1024 * 1024
_TOKEN = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
#: Request targets allowed in a tunnel: printable, no spaces. Absolute-form
#: (``http://...``) and authority-form (``host:port``) are refused separately.
_TUNNEL_TARGET = re.compile(rb"[\x21-\x7e]+")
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
    def real_host_header(self) -> str:
        """The ``Host`` value a request to the real origin carries (as http.client sends it)."""
        e = self.client.endpoint
        host = f"[{e.host}]" if ":" in e.host else e.host
        default = 443 if e.scheme == "https" else 80
        return host + ("" if e.port == default else f":{e.port}")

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


class _TunnelRefusal(Exception):
    """A request inside a tunnel that the proxy will not forward."""

    def __init__(self, status: int, reason: str, example: str = "") -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.example = example


@dataclass
class _TunnelRequest:
    method: str
    target: str
    #: The exact bytes to write to the target (only the Host line may be rewritten).
    raw: bytes


def _read_line(rfile: Any, budget: int) -> bytes:
    line = rfile.readline(budget + 1)
    if len(line) > budget:
        raise _TunnelRefusal(431, "request head too large")
    return line


def read_tunnel_request(rfile: Any, route: Route) -> _TunnelRequest | None:
    """Read one HTTP/1.x request from a tunnel, or None at a clean end of stream.

    The framing rules are strict on purpose: the target must find exactly the
    request the proxy checked, so anything two parsers could read differently
    is refused rather than forwarded.
    """
    budget = MAX_TUNNEL_HEAD_BYTES
    line = _read_line(rfile, budget)
    while line in (b"\r\n", b"\n"):  # Tolerate blank lines between requests (RFC 9112 2.2).
        budget -= len(line)
        line = _read_line(rfile, max(0, budget))
    if not line:
        return None
    budget -= len(line)
    request_line = line.rstrip(b"\r\n")
    parts = request_line.split(b" ")
    if (not line.endswith(b"\n") or len(parts) != 3 or not _TOKEN.fullmatch(parts[0])
            or parts[2] not in (b"HTTP/1.0", b"HTTP/1.1")):
        raise _TunnelRefusal(400, "malformed request line", request_line[:200].decode("latin-1"))
    method, target = parts[0].decode(), parts[1].decode("latin-1")
    example = f"{method} {target}"[:200]
    # Relative targets such as "../../x" or ".//WEB-INF/web.xml" are what some
    # templates test, and still reach only the pinned address. A full URL or an
    # authority is refused: a target that is itself a proxy would fetch it.
    target_ok = (_TUNNEL_TARGET.fullmatch(parts[1]) and b":" not in parts[1].split(b"/", 1)[0]
                 and not parts[1].startswith(b"//"))
    if not target_ok:
        raise _TunnelRefusal(400, "request target is a URL or authority, not a path", example)
    out = [line]
    lengths: set[bytes] = set()
    hosts = 0
    for _ in range(MAX_TUNNEL_HEADERS + 1):
        line = _read_line(rfile, budget)
        budget -= len(line)
        if line in (b"\r\n", b"\n"):
            out.append(line)
            break
        if not line.endswith(b"\n"):
            raise _TunnelRefusal(400, "request ended inside its headers", example)
        name, sep, value = line.rstrip(b"\r\n").partition(b":")
        if not sep or not _TOKEN.fullmatch(name) or b"\r" in value or b"\n" in value:
            raise _TunnelRefusal(400, "malformed or folded header line", example)
        lname, value = name.lower(), value.strip(b" \t")
        if lname == b"transfer-encoding":
            raise _TunnelRefusal(411, "Transfer-Encoding in a tunnel; send a Content-Length", example)
        if lname == b"content-length":
            lengths.update(v.strip(b" \t") for v in value.split(b","))
        if lname == b"host":
            hosts += 1
            given = _authority(value.decode("latin-1"))
            if given == _authority(route.authority):
                line = b"Host: " + route.real_host_header.encode("ascii") + b"\r\n"
            elif given != route.real_host_header.lower():
                raise _TunnelRefusal(403, "Host header names another site", example)
        out.append(line)
    else:
        raise _TunnelRefusal(431, "too many header lines", example)
    if hosts != 1:
        raise _TunnelRefusal(400, "a tunnelled request needs exactly one Host header", example)
    if len(lengths) > 1 or any(not v.isdigit() for v in lengths):
        raise _TunnelRefusal(400, "conflicting or invalid Content-Length", example)
    length = int(lengths.pop()) if lengths else 0
    if length > MAX_REQUEST_BYTES:
        raise _TunnelRefusal(413, "request body too large", example)
    body = rfile.read(length) if length else b""
    if len(body) != length:
        raise _TunnelRefusal(400, "request ended inside its body", example)
    return _TunnelRequest(method.upper(), target, b"".join(out) + body)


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
        allow_tunnels: bool = False,
    ) -> None:
        self.routes = {_authority(r.authority): r for r in routes}
        self.default_route = default_route
        self.methods = {m.upper() for m in methods}
        self.max_requests = max_requests
        self.in_window = in_window
        self.forwarded = 0
        self.errors = 0
        #: "ErrorType: METHOD real URL" for the first distinct upstream errors.
        self.error_examples: list[str] = []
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
        #: ``CONNECT`` to a routed (virtual) authority that was refused (tunnels
        #: not allowed, or a route that injects credentials), plus requests
        #: inside an allowed tunnel refused for their framing or ``Host``.
        #: Counted apart from requests for other sites.
        self.refused_tunnel = 0
        self.allow_tunnels = allow_tunnels
        #: Checked tunnels opened, and requests forwarded through them (also in ``forwarded``).
        self.tunnels_opened = 0
        self.tunnel_requests = 0
        self.tunnel_examples: list[str] = []
        #: Refused tunnels and tunnelled requests: "reason: METHOD target (service)" -> count.
        self._tunnel_refusals: dict[str, int] = {}
        #: Tunnels closed because the target sent more than ``MAX_TUNNEL_RESPONSE_BYTES``.
        self.tunnel_responses_cut = 0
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
            "upstream_error_examples": list(self.error_examples),
            "refused_method": self.refused_method, "method_examples": list(self.method_examples),
            "refused_skip_pattern": self.refused_skip, "skip_examples": list(self.skip_examples),
            "refused_budget_or_window": self.refused_budget, "budget_exhausted": self.exhausted,
            "refused_outside_scope": self.outside_count, "outside_examples": list(self.outside),
            "refused_tunnel": self.refused_tunnel,
            "tunnel_refusal_examples": self.tunnel_refusal_examples,
            "tunnels_opened": self.tunnels_opened, "tunnel_requests": self.tunnel_requests,
            "tunnel_examples": list(self.tunnel_examples), "tunnel_responses_cut": self.tunnel_responses_cut,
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
        if method == "CONNECT" and (tunnel_route := self.routes.get(_authority(h.path))) is not None:
            if self.allow_tunnels and tunnel_route.auth is None:
                return self._tunnel(h, tunnel_route)
            with self._lock:
                self.refused_tunnel += 1
                self._count_refusal(f"tunnels not allowed: CONNECT {h.path}", tunnel_route)
            return self._reply(h, 403, b"refused: tunnels are not allowed; send plain proxy requests\n")
        route, path = (None, "") if method == "CONNECT" else self._route_for(h.path)
        if route is None:
            with self._lock:
                self.outside_count += 1
                example = f"{method} {h.path}"[:200]
                if len(self.outside) < MAX_EXAMPLES and example not in self.outside:
                    self.outside.append(example)
            return self._reply(h, 403, b"refused: outside the engagement scope\n")
        refusal = self._check(route, method, path)
        if refusal is not None:
            return self._reply(h, *refusal)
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
                self._example(self.error_examples,
                              f"{type(exc).__name__}: {method} {route.real_origin}{path}")
            return self._reply(h, 502, f"upstream error: {type(exc).__name__}\n".encode())
        out = []
        for name, value in resp.headers.items():
            if name in _HOP_BY_HOP:
                continue
            if name == "location":
                value = self._virtual_location(value)
            out.append((name, value))
        self._reply(h, resp.status, resp.body, out)

    @property
    def tunnel_refusal_examples(self) -> list[str]:
        """Distinct tunnel refusals with the service and how often each happened.

        The same template runs once per service, so a count per service makes the
        examples add up to ``refused_tunnel`` (unless more than ``MAX_EXAMPLES``
        distinct ones were seen).
        """
        with self._lock:
            return [f"{key} x{count}" for key, count in self._tunnel_refusals.items()]

    def _count_refusal(self, example: str, route: Route) -> None:
        """Count a tunnel refusal under its example (call with the lock held)."""
        key = f"{example[:200]} ({route.real_host_header})"
        if key in self._tunnel_refusals or len(self._tunnel_refusals) < MAX_EXAMPLES:
            self._tunnel_refusals[key] = self._tunnel_refusals.get(key, 0) + 1

    @staticmethod
    def _example(examples: list[str], example: str) -> None:
        """Keep a few distinct examples (call with the lock held)."""
        example = example[:200]
        if len(examples) < MAX_EXAMPLES and example not in examples:
            examples.append(example)

    def _check(self, route: Route, method: str, path: str
               ) -> tuple[int, bytes, list[tuple[str, str]]] | None:
        """Method, skip pattern and budget checks shared by plain and tunnelled requests.

        Returns the refusal reply, or None after counting the request as forwarded.
        """
        if method not in self.methods:
            with self._lock:
                self.refused_method += 1
                self._example(self.method_examples, f"{method} {path.split('?')[0]}")
            allow = [("Allow", ", ".join(sorted(self.methods)))]
            return 405, b"refused: method not allowed by the engagement\n", allow
        # A tunnelled request may use a relative target such as "../x"; match it as "/../x".
        real_url = route.real_origin + (path if path.startswith("/") else "/" + path)
        if any(p.search(real_url) for p in self._skip):
            with self._lock:
                self.refused_skip += 1
                self._example(self.skip_examples, f"{method} {real_url}")
            return 403, b"refused: matches a skip pattern\n", []
        with self._lock:
            if self.forwarded >= self.max_requests or not self.in_window():
                self.refused_budget += 1
                self.exhausted = True
                return 429, b"refused: request budget used or time window closed\n", []
            self.forwarded += 1
        return None

    # --- Checked tunnels ---------------------------------------------------------

    def _tunnel(self, h: BaseHTTPRequestHandler, route: Route) -> None:
        """Serve an accepted ``CONNECT``: forward checked requests, relay the replies.

        Client-to-target bytes only ever leave as whole requests that passed
        ``read_tunnel_request`` and ``_check``. Target-to-client bytes are
        relayed as they come, up to ``MAX_TUNNEL_RESPONSE_BYTES``.
        """
        h.close_connection = True
        h.body_consumed = True  # type: ignore[attr-defined]
        with self._lock:
            self.tunnels_opened += 1
        # The header line is needed: nuclei's raw client (rawhttp) peeks 5 bytes after
        # the status line to skip repeated status lines, and with only "\r\n" left it
        # waits forever and never sends its request.
        h.wfile.write(b"HTTP/1.1 200 Connection established\r\nProxy-Agent: zero-harm-ai-probe\r\n\r\n")
        upstream: socket.socket | None = None
        pump: threading.Thread | None = None
        closing = threading.Event()  # Set once this thread owns the rest of the reply stream.
        refusal: tuple[int, bytes, list[tuple[str, str]]] | None = None
        try:
            while True:
                try:
                    req = read_tunnel_request(h.rfile, route)
                except _TunnelRefusal as exc:
                    with self._lock:
                        self.refused_tunnel += 1
                        self._count_refusal(f"{exc.reason}: {exc.example}" if exc.example else exc.reason,
                                            route)
                    refusal = (exc.status, f"refused: {exc.reason}\n".encode(), [])
                    break
                except OSError:  # Includes the client timeout.
                    break
                if req is None:
                    break
                refusal = self._check(route, req.method, req.target)
                if refusal is not None:
                    break
                route.client.limiter.wait()
                try:
                    if upstream is None:
                        upstream = route.client.open_socket()
                        pump = threading.Thread(target=self._pump, args=(upstream, h, closing),
                                                daemon=True)
                        pump.start()
                    upstream.sendall(req.raw)
                except OSError as exc:
                    with self._lock:
                        self.errors += 1
                        self._example(self.error_examples,
                                      f"{type(exc).__name__}: {req.method} {route.real_origin}{req.target}")
                    refusal = (502, f"upstream error: {type(exc).__name__}\n".encode(), [])
                    break
                route.client.sent += 1
                with self._lock:
                    self.tunnel_requests += 1
                    self._example(self.tunnel_examples, f"{req.method} {route.real_origin}{req.target}")
        finally:
            with self._lock:
                closing.set()
            if upstream is not None:
                try:
                    upstream.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                if pump is not None:
                    # Let the target finish its replies first, so a refusal comes after them.
                    pump.join(timeout=route.client.timeout + 1)
                upstream.close()
            if refusal is not None:
                status, body, headers = refusal
                head = f"HTTP/1.1 {status} {http.client.responses.get(status, 'Refused')}\r\n"
                head += "".join(f"{k}: {v}\r\n" for k, v in headers)
                head += f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                try:
                    h.wfile.write(head.encode("latin-1") + body)
                except OSError:
                    pass

    def _pump(self, upstream: socket.socket, h: BaseHTTPRequestHandler, closing: threading.Event) -> None:
        """Copy the target's replies back into the tunnel until it closes or sends too much."""
        sent = 0
        try:
            while True:
                data = upstream.recv(65536)
                if not data:
                    break
                if sent + len(data) > MAX_TUNNEL_RESPONSE_BYTES:
                    with self._lock:
                        self.tunnel_responses_cut += 1
                    break
                h.wfile.write(data)
                sent += len(data)
        except OSError:
            pass
        try:
            upstream.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        with self._lock:
            if closing.is_set():
                return  # The tunnel thread is ending it, possibly with a refusal still to write.
            try:
                # The target is done: tell the client, so it stops waiting for more.
                h.connection.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _virtual_location(self, value: str) -> str:
        for r in self.routes.values():
            if (rest := _strip_origin(value, r.real_origin)) is not None:
                return r.virtual_origin + rest
        if self.default_route and (rest := _strip_origin(value, self.default_route.real_origin)) is not None:
            return self.base_url + rest
        return value
