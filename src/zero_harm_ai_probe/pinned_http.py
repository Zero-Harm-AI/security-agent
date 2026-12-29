"""Outbound HTTP to a scope-checked, pinned address, at the engagement's rate.

The AI surface checks (roadmap Phase C) talk HTTP to LLM endpoints and MCP
servers. The same DNS-rebinding rule as the nmap phases applies (see
``ScopeGuard.pin``): the host name is resolved once, every address is checked,
and connections go to those literal addresses. Nothing here resolves a name.
The request still carries the real ``Host`` header, and HTTPS still verifies
the certificate against the real name (SNI), so virtual hosts and TLS work.

Every request waits on a ``RateLimiter`` shared by the phase, so
``scope.rate_limit_rps`` holds across all endpoints. Redirects are never
followed: a 3xx is returned to the caller like any other status.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit

#: Largest response body read into memory.
MAX_BODY_BYTES = 5 * 1024 * 1024


class ResponseTooLarge(OSError):
    """The server sent more than ``MAX_BODY_BYTES``."""


class RateLimiter:
    """Space calls at least ``1 / rps`` seconds apart. Thread-safe."""

    def __init__(
        self,
        rps: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.interval = 1.0 / max(1, int(rps))
        self._clock = clock
        self._sleep = sleep
        self._next = 0.0
        self._lock = threading.Lock()
        self.calls = 0

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            if now < self._next:
                self._sleep(self._next - now)
                now = self._next
            self._next = now + self.interval
            self.calls += 1


@dataclass(frozen=True)
class Endpoint:
    """A parsed http(s) URL: where to connect, and the request target."""

    scheme: str
    host: str
    port: int
    path: str  # path plus query, always starting with "/"

    @classmethod
    def parse(cls, url: str) -> Endpoint:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"not an http(s) URL: {url!r}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        return cls(parts.scheme, parts.hostname.rstrip("."), port, path)

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host.lower(), self.port)

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}{self.path}"


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection to ``address`` that still sends ``Host: <host>``."""

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to ``address``; SNI and certificate checks use ``host``."""

    def __init__(
        self, host: str, port: int, address: str, timeout: float, context: ssl.SSLContext
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._address = address
        self._tls = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()


@dataclass
class PinnedClient:
    """Send requests for one ``Endpoint`` to its pinned ``addresses`` only.

    ``addresses`` come from ``ScopeGuard.pin``. They are tried in order; the
    first that accepts a connection is used for that request.
    """

    endpoint: Endpoint
    addresses: Sequence[str]
    limiter: RateLimiter
    timeout: float = 20.0
    ssl_context: ssl.SSLContext | None = None
    #: Number of requests sent (for evidence).
    sent: int = field(default=0, init=False)

    def __post_init__(self) -> None:
        if not self.addresses:
            raise ValueError("no pinned address to connect to")

    def _connection(self) -> http.client.HTTPConnection:
        last: OSError | None = None
        for address in self.addresses:
            conn: http.client.HTTPConnection
            if self.endpoint.scheme == "https":
                context = self.ssl_context or ssl.create_default_context()
                conn = _PinnedHTTPSConnection(
                    self.endpoint.host, self.endpoint.port, address, self.timeout, context
                )
            else:
                conn = _PinnedHTTPConnection(self.endpoint.host, self.endpoint.port, address, self.timeout)
            try:
                conn.connect()
            except OSError as exc:
                conn.close()
                last = exc
                continue
            return conn
        assert last is not None  # noqa: S101 - addresses is non-empty
        raise last

    def open_socket(self) -> socket.socket:
        """Connect to the first pinned address that answers (TLS-wrapped for https).

        For callers that write their own request bytes, such as the scoped
        proxy's checked tunnels. They must call ``limiter.wait()`` before each
        request and close the socket.
        """
        conn = self._connection()
        sock = conn.sock
        conn.sock = None
        assert sock is not None  # noqa: S101 - _connection always connects
        return sock

    def open(
        self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        """Send a request and return the open connection and response, for streaming.

        The caller must close the connection.
        """
        if not path.startswith("/"):
            raise ValueError(f"request path must start with '/': {path!r}")
        self.limiter.wait()
        conn = self._connection()
        try:
            conn.request(method, path, body=body, headers=dict(headers or {}))
            self.sent += 1
            return conn, conn.getresponse()
        except BaseException:
            conn.close()
            raise

    def request(
        self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None
    ) -> Response:
        """Send a request and read the whole (size-capped) response."""
        conn, resp = self.open(method, path, body, headers)
        try:
            data = resp.read(MAX_BODY_BYTES + 1)
            if len(data) > MAX_BODY_BYTES:
                raise ResponseTooLarge(f"response larger than {MAX_BODY_BYTES} bytes")
            return Response(resp.status, {k.lower(): v for k, v in resp.getheaders()}, data)
        finally:
            conn.close()


def iter_lines(resp: http.client.HTTPResponse, limit: int = MAX_BODY_BYTES) -> Iterator[bytes]:
    """Yield the lines of a streamed response, stopping after ``limit`` bytes."""
    total = 0
    while True:
        line = resp.readline(65537)
        if not line:
            return
        total += len(line)
        if total > limit:
            raise ResponseTooLarge(f"stream larger than {limit} bytes")
        yield line
