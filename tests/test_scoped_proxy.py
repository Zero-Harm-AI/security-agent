"""The loopback proxy that active tools (ZAP, Schemathesis) must go through."""

from __future__ import annotations

import http.client
import io
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from zero_harm_ai_probe.pinned_http import Endpoint, PinnedClient, RateLimiter
from zero_harm_ai_probe.scoped_proxy import (
    MAX_REQUEST_BYTES,
    Route,
    ScopedProxy,
    _TunnelRefusal,
    read_tunnel_request,
    virtual_authority,
)

DOMAIN = "staging.example.com"


class Upstream:
    def __init__(self, keep_alive: bool = False):
        up = self
        self.seen: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1" if keep_alive else "HTTP/1.0"

            def log_message(self, *args):
                pass

            def _any(self):
                length = int(self.headers.get("Content-Length") or 0)
                up.seen.append({"method": self.command, "path": self.path, "host": self.headers["Host"],
                                "auth": self.headers.get("Authorization"),
                                "body": self.rfile.read(length).decode() if length else ""})
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", f"http://{DOMAIN}:{up.port}/next")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = json.dumps({"ok": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_POST = do_DELETE = do_HEAD = _any  # noqa: N815

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.port = self.httpd.server_address[1]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def upstream():
    u = Upstream()
    yield u
    u.close()


def _route(upstream, limiter=None, **kw) -> Route:
    client = PinnedClient(Endpoint("http", DOMAIN, upstream.port, "/"), ["127.0.0.1"], limiter or RateLimiter(1000))
    return Route(virtual_authority(1), client, **kw)


def _send(proxy, method, target, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
    try:
        conn.request(method, target, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def test_forward_request_reaches_the_pinned_origin(upstream):
    route = _route(upstream)
    with ScopedProxy([route], methods=["GET"], max_requests=10) as proxy:
        status, _, body = _send(proxy, "GET", "http://sa-target-1.invalid/a?b=1",
                                {"Host": "sa-target-1.invalid", "Proxy-Connection": "keep-alive"})
    assert status == 200 and json.loads(body) == {"ok": True}
    assert upstream.seen == [{"method": "GET", "path": "/a?b=1", "host": f"{DOMAIN}:{upstream.port}",
                              "auth": None, "body": ""}]
    assert proxy.forwarded == 1 and proxy.outside_count == 0
    assert route.to_real("http://sa-target-1.invalid/a?b=1") == f"http://{DOMAIN}:{upstream.port}/a?b=1"
    assert route.to_real("http://sa-target-1.invalidx/a") == "http://sa-target-1.invalidx/a"


def test_everything_outside_the_routes_is_refused_and_recorded(upstream):
    with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=10) as proxy:
        assert _send(proxy, "GET", "http://evil.example.net/x")[0] == 403
        assert _send(proxy, "GET", f"http://{DOMAIN}:{upstream.port}/x")[0] == 403  # the real name: not routed
        assert _send(proxy, "GET", "https://sa-target-1.invalid/x")[0] == 403
        assert _send(proxy, "GET", "/x")[0] == 403  # no default route
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
            s.sendall(b"CONNECT oast.example:443 HTTP/1.1\r\nHost: oast.example:443\r\n\r\n")
            assert b" 403 " in s.recv(200)
    assert upstream.seen == []
    assert proxy.outside_count == 5
    assert proxy.outside[0] == "GET http://evil.example.net/x"
    assert proxy.outside[-1] == "CONNECT oast.example:443"
    assert proxy.refused_tunnel == 0


def test_tunnel_to_a_routed_site_is_refused_unless_allowed(upstream):
    with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=10) as proxy:
        for target in (b"sa-target-1.invalid:80", b"sa-target-1.invalid"):
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
                s.sendall(b"CONNECT " + target + b" HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
                assert b" 403 " in s.recv(200)
    assert upstream.seen == []
    assert proxy.refused_tunnel == 2 and proxy.outside_count == 0
    assert proxy.summary()["refused_tunnel"] == 2
    assert proxy.tunnel_refusal_examples == [
        f"tunnels not allowed: CONNECT sa-target-1.invalid:80 ({DOMAIN}:{upstream.port}) x1",
        f"tunnels not allowed: CONNECT sa-target-1.invalid ({DOMAIN}:{upstream.port}) x1"]
    assert proxy.tunnels_opened == 0


# --- Checked tunnels (nuclei raw / unsafe templates) -----------------------------


def _tunnel(proxy, raw: bytes, authority: bytes = b"sa-target-1.invalid:80") -> tuple[bytes, bytes]:
    """CONNECT, send ``raw`` through the tunnel, half-close, return (connect reply, tunnel bytes)."""
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=10) as s:
        s.sendall(b"CONNECT " + authority + b" HTTP/1.1\r\nHost: " + authority + b"\r\n\r\n")
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = s.recv(1)
            if not chunk:
                return head, b""
            head += chunk
        s.sendall(raw)
        s.shutdown(socket.SHUT_WR)
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    return head, data


RAW_GET = (b"GET /icons/.%%32%65/.%%32%65/etc/passwd HTTP/1.1\r\nHost: sa-target-1.invalid\r\n"
           b"Origin: http://sa-target-1.invalid\r\nX-Odd:  kept as sent \r\n\r\n")


def test_allowed_tunnel_forwards_checked_requests_to_the_pinned_origin(upstream):
    limiter = RateLimiter(1000)
    route = _route(upstream, limiter)
    with ScopedProxy([route], methods=["GET"], max_requests=10, allow_tunnels=True) as proxy:
        head, data = _tunnel(proxy, RAW_GET)
    # At least one header line after the status line: nuclei's rawhttp peeks 5 bytes there.
    assert head.startswith(b"HTTP/1.1 200 ") and b"\r\nProxy-Agent: " in head
    assert data.startswith(b"HTTP/1.0 200 ") and data.endswith(b'{"ok": true}')
    # The path reaches the target exactly as written (no re-encoding); Host is the real one.
    assert upstream.seen == [{"method": "GET", "path": "/icons/.%%32%65/.%%32%65/etc/passwd",
                              "host": f"{DOMAIN}:{upstream.port}", "auth": None, "body": ""}]
    assert proxy.tunnels_opened == 1 and proxy.tunnel_requests == 1 and proxy.forwarded == 1
    assert proxy.refused_tunnel == 0 and limiter.calls == 1 and route.client.sent == 1
    assert proxy.summary()["tunnel_examples"] == [
        f"GET http://{DOMAIN}:{upstream.port}/icons/.%%32%65/.%%32%65/etc/passwd"]


def test_tunnel_carries_several_requests_each_checked():
    upstream = Upstream(keep_alive=True)
    try:
        with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=10, allow_tunnels=True) as proxy:
            raw = (b"GET /a HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n"
                   b"GET /b HTTP/1.1\r\nHost: " + f"{DOMAIN}:{upstream.port}".encode() + b"\r\n\r\n"
                   b"POST /cgi-bin/sh HTTP/1.1\r\nHost: sa-target-1.invalid\r\nContent-Length: 2\r\n\r\nid"
                   b"GET /never HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n")
            _, data = _tunnel(proxy, raw)
    finally:
        upstream.close()
    assert [s["path"] for s in upstream.seen] == ["/a", "/b"]
    assert data.count(b"HTTP/1.1 200 ") == 2
    # The refusal comes after the target's replies, then the tunnel ends.
    assert data.index(b"405 Method Not Allowed") > data.rindex(b'{"ok": true}')
    assert b"Allow: GET" in data
    assert proxy.tunnel_requests == 2 and proxy.forwarded == 2
    assert proxy.refused_method == 1 and proxy.method_examples == ["POST /cgi-bin/sh"]


@pytest.mark.parametrize(("raw", "status", "reason"), [
    (b"GET /x HTTP/1.1\r\nHost: sa-target-1.invalid\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
     411, "Transfer-Encoding"),
    (b"POST /x HTTP/1.1\r\nHost: sa-target-1.invalid\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
     400, "conflicting or invalid Content-Length"),
    (b"POST /x HTTP/1.1\r\nHost: sa-target-1.invalid\r\nContent-Length: -1\r\n\r\n",
     400, "conflicting or invalid Content-Length"),
    (b"GET /x HTTP/1.1\r\nHost: sa-target-1.invalid\r\nX-A: 1\r\n folded\r\n\r\n",
     400, "malformed or folded header line"),
    (b"GET /x HTTP/1.1\r\nHost: sa-target-1.invalid\r\nBad Name: 1\r\n\r\n",
     400, "malformed or folded header line"),
    (b"GET http://evil.example.net/x HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n",
     400, "request target is a URL or authority"),
    (b"GET //evil.example.net/x HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n",
     400, "request target is a URL or authority"),
    (b"GET 127.0.0.1:8080/x HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n",
     400, "request target is a URL or authority"),
    (b"GET /x HTTP/1.1\r\nHost: evil.example.net\r\n\r\n", 403, "Host header names another site"),
    (b"GET /x HTTP/1.1\r\nHost: sa-target-1.invalid\r\nHost: sa-target-1.invalid\r\n\r\n",
     400, "exactly one Host"),
    (b"GET /x HTTP/1.1\r\nX-A: 1\r\n\r\n", 400, "exactly one Host"),
    (b"GET /x HTTP/2.0\r\nHost: sa-target-1.invalid\r\n\r\n", 400, "malformed request line"),
    (b"GET /a b HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n", 400, "malformed request line"),
    (b"GET /x HTTP/1.1\r\nHost: sa-target-1.invalid\r\n", 400, "ended inside its headers"),
    (b"POST /x HTTP/1.1\r\nHost: sa-target-1.invalid\r\nContent-Length: 9\r\n\r\nabc", 400,
     "ended inside its body"),
])
def test_tunnel_refuses_requests_it_cannot_frame_unambiguously(upstream, raw, status, reason):
    with ScopedProxy([_route(upstream)], methods=["GET", "POST"], max_requests=10, allow_tunnels=True) as proxy:
        _, data = _tunnel(proxy, raw)
    assert data.startswith(f"HTTP/1.1 {status} ".encode()) and reason.encode() in data
    assert upstream.seen == [] and proxy.forwarded == 0
    assert proxy.refused_tunnel == 1 and reason in proxy.tunnel_refusal_examples[0]


def test_tunnel_reader_keeps_bytes_and_rewrites_only_the_virtual_host(upstream):
    route = _route(upstream)
    raw = (b"POST /p?q=%%32 HTTP/1.1\nhost: SA-TARGET-1.INVALID:80\nContent-Length: 3\nX-B:\tv\n\nabcGET")
    req = read_tunnel_request(io.BytesIO(raw), route)
    assert req is not None and (req.method, req.target) == ("POST", "/p?q=%%32")
    real = f"{DOMAIN}:{upstream.port}".encode()
    assert req.raw == b"POST /p?q=%%32 HTTP/1.1\nHost: " + real + b"\r\nContent-Length: 3\nX-B:\tv\n\nabc"
    assert read_tunnel_request(io.BytesIO(b"\r\n"), route) is None
    with pytest.raises(_TunnelRefusal, match="too large"):
        read_tunnel_request(io.BytesIO(b"POST /x HTTP/1.1\r\nHost: sa-target-1.invalid\r\n"
                                       + f"Content-Length: {MAX_REQUEST_BYTES + 1}\r\n\r\n".encode()), route)
    with pytest.raises(_TunnelRefusal, match="head too large"):
        read_tunnel_request(io.BytesIO(b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n"), route)


def test_tunnel_requests_share_the_budget_and_window(upstream):
    with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=1, allow_tunnels=True) as proxy:
        assert _send(proxy, "GET", "http://sa-target-1.invalid/plain")[0] == 200
        _, data = _tunnel(proxy, b"GET /x HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n")
    assert data.startswith(b"HTTP/1.1 429 ")
    assert [s["path"] for s in upstream.seen] == ["/plain"]
    assert proxy.exhausted and proxy.refused_budget == 1 and proxy.tunnel_requests == 0


def test_tunnel_skip_patterns_apply(upstream):
    with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=5, allow_tunnels=True,
                     skip_patterns=[r"(?i)logout"]) as proxy:
        _, data = _tunnel(proxy, b"GET /LOGOUT HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n")
    assert data.startswith(b"HTTP/1.1 403 ") and upstream.seen == [] and proxy.refused_skip == 1


def test_tunnels_stay_refused_for_routes_that_carry_credentials_and_for_other_sites(upstream):
    route = _route(upstream, auth=("Authorization", "Bearer REAL"))
    with ScopedProxy([route], methods=["GET"], max_requests=5, allow_tunnels=True) as proxy:
        head, _ = _tunnel(proxy, b"")
        assert head.startswith(b"HTTP/1.0 403 ")
        head, _ = _tunnel(proxy, b"", authority=b"evil.example.net:80")
        assert head.startswith(b"HTTP/1.0 403 ")
        head, _ = _tunnel(proxy, b"", authority=b"sa-target-1.invalid:443")
        assert head.startswith(b"HTTP/1.0 403 ")
    assert upstream.seen == []
    assert proxy.refused_tunnel == 1 and proxy.outside_count == 2 and proxy.tunnels_opened == 0


def test_tunnel_to_a_dead_target_reports_an_upstream_error():
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    port = dead.getsockname()[1]
    dead.close()
    client = PinnedClient(Endpoint("http", DOMAIN, port, "/"), ["127.0.0.1"], RateLimiter(1000), timeout=2)
    with ScopedProxy([Route(virtual_authority(1), client)], methods=["GET"], max_requests=5,
                     allow_tunnels=True) as proxy:
        _, data = _tunnel(proxy, b"GET / HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n")
    assert data.startswith(b"HTTP/1.1 502 ") and proxy.errors == 1 and proxy.tunnel_requests == 0


def test_methods_budget_and_time_window(upstream):
    window = {"open": True}
    with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=2,
                     in_window=lambda: window["open"]) as proxy:
        assert _send(proxy, "DELETE", "http://sa-target-1.invalid/users/1")[0] == 405
        assert _send(proxy, "POST", "http://sa-target-1.invalid/x", body=b"{}")[0] == 405
        status, headers, _ = _send(proxy, "QUERY", "http://sa-target-1.invalid/q")
        assert status == 405 and headers["Allow"] == "GET"  # not http.server's 501
        assert _send(proxy, "GET", "http://sa-target-1.invalid/1")[0] == 200
        window["open"] = False
        assert _send(proxy, "GET", "http://sa-target-1.invalid/2")[0] == 429
        window["open"] = True
        assert _send(proxy, "GET", "http://sa-target-1.invalid/3")[0] == 200
        assert _send(proxy, "GET", "http://sa-target-1.invalid/4")[0] == 429
    assert [s["path"] for s in upstream.seen] == ["/1", "/3"]
    assert proxy.refused_method == 3 and proxy.method_examples == ["DELETE /users/1", "POST /x", "QUERY /q"]
    assert proxy.exhausted and proxy.refused_budget == 2


def test_skip_patterns_match_the_real_url(upstream):
    with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=10,
                     skip_patterns=[r"(?i)log[-_]?out", rf"^http://{DOMAIN}:\d+/createdb"]) as proxy:
        assert _send(proxy, "GET", "http://sa-target-1.invalid/LogOut")[0] == 403
        assert _send(proxy, "GET", "http://sa-target-1.invalid/createdb")[0] == 403
        assert _send(proxy, "GET", "http://sa-target-1.invalid/x/createdb")[0] == 200
    assert [s["path"] for s in upstream.seen] == ["/x/createdb"]
    assert proxy.refused_skip == 2 and proxy.skip_examples[1] == f"GET http://{DOMAIN}:{upstream.port}/createdb"


def test_every_request_waits_on_the_shared_limiter(upstream):
    limiter = RateLimiter(1000)
    with ScopedProxy([_route(upstream, limiter)], methods=["GET"], max_requests=10) as proxy:
        for _ in range(3):
            _send(proxy, "GET", "http://sa-target-1.invalid/")
    assert limiter.calls == 3


def test_auth_is_injected_or_swapped_for_a_placeholder(upstream):
    always = _route(upstream, auth=("Authorization", "Bearer REAL"))
    with ScopedProxy([always], methods=["GET"], max_requests=10) as proxy:
        _send(proxy, "GET", "http://sa-target-1.invalid/a")
        _send(proxy, "GET", "http://sa-target-1.invalid/b", {"authorization": "Bearer forged"})
    assert [s["auth"] for s in upstream.seen] == ["Bearer REAL", "Bearer REAL"]
    upstream.seen.clear()
    swap = _route(upstream, auth=("Authorization", "Bearer REAL"), placeholder="PH-123")
    with ScopedProxy([], methods=["GET"], max_requests=10, default_route=swap) as proxy:
        _send(proxy, "GET", "/a", {"Authorization": "Bearer PH-123"})
        _send(proxy, "GET", "/b")  # e.g. Schemathesis's ignored_auth check: left without credentials
        _send(proxy, "GET", "/c", {"Authorization": "Bearer other"})
        _send(proxy, "GET", f"{proxy.base_url}/d", {"Authorization": "Bearer PH-123"})
    assert [s["auth"] for s in upstream.seen] == ["Bearer REAL", None, "Bearer other", "Bearer REAL"]


def test_redirect_to_the_target_is_rewritten_to_the_proxy(upstream):
    with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=10) as proxy:
        status, headers, _ = _send(proxy, "GET", "http://sa-target-1.invalid/redirect")
    assert status == 302
    assert headers["location"] == "http://sa-target-1.invalid/next"
    assert len(upstream.seen) == 1  # not followed by the proxy


def test_large_or_chunked_bodies_are_refused(upstream):
    with ScopedProxy([_route(upstream)], methods=["POST"], max_requests=10) as proxy:
        assert _send(proxy, "POST", "http://sa-target-1.invalid/x", body=b"a" * (1024 * 1024 + 1))[0] == 413
        assert _send(proxy, "POST", "http://sa-target-1.invalid/x", body=b'{"a": 1}')[0] == 200
    assert upstream.seen[-1]["body"] == '{"a": 1}'


def test_refusals_read_the_unsent_body_so_the_reply_is_not_lost(upstream):
    # Closing with unread data resets the connection; on macOS the client then
    # lost the 405/413 reply mid-send.
    with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=10) as proxy:
        for _ in range(5):
            assert _send(proxy, "POST", "http://sa-target-1.invalid/x", body=b"a" * (512 * 1024))[0] == 405
    assert upstream.seen == []


def test_tunnel_allows_relative_targets_some_templates_need(upstream):
    # e.g. CVE-2022-21371 sends "GET .//WEB-INF/web.xml"; it still only reaches the pinned address.
    with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=5, allow_tunnels=True,
                     skip_patterns=[r"/\.\./secret"]) as proxy:
        _, data = _tunnel(proxy, b"GET .//WEB-INF/web.xml HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n")
        _, refused = _tunnel(proxy, b"GET ../secret HTTP/1.1\r\nHost: sa-target-1.invalid\r\n\r\n")
    assert data.startswith(b"HTTP/1.0 ") and refused.startswith(b"HTTP/1.1 403 ")
    assert [s["path"] for s in upstream.seen] == [".//WEB-INF/web.xml"]
    assert proxy.refused_skip == 1 and proxy.refused_tunnel == 0


def test_upstream_errors_keep_examples():
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    port = dead.getsockname()[1]
    dead.close()
    client = PinnedClient(Endpoint("http", DOMAIN, port, "/"), ["127.0.0.1"], RateLimiter(1000), timeout=2)
    with ScopedProxy([Route(virtual_authority(1), client)], methods=["GET"], max_requests=5) as proxy:
        assert _send(proxy, "GET", "http://sa-target-1.invalid/a?b=1")[0] == 502
    assert proxy.summary()["upstream_error_examples"] == [f"ConnectionRefusedError: GET http://{DOMAIN}:{port}/a?b=1"]


def test_tunnel_refusal_examples_name_the_service_and_count_repeats(upstream):
    # nuclei runs each template once per service: the same refusal repeats per service.
    other = Upstream()
    try:
        client = PinnedClient(Endpoint("http", "other.example.com", other.port, "/"), ["127.0.0.1"],
                              RateLimiter(1000))
        routes = [_route(upstream), Route(virtual_authority(2), client)]
        bad = b"GET /x HTTP/1.1\r\nHost: evil.example.net\r\n\r\n"
        with ScopedProxy(routes, methods=["GET"], max_requests=10, allow_tunnels=True) as proxy:
            for _ in range(2):
                _tunnel(proxy, bad)
            _tunnel(proxy, bad, authority=b"sa-target-2.invalid:80")
    finally:
        other.close()
    assert proxy.refused_tunnel == 3
    assert proxy.summary()["tunnel_refusal_examples"] == [
        f"Host header names another site: GET /x ({DOMAIN}:{upstream.port}) x2",
        f"Host header names another site: GET /x (other.example.com:{other.port}) x1"]
