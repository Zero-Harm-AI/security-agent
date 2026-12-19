"""The loopback proxy that active tools (ZAP, Schemathesis) must go through."""

from __future__ import annotations

import http.client
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from security_agent.pinned_http import Endpoint, PinnedClient, RateLimiter
from security_agent.scoped_proxy import Route, ScopedProxy, virtual_authority

DOMAIN = "staging.example.com"


class Upstream:
    def __init__(self):
        up = self
        self.seen: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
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


def test_tunnel_to_a_routed_site_is_refused_and_counted_apart(upstream):
    with ScopedProxy([_route(upstream)], methods=["GET"], max_requests=10) as proxy:
        for target in (b"sa-target-1.invalid:80", b"sa-target-1.invalid"):
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
                s.sendall(b"CONNECT " + target + b" HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
                assert b" 403 " in s.recv(200)
    assert upstream.seen == []
    assert proxy.refused_tunnel == 2 and proxy.outside_count == 0
    assert proxy.summary()["refused_tunnel"] == 2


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
