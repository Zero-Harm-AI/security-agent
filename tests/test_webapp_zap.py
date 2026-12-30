"""Webapp passive scan: zhai-probe's crawler plus ZAP as an offline analyzer.

ZAP is never run. ``subprocess.Popen`` is replaced by a fake that serves ZAP's
JSON API on the port from the command line, imports the HAR file it is given,
and raises alerts from what the recorded responses contain, like a few of
ZAP's passive rules. The target site is a local HTTP server on 127.0.0.1 that
the fake DNS maps ``staging.example.com`` to, so scope checks, pinning, the
rate limiter and the crawler run for real.
"""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from tests._helpers import fake_resolver, make_config, make_deps, sequence_resolver
from zero_harm_ai_probe.cli import Probe
from zero_harm_ai_probe.components import WebAppComponent, web_crawl, zap_passive
from zero_harm_ai_probe.components import webapp as webapp_module
from zero_harm_ai_probe.components.base import Finding, PhaseSkipped
from zero_harm_ai_probe.config import (
    DEFAULT_SKIP_URL_PATTERNS,
    ConfigError,
    EngagementConfig,
    WebAppScan,
    ZapActiveScan,
    webapp_problems,
)
from zero_harm_ai_probe.pinned_http import RateLimiter
from zero_harm_ai_probe.scope import ScopeError

DOMAIN = "staging.example.com"
OUTSIDE = "evil.example.net"


# --- The target site ------------------------------------------------------------


class Site:
    def __init__(self):
        site = self
        self.requests: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):  # noqa: N802
                site.requests.append({"path": self.path, "host": self.headers["Host"],
                                      "ua": self.headers["User-Agent"]})
                status, headers, body = site.page(self.path)
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                site.requests.append({"path": self.path, "method": "POST"})
                self.send_response(405)
                self.end_headers()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.base = f"http://{DOMAIN}:{self.port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def paths(self) -> list[str]:
        return [r["path"] for r in self.requests]

    def page(self, path):
        html = [("Content-Type", "text/html; charset=utf-8")]
        if path == "/":
            return 200, html, f"""<html><head><script src="/static/app.js"></script></head><body>
                <a href="/about">About</a> <a href="/about#team">Team</a>
                <a href="http://{OUTSIDE}/phish">x</a> <a href="http://127.0.0.2:{self.port}/">x</a>
                <a href="/logout">Log out</a> <a href="/account/delete?id=1">Delete</a>
                <a href="mailto:a@b.c">mail</a> <a href="javascript:alert(1)">js</a>
                <a href="/redirect-out">r1</a> <a href="/redirect-in">r2</a>
                <img src="/logo.png">
                <form action="/search" method="post"><input name="q"></form>
                </body></html>""".encode()
        if path == "/about":
            return 200, html, b'<base href="/team/"><a href="member">m</a><a href="/deep/1">d</a>'
        if path.startswith("/deep/"):
            n = int(path.rsplit("/", 1)[1])
            return 200, html, f'<a href="/deep/{n + 1}">next</a>'.encode()
        if path == "/redirect-out":
            return 302, [("Location", f"http://{OUTSIDE}/landing")], b""
        if path == "/redirect-in":
            return 302, [("Location", "/landing")], b""
        if path == "/landing":
            return 200, [*html, ("Set-Cookie", "sid=abc123; Path=/"), ("Set-Cookie", "theme=dark; HttpOnly"),
                         ("X-Content-Type-Options", "nosniff")], b"<p>welcome</p>"
        if path == "/robots.txt":
            return 200, [("Content-Type", "text/plain")], b"User-agent: *\nDisallow: /private\nDisallow: /*.bak\n"
        if path == "/sitemap.xml":
            return 200, [("Content-Type", "application/xml")], (
                f"<urlset><url><loc>{self.base}/from-sitemap</loc></url>"
                f"<url><loc>http://{OUTSIDE}/s</loc></url></urlset>").encode()
        if path in ("/static/app.js", "/team/member", "/private", "/from-sitemap"):
            return 200, [("Content-Type", "text/plain")], b"ok"
        return 404, html, b"not found"


@pytest.fixture
def site():
    s = Site()
    yield s
    s.close()


# --- Fake ZAP ------------------------------------------------------------------------


class FakeZap:
    """Behaves like ZAP's API as far as zhai-probe can see."""

    instances: list[FakeZap] = []

    def __init__(self, cmd, *, misbehave=False, confirm_proxy=True, drop_import=False):
        self.cmd = list(cmd)
        self.misbehave = misbehave
        self.confirm_proxy = confirm_proxy
        self.drop_import = drop_import
        args = dict(zip(cmd[1::2], cmd[2::2], strict=False))
        self.port = int(args["-port"])
        self.key = next(c.split("=", 1)[1] for c in cmd if c.startswith("api.key="))
        self.proxy: dict = {}
        self.proxy_enabled = False
        self.messages: list[dict] = []
        self.calls: list[str] = []
        self.bad_keys = 0
        self.running = True
        self.returncode = None
        zap = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):  # noqa: N802
                parts = urlsplit(self.path)
                params = {k: v[0] for k, v in parse_qs(parts.query).items()}
                if self.headers.get("X-ZAP-API-Key") != zap.key:
                    zap.bad_keys += 1
                    return self._json(403, {"code": "bad_api_key"})
                _, _, component, kind, name, _ = parts.path.split("/")
                zap.calls.append(f"{component}/{name}")
                self._json(200, zap.handle(component, kind, name, params))

            def _json(self, status, data):
                body = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True).start()
        FakeZap.instances.append(self)

    # --- API ---
    def handle(self, component, kind, name, p):
        if name == "version":
            return {"version": "2.16.0"}
        if name == "setHttpProxy":
            self.proxy = {"host": p["host"], "port": p["port"]}
            return {"Result": "OK"}
        if name == "setHttpProxyEnabled":
            self.proxy_enabled = p["enabled"] == "true" and self.confirm_proxy
            return {"Result": "OK"}
        if name == "isHttpProxyEnabled":
            return {"enabled": str(self.proxy_enabled).lower()}
        if name == "getHttpProxy":
            return {"httpProxy": {**self.proxy, "realm": "", "username": ""}}
        if name == "importHar":
            har = json.loads(Path(p["filePath"]).read_text())
            if not self.drop_import:
                self.messages.extend(har["log"]["entries"])
            if self.misbehave:
                self._phone_home()
            return {"Result": "OK"}
        if name == "recordsToScan":
            return {"recordsToScan": "0"}
        if name == "numberOfMessages":
            return {"numberOfMessages": str(len(self.messages))}
        if name == "alerts":
            alerts = self._alerts()
            start, count = int(p.get("start", 0)), int(p.get("count", 0)) or len(alerts)
            return {"alerts": alerts[start:start + count]}
        if name == "shutdown":
            threading.Thread(target=self.stop, daemon=True).start()
            return {"Result": "OK"}
        return {"Result": "OK"}

    def _phone_home(self):
        """What a misbehaving add-on would do: send through the upstream proxy."""
        with socket.create_connection((self.proxy["host"], int(self.proxy["port"])), timeout=5) as s:
            s.sendall(b"CONNECT www.example.org:443 HTTP/1.1\r\nHost: www.example.org:443\r\n\r\n")
            s.recv(100)

    def _alerts(self):
        alerts = []
        for m in self.messages:
            url = m["request"]["url"]
            headers = {}
            for h in m["response"]["headers"]:
                headers.setdefault(h["name"].lower(), []).append(h["value"])
            if "x-content-type-options" not in headers:
                alerts.append({"alert": "X-Content-Type-Options Header Missing", "pluginId": "10021",
                               "risk": "Low", "confidence": "Medium", "url": url, "method": "GET",
                               "param": "x-content-type-options", "evidence": "", "cweid": "693",
                               "wascid": "15", "description": "The Anti-MIME-Sniffing header is not set."})
            for cookie in headers.get("set-cookie", []):
                if "httponly" not in cookie.lower():
                    alerts.append({"alert": "Cookie No HttpOnly Flag", "pluginId": "10010", "risk": "Low",
                                   "confidence": "Medium", "url": url, "method": "GET",
                                   "param": cookie.split("=")[0], "evidence": "Set-Cookie: " + cookie,
                                   "cweid": "1004", "wascid": "13"})
            if m["response"]["status"] == 404:
                alerts.append({"alert": "Noise", "pluginId": "1", "risk": "Medium",
                               "confidence": "False Positive", "url": url})
        return alerts

    # --- Process ---
    def stop(self):
        if self.running:
            self.running = False
            self.returncode = 0
            self.httpd.shutdown()
            self.httpd.server_close()

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def terminate(self):
        self.stop()

    def kill(self):
        self.stop()


@pytest.fixture
def zap(monkeypatch):
    """Install the fake ZAP. Returns a dict of options for the next start."""
    options: dict = {}
    FakeZap.instances.clear()
    monkeypatch.setattr(zap_passive, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(zap_passive.shutil, "which",
                        lambda name: "/opt/zap/zap.sh" if name == "zap.sh" else None)
    monkeypatch.setattr(zap_passive.subprocess, "Popen", lambda cmd, **kw: FakeZap(cmd, **options))
    yield options
    for z in FakeZap.instances:
        z.stop()


# --- Helpers -------------------------------------------------------------------------


def _cfg(tmp_path, site, **scan):
    cfg = make_config(tmp_path, **{k: scan.pop(k) for k in ("active_scanning", "require_approval",
                                                            "time_windows") if k in scan})
    cfg.scope.ip_ranges.append("127.0.0.1")
    cfg.scope.rate_limit_rps = 1000  # the limiter itself is tested in test_webapp_ai.py
    scan.setdefault("start_urls", [site.base + "/"])
    cfg.webapp = WebAppScan(**scan)
    return cfg


def _component(cfg, resolver=None, **kwargs):
    resolver = resolver or fake_resolver({DOMAIN: ["127.0.0.1"]})
    return WebAppComponent(*make_deps(cfg, resolver=resolver, **kwargs))


def _run(tmp_path, site, *, resolver=None, deps=None, **scan):
    scan.setdefault("active_scanning", True)
    scan.setdefault("require_approval", False)
    comp = _component(_cfg(tmp_path, site, **scan), resolver, **(deps or {}))
    return comp, comp.run([DOMAIN])


def _summary(findings):
    return next(f for f in findings if f.title.startswith("Passive web scan"))


# --- URL handling --------------------------------------------------------------------


@pytest.mark.parametrize(("raw", "expected"), [
    ("HTTP://Staging.Example.COM:80/a#frag", "http://staging.example.com/a"),
    ("https://staging.example.com:443", "https://staging.example.com/"),
    ("https://staging.example.com:8443/x?q=1 2", "https://staging.example.com:8443/x?q=1%202"),
    ("http://[::1]:8080/", "http://[::1]:8080/"),
    ("http://staging.example.com/a b", "http://staging.example.com/a%20b"),
    ("http://staging.example.com/%41", "http://staging.example.com/%41"),
    ("mailto:a@b.c", None),
    ("javascript:alert(1)", None),
    ("ftp://staging.example.com/", None),
    ("http://user:pw@staging.example.com/", None),
    ("http://staging.example.com/\r\nX-Injected: 1", None),
    ("http://staging.example.com:99999/", None),
    ("http://staging.example.com/" + "a" * 3000, None),
])
def test_normalize_url(raw, expected):
    assert web_crawl.normalize_url(raw) == expected


def test_link_extraction():
    links = web_crawl.html_links("http://h/dir/page", '<base href="/b/"><a href="x">x</a>'
                                 '<script src="//cdn.example/x.js"></script><img src="i.png">'
                                 '<form action="/post"></form><a href="">empty</a><a>none</a>')
    assert links == ["http://h/b/x", "http://cdn.example/x.js"]  # no img, form or empty href
    robots = "User-agent: *\nDisallow: /admin # comment\nAllow: /pub\nDisallow: /*.bak\nDisallow:\nSitemap: /s.xml"
    assert web_crawl.robots_links("http://h/robots.txt", robots) == ["http://h/admin", "http://h/pub", "http://h/s.xml"]
    xml = b'<!DOCTYPE x [<!ENTITY a "aaaa">]><urlset><loc> http://h/1 </loc><LOC>http://h/2</LOC></urlset>'
    assert web_crawl.sitemap_links(xml) == ["http://h/1", "http://h/2"]


# --- Crawl: what is and is not requested ---------------------------------------------


def test_crawl_stays_in_scope_and_uses_pinned_address(tmp_path, site, zap):
    comp, findings = _run(tmp_path, site)
    paths = site.paths
    assert set(paths) == {"/", "/robots.txt", "/sitemap.xml", "/static/app.js", "/about", "/team/member",
                          "/deep/1", "/deep/2", "/deep/3", "/deep/4", "/redirect-out", "/redirect-in",
                          "/landing", "/private", "/from-sitemap"}
    assert len(paths) == len(set(paths))  # each URL once (the #fragment link is the same page)
    # The real Host header went to the pinned address (the fake DNS answer, 127.0.0.1).
    assert {r["host"] for r in site.requests} == {f"{DOMAIN}:{site.port}"}
    assert all(r["ua"] == web_crawl.USER_AGENT for r in site.requests)
    # Never requested: logout/delete links, the form, images, out-of-scope hosts.
    for path in ("/logout", "/account/delete?id=1", "/search", "/logo.png"):
        assert path not in paths
    dropped = next(f for f in findings if f.title.startswith("Crawl dropped"))
    assert dropped.confidence == "inconclusive"
    assert dropped.evidence["out_of_scope_hosts"] == [OUTSIDE, "127.0.0.2"]
    assert "port" not in dropped.evidence
    summary = _summary(findings)
    assert summary.evidence["skipped_by_pattern"] == 2
    assert summary.evidence["pinned_addresses"] == {DOMAIN: ["127.0.0.1"]}


def test_crawl_respects_depth_and_budget(tmp_path, site, zap):
    _run(tmp_path, site, max_depth=1, fetch_robots=False)
    assert "/deep/1" not in site.paths and "/about" in site.paths
    site.requests.clear()
    _, findings = _run(tmp_path, site, max_requests=3)
    assert len(site.requests) == 3
    summary = _summary(findings)
    assert summary.evidence["budget_exhausted"] is True
    assert summary.evidence["urls_left_unvisited"] > 0


def test_crawl_shares_the_phase_rate_limiter(tmp_path, site):
    cfg = _cfg(tmp_path, site, active_scanning=True, require_approval=False)
    comp = _component(cfg)
    limiter = RateLimiter(1000)
    result = web_crawl.Crawler(comp, limiter, cfg.webapp).run()
    assert limiter.calls == result.requests == len(site.requests)


def test_crawl_resolves_each_host_once(tmp_path, site):
    """A rebinding DNS server's second answer (cloud metadata) is never used."""
    resolver = sequence_resolver(["127.0.0.1"], ["169.254.169.254"])
    cfg = _cfg(tmp_path, site, active_scanning=True, require_approval=False)
    comp = _component(cfg, resolver)
    result = web_crawl.Crawler(comp, RateLimiter(1000), cfg.webapp).run()
    assert resolver.calls == [DOMAIN]
    assert result.pages == len(site.requests) > 5


def test_crawl_refuses_an_internal_address_for_the_domain(tmp_path, site, zap):
    """Without 127.0.0.1 in the IP ranges, a domain resolving to it is refused."""
    cfg = _cfg(tmp_path, site, active_scanning=True, require_approval=False)
    cfg.scope.ip_ranges.remove("127.0.0.1")
    findings = _component(cfg).run([DOMAIN])
    assert site.requests == []
    assert any("Resolved address refused" in f.title for f in findings)
    assert "recorded no responses" in _summary(findings).title


def test_crawl_stops_when_the_time_window_closes(tmp_path, site, zap):
    comp = _component(_cfg(tmp_path, site, active_scanning=True, require_approval=False))
    answers = iter([True, True])
    comp.scope.in_time_window = lambda now=None: next(answers, False)
    findings = comp.run([DOMAIN])
    assert len(site.requests) == 2
    summary = _summary(findings)
    assert summary.evidence["time_window_closed"] is True
    assert summary.confidence == "inconclusive" and "(partial)" in summary.title


# --- ZAP -----------------------------------------------------------------------------


def test_zap_analyzes_recorded_traffic_offline(tmp_path, site, zap):
    comp, findings = _run(tmp_path, site)
    (z,) = FakeZap.instances
    # ZAP: loopback API, silent, throwaway home, upstream proxy confirmed on the sink before import.
    assert z.cmd[:4] == ["zap.sh", "-daemon", "-silent", "-host"]
    assert z.cmd[z.cmd.index("-host") + 1] == "127.0.0.1"
    assert z.calls.index("network/getHttpProxy") < z.calls.index("exim/importHar")
    assert z.proxy["host"] == "127.0.0.1" and z.proxy_enabled
    assert z.bad_keys == 0 and not z.running
    assert not Path(z.cmd[z.cmd.index("-dir") + 1]).exists()  # home removed
    # Everything ZAP saw came from the crawl; nothing extra was requested by ZAP.
    assert len(z.messages) == len(site.requests)

    summary = _summary(findings)
    assert summary.confidence == "lead" and "(partial)" not in summary.title
    ev = summary.evidence
    assert ev["zap_outbound_attempts"] == 0 and ev["zap_version"] == "2.16.0"
    assert "api.key=***REDACTED***" in ev["command"]
    har = json.loads(Path(ev["har"]).read_text())
    assert {e["request"]["url"] for e in har["log"]["entries"]} >= {
        f"{site.base}/", f"{site.base}/landing"}
    landing = next(e for e in har["log"]["entries"] if e["request"]["url"].endswith("/landing"))
    # Both Set-Cookie headers kept, so cookie rules see each one.
    assert [h["value"] for h in landing["response"]["headers"] if h["name"] == "Set-Cookie"] == [
        "sid=abc123; Path=/", "theme=dark; HttpOnly"]

    alerts = [f for f in findings if f.title.startswith("ZAP passive")]
    titles = {f.title.split(":")[0] for f in alerts}
    assert titles == {"ZAP passive [Low] X-Content-Type-Options Header Missing",
                      "ZAP passive [Low] Cookie No HttpOnly Flag"}
    cookie = next(f for f in alerts if "HttpOnly" in f.title)
    assert cookie.target == DOMAIN and cookie.confidence == "lead"
    assert cookie.evidence["instances"][0]["param"] == "sid"
    assert not any("Noise" in f.title for f in findings)  # ZAP false positives dropped
    # Everything was recorded in the shared evidence store.
    assert len(comp.evidence.findings) == len(findings)


def test_zap_network_attempt_is_caught_by_the_sink(tmp_path, site, zap):
    zap["misbehave"] = True
    _, findings = _run(tmp_path, site)
    caught = next(f for f in findings if f.title.startswith("ZAP tried to reach the network"))
    assert caught.evidence["attempts"] == ["CONNECT www.example.org:443 HTTP/1.1"]
    summary = _summary(findings)
    assert summary.confidence == "inconclusive" and "(partial)" in summary.title


def test_empty_zap_import_is_not_reported_as_clean(tmp_path, site, zap):
    """If ZAP took none of the traffic, "no alerts" must not read as a clean result."""
    zap["drop_import"] = True
    _, findings = _run(tmp_path, site)
    assert not any(f.title.startswith("ZAP passive") for f in findings)
    failed = next(f for f in findings if f.title.startswith("Passive web scan did not finish"))
    assert "imported none" in failed.title and failed.confidence == "inconclusive"
    assert Path(failed.evidence["har"]).exists()  # kept for a manual import


def test_no_crawl_when_zap_will_not_confirm_the_sink(tmp_path, site, zap):
    zap["confirm_proxy"] = False
    _, findings = _run(tmp_path, site)
    assert site.requests == []  # fail closed before any traffic
    (finding,) = findings
    assert finding.confidence == "inconclusive"
    assert "did not confirm its upstream proxy" in finding.title


def test_zap_missing_records_inconclusive_and_sends_nothing(tmp_path, site, zap):
    _, findings = _run(tmp_path, site, zap_command="/nowhere/zap.sh")
    assert site.requests == [] and FakeZap.instances == []
    (finding,) = findings
    assert finding.title.startswith("Passive web scan not run: ZAP unavailable")


def test_crawl_needs_approval(tmp_path, site, zap):
    """No active_scanning and no human at the terminal: nothing is sent."""
    _, findings = _run(tmp_path, site, active_scanning=False, require_approval=True)
    assert [f.title for f in findings] == ["Passive web scan not run: not approved"]
    assert site.requests == [] and FakeZap.instances == []
    prompts = []
    _run(tmp_path, site, active_scanning=False, require_approval=True,
         deps={"prompt": lambda banner: prompts.append(banner) or "y"})
    assert "GET only" in prompts[0] and "ZAP itself sends nothing" in prompts[0]
    assert site.requests


def test_out_of_scope_start_url_aborts(tmp_path, site, zap):
    with pytest.raises(ScopeError):
        _run(tmp_path, site, start_urls=[f"http://{OUTSIDE}/"])
    assert site.requests == []


def test_api_key_stays_out_of_report_and_audit_log(tmp_path, site, zap):
    comp, _ = _run(tmp_path, site)
    key = FakeZap.instances[0].key
    report = comp.evidence.write_report()
    for path in (report, Path(comp.config.reporting["evidence_dir"]) / "audit.log"):
        if path.exists():
            assert key not in path.read_text()


def test_webapp_runs_crawl_without_ai_surfaces(tmp_path, site, zap):
    """The phase used to be skipped without ai_surfaces; start URLs are enough now."""
    _, findings = _run(tmp_path, site)
    assert _summary(findings)


# --- Config and preflight ------------------------------------------------------------


def test_webapp_config_loads_and_validates(tmp_path):
    path = tmp_path / "e.yaml"
    path.write_text(
        "engagement: {name: t, authorized_by: o, authorization_ref: r}\n"
        "scope: {domains: [staging.example.com]}\n"
        "webapp:\n  start_urls: ['https://staging.example.com/']\n  max_requests: 50\n"
        "  zap_command: /Applications/ZAP.app/Contents/Java/zap.sh\n"
    )
    cfg = EngagementConfig.load(path)
    assert cfg.webapp.start_urls == ["https://staging.example.com/"]
    assert cfg.webapp.max_requests == 50 and cfg.webapp.max_depth == 5
    assert cfg.webapp.skip_url_patterns == list(DEFAULT_SKIP_URL_PATTERNS)
    assert WebAppComponent.tools_for(cfg) == ("/Applications/ZAP.app/Contents/Java/zap.sh",)
    path.write_text("webapp: {start_url: ['https://x/']}\n")
    with pytest.raises(ConfigError, match="start_url"):
        EngagementConfig.load(path)
    path.write_text("webapp: {fetch_robots: 'no'}\n")
    with pytest.raises(ConfigError, match="fetch_robots"):
        EngagementConfig.load(path)


def test_webapp_problems():
    problems = webapp_problems(WebAppScan(
        start_urls=["ftp://x/", "http://u:p@staging.example.com/"], max_requests=0, max_depth=99,
        skip_url_patterns=["("], zap_command="-x", zap_timeout_seconds=5))
    text = "\n".join(problems)
    for expected in ("must start with http", "credentials", "max_requests", "max_depth",
                     "not a valid regex", "zap_command", "zap_timeout_seconds"):
        assert expected in text
    assert webapp_problems(WebAppScan(start_urls=["https://staging.example.com/app"])) == []


def test_preflight_blocks_out_of_scope_start_url(tmp_path):
    cfg = make_config(tmp_path)
    cfg.webapp = WebAppScan(start_urls=[f"https://{OUTSIDE}/", "https://staging.example.com/"])
    problems, _ = Probe(cfg, resolver=fake_resolver({DOMAIN: ["10.0.5.10"]})).preflight()
    assert any(OUTSIDE in p and "not in the authorized scope" in p for p in problems)
    assert not any("staging.example.com'" in p for p in problems)


# --- Discovered web services (webapp.include_discovered_services) --------------------


def _service(target, port, *, host=None, service="http"):
    """An infrastructure finding for one identified service, as nmap -sV reports it."""
    ev = {"host": host or target, "port": port, "protocol": "tcp", "service": service}
    return Finding(phase="infrastructure", target=target, title=f"Service {host or target}:{port}/tcp",
                   evidence=ev)


def _discovered_run(tmp_path, site, services, **scan):
    scan.setdefault("start_urls", [])
    cfg = _cfg(tmp_path, site, active_scanning=True, require_approval=False, **scan)
    comp = _component(cfg)
    for finding in services:
        comp.evidence.record(finding)
    return comp, comp.run([DOMAIN])


def test_discovered_services_are_not_crawled_by_default(tmp_path, site, zap):
    with pytest.raises(PhaseSkipped, match="nothing configured"):
        _discovered_run(tmp_path / "a", site, [_service(DOMAIN, site.port)])
    assert site.requests == []
    comp, findings = _discovered_run(tmp_path / "b", site, [_service("127.0.0.1", site.port)],
                                     start_urls=[site.base + "/about"], max_depth=0, fetch_robots=False)
    assert site.paths == ["/about"]
    assert "discovered_start_urls" not in _summary(findings).evidence


def test_discovered_services_are_crawled_when_turned_on(tmp_path, site, zap):
    services = [
        _service(DOMAIN, site.port),                                   # domain target: crawled by name
        _service("10.0.5.0/24", 9, host="10.0.5.99", service="ssh"),   # not a web service
        _service("10.0.5.0/24", 80, host="192.168.7.7"),               # not in scope: never requested
    ]
    comp, findings = _discovered_run(tmp_path, site, services, include_discovered_services=True,
                                     max_depth=0, fetch_robots=False)
    assert site.paths == ["/"]
    assert {r["host"] for r in site.requests} == {f"{DOMAIN}:{site.port}"}
    ev = _summary(findings).evidence
    assert ev["start_urls"] == [site.base + "/"]
    assert ev["discovered_start_urls"] == [site.base + "/"]
    assert ev["discovered_out_of_scope"] == ["http://192.168.7.7/"]
    audit = (Path(comp.config.reporting["evidence_dir"]) / "audit.log").read_text()
    assert "crawl 1 start URL(s) (1 of them web services found by the port scan)" in audit


def test_configured_start_url_wins_over_a_discovered_one(tmp_path, site, zap):
    _, findings = _discovered_run(tmp_path, site, [_service(DOMAIN, site.port)],
                                  start_urls=[site.base + "/about"], include_discovered_services=True,
                                  max_depth=0, fetch_robots=False)
    assert site.paths == ["/about"]  # the origin's root is not added next to the listed URL
    ev = _summary(findings).evidence
    assert ev["start_urls"] == [site.base + "/about"]
    assert "discovered_start_urls" not in ev


def test_only_out_of_scope_discoveries_skip_the_phase(tmp_path, site, zap):
    with pytest.raises(PhaseSkipped, match="found no in-scope web services"):
        _discovered_run(tmp_path, site, [_service("10.0.5.0/24", 80, host="192.168.7.7")],
                        include_discovered_services=True)
    assert site.requests == []


def test_active_scan_keeps_to_the_listed_start_urls(tmp_path, site, zap, monkeypatch):
    seen = {}

    def fake_active(self, scan):
        seen["start_urls"] = list(scan.start_urls)
        seen["crawled"] = sorted({e["request"]["url"] for e in self.crawl.har_entries})
        return []

    monkeypatch.setattr(webapp_module.ZapActiveCheck, "run", fake_active)
    listed = f"http://127.0.0.1:{site.port}/about"
    _discovered_run(tmp_path, site, [_service(DOMAIN, site.port)], start_urls=[listed],
                    include_discovered_services=True, max_depth=0, fetch_robots=False,
                    active_scan=ZapActiveScan(enabled=True))
    assert seen["start_urls"] == [listed]              # the discovered site is not attacked
    assert seen["crawled"] == [listed, site.base + "/"]  # but its traffic was passively scanned


def test_discovered_services_config(tmp_path):
    path = tmp_path / "e.yaml"
    path.write_text("engagement: {name: t, authorized_by: o, authorization_ref: r}\n"
                    "scope: {domains: [staging.example.com]}\n"
                    "webapp: {include_discovered_services: true}\n")
    cfg = EngagementConfig.load(path)
    assert cfg.webapp.include_discovered_services is True
    assert not cfg.webapp  # no listed start URLs
    assert WebAppComponent.tools_for(cfg) == ("zap.sh",)  # preflight still checks for ZAP
    assert cfg.validate() == []
    assert WebAppScan().include_discovered_services is False
    path.write_text("webapp: {include_discovered_services: 'yes'}\n")
    with pytest.raises(ConfigError, match="include_discovered_services"):
        EngagementConfig.load(path)
