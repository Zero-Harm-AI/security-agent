"""Active scans: ZAP active rules (web app and API) and Schemathesis.

Neither tool runs. ZAP is the fake from test_webapp_zap extended with the
active-scan API: its "attacks" go to its upstream proxy exactly as real ZAP
would send them, so the scoped proxy's routing, method filter, budget and
refusals are what is under test. Schemathesis is a stand-in for
``subprocess.run`` that sends a few requests to the ``--url`` it is given and
writes a JUnit report.
"""

from __future__ import annotations

import http.client
import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from tests._helpers import fake_resolver, make_config, make_deps
from tests.test_webapp_zap import FakeZap
from zero_harm_ai_probe.components import WebAppComponent, api_schemathesis, zap_active, zap_passive
from zero_harm_ai_probe.config import (
    DEFAULT_INJECTION_RULES,
    ApiIdentity,
    ApiLogin,
    ApiSchemathesis,
    ApiTarget,
    ApiZapScan,
    EngagementConfig,
    Permissions,
    WebAppScan,
    ZapActiveScan,
    active_scan_problems,
)

DOMAIN = "staging.example.com"
PAYLOAD = "<script>alert(1)</script>"
MISSING_RULES = {"40024", "40033", "90025"}  # alpha/beta add-ons a default ZAP lacks
SPEC = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"},
        "paths": {"/items": {"get": {}, "post": {}}, "/search": {"get": {}}}}


class Target:
    """A web app and API with one reflected XSS (/search?q=)."""

    def __init__(self):
        t = self
        self.requests: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _any(self):
                t.requests.append({"method": self.command, "path": self.path, "host": self.headers["Host"],
                                   "auth": self.headers.get("Authorization")})
                parts = urlsplit(self.path)
                path = parts.path.removeprefix("/api")
                q = parse_qs(parts.query).get("q", [""])[0]
                if path == "/":
                    status, ctype, body = 200, "text/html", b'<a href="/search?q=book">s</a>'
                elif path == "/search":
                    status, ctype, body = 200, "text/html", f"<p>Results for {q}</p>".encode()
                elif path == "/items":
                    if t.need_auth and self.headers.get("Authorization") != "Bearer REAL-TOKEN":
                        status, ctype, body = 401, "application/json", b"{}"
                    else:
                        status, ctype, body = 200, "application/json", b'[{"id": 1}]'
                elif path == "/login":
                    status, ctype, body = 200, "application/json", b'{"token": "REAL-TOKEN"}'
                else:
                    status, ctype, body = 404, "text/html", b"no"
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _any  # noqa: N815

        self.need_auth = False
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.base = f"http://{DOMAIN}:{self.port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def paths(self):
        return [r["path"] for r in self.requests]


@pytest.fixture
def target():
    t = Target()
    yield t
    t.close()


class ActiveZap(FakeZap):
    """FakeZap plus the active scanner and the OpenAPI importer."""

    def __init__(self, cmd, **kw):
        self.policy: dict[str, bool] = {}
        self.urls: list[str] = []
        self.scans: list[str] = []
        self.sent: list[tuple[str, str, int]] = []
        self.found: list[dict] = []
        super().__init__(cmd, **kw)

    def through_proxy(self, method, url):
        conn = http.client.HTTPConnection(self.proxy["host"], int(self.proxy["port"]), timeout=5)
        try:
            conn.request(method, url, headers={"Host": urlsplit(url).netloc})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", "replace")
        finally:
            conn.close()
        self.sent.append((method, url, resp.status))
        return resp.status, body

    def handle(self, component, kind, name, p):
        if component == "ascan":
            return self.ascan(name, p)
        if component == "openapi" and name == "importFile":
            spec = json.loads(Path(p["file"]).read_text())
            for path, ops in spec["paths"].items():
                for method in ops:
                    url = p["target"] + path
                    self.through_proxy(method.upper(), url)
                    self.urls.append(url)
            return {"Result": "OK"}
        if name == "importHar":
            har = json.loads(Path(p["filePath"]).read_text())
            self.urls.extend(e["request"]["url"] for e in har["log"]["entries"])
        return super().handle(component, kind, name, p)

    def ascan(self, name, p):
        if name == "addScanPolicy":
            self.policy = {str(i): True for i in DEFAULT_INJECTION_RULES if str(i) not in MISSING_RULES}
            self.policy["10104"] = True
        elif name == "disableAllScanners":
            self.policy = dict.fromkeys(self.policy, False)
        elif name == "enableScanners":
            for i in p["ids"].split(","):
                if i in self.policy:
                    self.policy[i] = True
        elif name == "scanners":
            return {"scanners": [{"id": i, "enabled": str(on).lower()} for i, on in self.policy.items()]}
        elif name == "scan":
            self.scans.append(p["url"])
            self.attack(p["url"])
            return {"scan": str(len(self.scans) - 1)}
        elif name == "status":
            return {"status": "100"}
        return {"Result": "OK"}

    def attack(self, root):
        for url in [u for u in self.urls if u.startswith(root.rstrip("/"))]:
            parts = urlsplit(url)
            attacked = f"{parts.scheme}://{parts.netloc}{parts.path}?q={quote(PAYLOAD)}"
            status, body = self.through_proxy("GET", attacked)
            if PAYLOAD in body:
                self.found.append({"alert": "Cross Site Scripting (Reflected)", "pluginId": "40012", "risk": "High",
                                   "confidence": "Medium", "url": attacked, "method": "GET", "param": "q",
                                   "attack": PAYLOAD, "evidence": PAYLOAD, "cweid": "79", "wascid": "8"})
            self.through_proxy("POST", url)  # refused by the method filter
        self.through_proxy("GET", "http://oast.example.org/callback")  # refused: outside the routes

    def _alerts(self):
        return super()._alerts() + self.found  # passive alerts must be filtered out


@pytest.fixture
def zap(monkeypatch):
    FakeZap.instances.clear()
    monkeypatch.setattr(zap_passive, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(zap_passive.shutil, "which", lambda name: "/opt/zap/zap.sh" if name == "zap.sh" else None)
    monkeypatch.setattr(zap_active.shutil, "which", lambda name: "/opt/zap/zap.sh" if name == "zap.sh" else None)
    monkeypatch.setattr(zap_passive.subprocess, "Popen", lambda cmd, **kw: ActiveZap(cmd))
    yield
    for z in FakeZap.instances:
        z.stop()


def _cfg(tmp_path, *, active_scanning=True):
    cfg = make_config(tmp_path, active_scanning=active_scanning, require_approval=False)
    cfg.scope.ip_ranges.append("127.0.0.1")
    cfg.scope.rate_limit_rps = 1000
    return cfg


def _run(cfg, prompt=lambda banner: "y", **deps):
    comp = WebAppComponent(*make_deps(cfg, prompt=prompt, resolver=fake_resolver({DOMAIN: ["127.0.0.1"]}), **deps))
    return comp, comp.run([DOMAIN])


def by_title(findings, text):
    matches = [f for f in findings if text in f.title]
    assert matches, f"no finding with {text!r} in {[f.title for f in findings]}"
    return matches[0]


# --- ZAP active scan of the web app ------------------------------------------------------


def test_active_web_scan_goes_only_through_the_scoped_proxy(tmp_path, target, zap):
    cfg = _cfg(tmp_path)
    cfg.webapp = WebAppScan(start_urls=[target.base + "/"], fetch_robots=False,
                            active_scan=ZapActiveScan(enabled=True, max_requests=100))
    comp, findings = _run(cfg)
    passive, active = FakeZap.instances
    assert passive.cmd[passive.cmd.index("-newsession") + 1].endswith("passive")
    assert active.cmd[active.cmd.index("-newsession") + 1].endswith("active")
    # ZAP only ever saw virtual names; its upstream proxy was the scoped proxy, confirmed first.
    assert active.calls.index("network/getHttpProxy") < active.calls.index("exim/importHar")
    assert all(urlsplit(u).hostname.endswith(".invalid") for _, u, _ in active.sent if "oast" not in u)
    # The target got the attack at its pinned address with its real Host header, GET only.
    assert f"/search?q={quote(PAYLOAD)}" in target.paths()
    assert {r["method"] for r in target.requests} == {"GET"}
    assert {r["host"] for r in target.requests} == {f"{DOMAIN}:{target.port}"}
    # Policy: only the configured rules, minus the ones this ZAP lacks.
    assert {i for i, on in active.policy.items() if on} == {str(i) for i in DEFAULT_INJECTION_RULES} - MISSING_RULES
    xss = by_title(findings, "ZAP active [High] Cross Site Scripting (Reflected)")
    assert xss.taxonomy == ["OWASP-A05"] and xss.evidence["tool"] == "zap-active"
    assert xss.evidence["instances"][0]["url"].startswith(target.base + "/search?q=")
    assert xss.evidence["instances"][0]["attack"] == PAYLOAD
    assert not [f for f in findings if f.title.startswith("ZAP active") and "Header Missing" in f.title]
    summary = by_title(findings, "Active web scan completed")
    assert summary.confidence == "lead"
    assert summary.evidence["rules_not_installed"] == sorted(MISSING_RULES, key=lambda r: list(
        map(str, DEFAULT_INJECTION_RULES)).index(r))
    assert summary.evidence["refused_method"] >= 1 and summary.evidence["method_examples"][0].startswith("POST")
    outside = by_title(findings, "ZAP asked to reach 1 request target(s) outside the engagement")
    assert outside.evidence["examples"] == ["GET http://oast.example.org/callback"]


def test_active_web_scan_always_needs_a_human(tmp_path, target, zap):
    cfg = _cfg(tmp_path)
    cfg.webapp = WebAppScan(start_urls=[target.base + "/"], fetch_robots=False,
                            active_scan=ZapActiveScan(enabled=True))
    _, findings = _run(cfg, prompt=lambda banner: None if "Active web scan" in banner else "y", auto_yes=True)
    assert len(FakeZap.instances) == 1  # only the passive scan's ZAP started
    assert not any("Active web scan" in f.title for f in findings)
    assert "high-impact; human required" in (tmp_path / "evidence" / "audit.log").read_text()


def test_active_web_scan_stops_at_the_budget(tmp_path, target, zap):
    cfg = _cfg(tmp_path)
    cfg.webapp = WebAppScan(start_urls=[target.base + "/"], fetch_robots=False,
                            active_scan=ZapActiveScan(enabled=True, max_requests=1))
    _, findings = _run(cfg)
    summary = by_title(findings, "Active web scan completed")
    assert summary.confidence == "inconclusive" and "(partial)" in summary.title
    assert summary.evidence["requests_forwarded"] == 1 and summary.evidence["budget_exhausted"]


def test_active_scan_config(tmp_path):
    path = tmp_path / "e.yaml"
    path.write_text("webapp: {start_urls: ['http://h/'], active_scan: {enabled: true, methods: [GET, POST]}}\n")
    cfg = EngagementConfig.load(path)
    assert cfg.webapp.active_scan.methods == ["GET", "POST"]
    assert active_scan_problems(cfg.webapp, Permissions()) == [
        "webapp.active_scan.methods: POST can change data; it needs permissions.destructive_checks: true."]
    assert active_scan_problems(cfg.webapp, Permissions(destructive_checks=True)) == []
    assert active_scan_problems(WebAppScan(active_scan=ZapActiveScan(enabled=True, scan_rule_ids=[])),
                                Permissions()) == [
        "webapp.active_scan: needs webapp.start_urls to crawl before it attacks.",
        "webapp.active_scan: scan_rule_ids must list at least one ZAP rule ID."]


# --- ZAP API scan ------------------------------------------------------------------------------


def _api(target, tmp_path, **kw) -> ApiTarget:
    spec = tmp_path / "openapi.json"
    spec.write_text(json.dumps(SPEC))
    kw.setdefault("identities", [ApiIdentity(name="a", username="a", password_env="A_PW")])
    return ApiTarget(name="lab-api", base_url=target.base + "/api", openapi_spec=str(spec),
                     login=ApiLogin(path="/login", body={"u": "$USERNAME", "p": "$PASSWORD"}),
                     jwt_checks=False, **kw)


def test_zap_api_scan_imports_the_spec_through_the_proxy_with_the_identity(tmp_path, target, zap, monkeypatch):
    monkeypatch.setenv("A_PW", "pw-a")
    target.need_auth = True
    cfg = _cfg(tmp_path)
    cfg.apis = [_api(target, tmp_path, zap_api_scan=ApiZapScan(enabled=True, identity="a", max_requests=50))]
    _, findings = _run(cfg)
    (z,) = FakeZap.instances
    assert z.calls.index("network/getHttpProxy") < z.calls.index("openapi/importFile")
    assert z.scans == ["http://sa-api-1.invalid/api"]
    # The token reached the target but never ZAP (the proxy added it).
    assert "Bearer REAL-TOKEN" in {r["auth"] for r in target.requests if r["path"].startswith("/api/items")}
    assert "REAL-TOKEN" not in json.dumps(z.calls) + json.dumps(z.cmd)
    assert {r["method"] for r in target.requests} == {"GET", "POST"}  # POST only for the login
    assert [r["path"] for r in target.requests if r["method"] == "POST"] == ["/api/login"]
    xss = by_title(findings, "lab-api: ZAP API [High] Cross Site Scripting (Reflected)")
    assert xss.evidence["instances"][0]["url"].startswith(target.base + "/api/search?q=")
    assert by_title(findings, "lab-api: ZAP API scan completed").confidence == "lead"


# --- Schemathesis ----------------------------------------------------------------------------------


def _arg(cmd, flag):
    return cmd[cmd.index(flag) + 1]


@pytest.fixture
def schemathesis(monkeypatch):
    calls: list[dict] = []
    monkeypatch.setattr(api_schemathesis.shutil, "which", lambda name: "/usr/bin/" + name)

    def run(cmd, **kw):
        calls.append({"cmd": cmd, **kw})
        url = urlsplit(_arg(cmd, "--url"))
        header = _arg(cmd, "--header") if "--header" in cmd else None
        for method, path, auth in (("GET", "/items", True), ("GET", "/items", False), ("POST", "/items", True)):
            conn = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
            headers = dict([header.split(": ", 1)]) if header and auth else {}
            conn.request(method, url.path + path, headers=headers)
            conn.getresponse().read()
            conn.close()
        Path(_arg(cmd, "--report-junit-path")).write_text(
            '<testsuites><testsuite name="schemathesis">'
            '<testcase name="GET /items"><failure message="Server error">500 at '
            f'{url.scheme}://{url.netloc}{url.path}/items</failure></testcase>'
            '<testcase name="GET /search"><failure message="ST401">- ST401 Authentication not enforced</failure>'
            '</testcase><testcase name="GET /ok"/></testsuite></testsuites>')
        return subprocess.CompletedProcess(cmd, 1, "2 failures", "")

    monkeypatch.setattr(api_schemathesis.subprocess, "run", run)
    return calls


def test_schemathesis_runs_behind_the_proxy_with_a_placeholder_token(tmp_path, target, schemathesis,
                                                                      monkeypatch):
    monkeypatch.setenv("A_PW", "pw-a")
    monkeypatch.setenv("HTTPS_PROXY", "http://corp-proxy:3128")
    target.need_auth = True
    cfg = _cfg(tmp_path)
    cfg.apis = [_api(target, tmp_path, schemathesis=ApiSchemathesis(enabled=True, identity="a"))]
    _, findings = _run(cfg)
    (call,) = schemathesis
    cmd = call["cmd"]
    assert cmd[:2] == ["schemathesis", "run"] and Path(cmd[2]).name == "openapi.json"
    assert _arg(cmd, "--url").startswith("http://127.0.0.1:") and _arg(cmd, "--url").endswith("/api")
    assert _arg(cmd, "--max-redirects") == "0" and _arg(cmd, "--include-method") == "GET"
    assert "REAL-TOKEN" not in " ".join(cmd) and "sa-placeholder-" in _arg(cmd, "--header")
    assert "HTTPS_PROXY" not in call["env"] and call["cwd"] != str(Path.cwd())
    items = [r for r in target.requests if r["path"] == "/api/items"]
    assert [r["auth"] for r in items] == ["Bearer REAL-TOKEN", None]  # swapped, and left off when removed
    assert not [r for r in target.requests if r["method"] == "POST" and r["path"] != "/api/login"]
    server_error = by_title(findings, "lab-api: Schemathesis: GET /items failed 1 check(s)")
    assert server_error.taxonomy == ["OWASP-API08", "OWASP-A10"] and server_error.severity == "low"
    assert target.base in server_error.evidence["failures"][0]  # proxy URL mapped back to the target
    assert by_title(findings, "GET /search failed").taxonomy == ["OWASP-API02", "OWASP-A07"]
    summary = by_title(findings, "lab-api: Schemathesis completed: 2 operation(s)")
    assert summary.evidence["refused_method"] == 1 and summary.evidence["test_cases"] == 3
    assert Path(summary.evidence["junit_report"]).exists()


def test_schemathesis_that_cannot_run_is_inconclusive(tmp_path, target, monkeypatch):
    monkeypatch.setattr(api_schemathesis.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(api_schemathesis.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2, "", "schema failed to load"))
    cfg = _cfg(tmp_path)
    cfg.apis = [_api(target, tmp_path, identities=[], schemathesis=ApiSchemathesis(enabled=True))]
    _, findings = _run(cfg)
    f = by_title(findings, "Schemathesis did not finish: exit code 2")
    assert f.confidence == "inconclusive" and "schema failed to load" in f.evidence["stderr_tail"]


def test_missing_openapi_file_is_inconclusive(tmp_path, target, zap, monkeypatch):
    monkeypatch.setattr(api_schemathesis.shutil, "which", lambda name: "/usr/bin/" + name)
    cfg = _cfg(tmp_path)
    api = _api(target, tmp_path, identities=[], schemathesis=ApiSchemathesis(enabled=True),
               zap_api_scan=ApiZapScan(enabled=True))
    api.openapi_spec = str(tmp_path / "nope.yml")
    cfg.apis = [api]
    _, findings = _run(cfg)
    assert by_title(findings, "Schemathesis not run: OpenAPI file").confidence == "inconclusive"
    assert by_title(findings, "ZAP API scan not run: OpenAPI file").confidence == "inconclusive"
    assert target.requests == [] and FakeZap.instances == []


def test_schemathesis_missing_is_inconclusive(tmp_path, target, monkeypatch):
    monkeypatch.setattr(api_schemathesis.shutil, "which", lambda name: None)
    cfg = _cfg(tmp_path)
    cfg.apis = [_api(target, tmp_path, identities=[], schemathesis=ApiSchemathesis(enabled=True))]
    _, findings = _run(cfg)
    assert by_title(findings, "Schemathesis not run: schemathesis unavailable").confidence == "inconclusive"
    assert target.requests == []
