"""Known-vulnerability (CVE) scan with nuclei templates (roadmap E1).

nuclei does not run. A stand-in script on disk is started with the argv and
environment zhai-probe builds; like real nuclei it reads the ``-l`` targets
file and sends its probes through ``-proxy``, so the scoped proxy's routing,
method filter, budget and refusals are what is under test. It writes JSONL
results in nuclei's format to ``-o``.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests._helpers import fake_resolver, make_config, make_deps
from zero_harm_ai_probe.approval import UNATTENDED_STEPS
from zero_harm_ai_probe.cli import Probe
from zero_harm_ai_probe.components import vuln_scan
from zero_harm_ai_probe.components.base import Finding, PhaseSkipped
from zero_harm_ai_probe.components.vuln_scan import (
    VulnScanComponent,
    build_command,
    collect_targets,
    discovered_service_urls,
)
from zero_harm_ai_probe.config import (
    ApiTarget,
    ConfigError,
    EngagementConfig,
    Permissions,
    VulnScan,
    WebAppScan,
    vuln_scan_problems,
)
from zero_harm_ai_probe.scope import ScopeError

DOMAIN = "staging.example.com"

FAKE_NUCLEI = r'''
import http.client, json, os, socket, sys
from urllib.parse import urlsplit

args = sys.argv[1:]
def opt(name):
    return args[args.index(name) + 1]
here = os.path.dirname(os.path.abspath(sys.argv[0]))
opts = json.load(open(os.path.join(here, "opts.json"))) if os.path.exists(os.path.join(here, "opts.json")) else {}
with open(os.path.join(here, "call.json"), "w") as fh:
    json.dump({"argv": sys.argv, "env": dict(os.environ)}, fh)
proxy = urlsplit(opt("-proxy"))
targets = [t for t in open(opt("-l")).read().split() if t]

def send(method, url):
    conn = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=5)
    try:
        conn.request(method, url, headers={"Host": urlsplit(url).netloc})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", "replace")
    finally:
        conn.close()

def raw(base, request):
    """Like nuclei's raw (unsafe: true) templates: CONNECT, then hand-written bytes."""
    authority = urlsplit(base).netloc
    with socket.create_connection((proxy.hostname, proxy.port), timeout=5) as s:
        s.sendall(f"CONNECT {authority}:80 HTTP/1.1\r\nHost: {authority}:80\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        if b" 200 " not in head.split(b"\r\n")[0]:
            return head.decode()
        s.sendall(request.replace("{{Hostname}}", authority).encode())
        s.shutdown(socket.SHUT_WR)
        data = b""
        while chunk := s.recv(65536):
            data += chunk
        return data.decode("utf-8", "replace")

RAW_GET = "GET /icons/.%%32%65/.%%32%65/etc/passwd HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"
RAW_POST = ("POST /cgi-bin/.%%32%65/bin/sh HTTP/1.1\r\nHost: {{Hostname}}\r\nContent-Length: 2\r\n\r\nid")

results = []
for base in targets:
    for _ in range(int(opts.get("repeat", 1))):
        status, body = send("GET", base + "icons/.%2e/%2e%2e/etc/passwd")
        if status == 429:
            break
        if "root:x:0:0:" in body:
            results.append({
                "template-id": "CVE-2021-41773", "type": "http", "host": base,
                "matched-at": base + "icons/.%2e/%2e%2e/etc/passwd", "matcher-name": "LFI",
                "info": {"name": "Apache 2.4.49 - Path Traversal and Remote Code Execution", "severity": "high",
                         "description": "Path traversal in Apache 2.4.49.", "tags": ["cve", "lfi"],
                         "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
                         "classification": {"cve-id": ["cve-2021-41773"], "cwe-id": ["cwe-22"],
                                            "cvss-score": 7.5}},
            })
    send("POST", base + "cgi-bin/sh")            # refused by the method filter
    send("GET", "http://oast.example.org/x")     # refused: outside the routes
    if "root:x:0:0:" in raw(base, RAW_GET):       # raw template: through a checked tunnel
        results.append({
            "template-id": "CVE-2021-42013", "type": "http", "host": base,
            "matched-at": base + "icons/.%%32%65/.%%32%65/etc/passwd", "matcher-name": "LFI",
            "info": {"name": "Apache 2.4.49/2.4.50 - Path Traversal", "severity": "critical",
                     "tags": ["cve", "lfi"], "classification": {"cve-id": ["cve-2021-42013"]}},
        })
    raw(base, RAW_POST)                          # inside the tunnel, still refused by the method filter
with open(opt("-o"), "w") as fh:
    for r in results:
        fh.write(json.dumps(r) + "\n")
if opts.get("hang"):
    import time
    time.sleep(60)
'''


class Target:
    """A web server that looks like a vulnerable Apache 2.4.49."""

    def __init__(self):
        t = self
        self.requests: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _any(self):
                t.requests.append({"method": self.command, "path": self.path, "host": self.headers["Host"]})
                body = b"root:x:0:0:root:/root:/bin/sh\n" if "etc/passwd" in self.path else b"It works!"
                self.send_response(200)
                self.send_header("Server", "Apache/2.4.49 (Unix)")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_HEAD = _any  # noqa: N815

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.base = f"http://{DOMAIN}:{self.port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def target():
    t = Target()
    yield t
    t.close()


@pytest.fixture
def nuclei(tmp_path, monkeypatch):
    """The stand-in nuclei (``.path``); its argv and environment land in ``.log``."""
    script = tmp_path / "bin" / "nuclei"
    script.parent.mkdir()
    script.write_text(f"#!{sys.executable}\n{FAKE_NUCLEI}")
    script.chmod(0o755)
    monkeypatch.setattr(vuln_scan, "POLL_SECONDS", 0.05)
    # Must never reach nuclei: zhai-probe passes only an allowlisted environment.
    monkeypatch.setenv("ENABLE_CLOUD_UPLOAD", "true")
    monkeypatch.setenv("PDCP_API_KEY", "secret-pdcp-key")
    monkeypatch.setenv("HTTPS_PROXY", "http://corp-proxy.example:3128")
    return SimpleNamespace(path=script, log=script.parent / "call.json",
                           opts=lambda **o: (script.parent / "opts.json").write_text(json.dumps(o)))


def _cfg(tmp_path, nuclei, **vs):
    cfg = make_config(tmp_path, active_scanning=True, require_approval=False)
    cfg.scope.ip_ranges.append("127.0.0.1")
    cfg.scope.rate_limit_rps = 1000
    templates = tmp_path / "templates"
    templates.mkdir(exist_ok=True)
    vs.setdefault("templates", str(templates))
    cfg.vuln_scan = VulnScan(enabled=True, nuclei_command=str(nuclei.path), **vs)
    return cfg


def _run(cfg, prompt=lambda banner: "y", findings=(), **deps):
    deps_ = make_deps(cfg, prompt=prompt, resolver=fake_resolver({DOMAIN: ["127.0.0.1"]}), **deps)
    for f in findings:
        deps_[4].record(f)
    comp = VulnScanComponent(*deps_)
    return comp, comp.run([DOMAIN])


def by_title(findings, text):
    matches = [f for f in findings if text in f.title]
    assert matches, f"no finding with {text!r} in {[f.title for f in findings]}"
    return matches[0]


def _service(host, port, service="http", target="127.0.0.1", **extra):
    ev = {"host": host, "port": port, "protocol": "tcp", "service": service, "product": "Apache httpd",
          "version": "2.4.49", **extra}
    return Finding(phase="infrastructure", target=target, title=f"Service {host}:{port}/tcp", evidence=ev)


# --- The scan ------------------------------------------------------------------------------


def test_scan_goes_only_through_the_scoped_proxy(tmp_path, target, nuclei):
    cfg = _cfg(tmp_path, nuclei, urls=[target.base + "/"])
    comp, findings = _run(cfg)
    call = json.loads(nuclei.log.read_text())
    argv = call["argv"]
    targets_file = argv[argv.index("-l") + 1]
    # nuclei never saw the real target: only virtual .invalid names, reached through the proxy.
    assert "staging" not in " ".join(argv)
    assert argv[argv.index("-proxy") + 1].startswith("http://127.0.0.1:")
    for flag in ("-duc", "-ni", "-omit-raw"):
        assert flag in argv
    assert argv[argv.index("-pt") + 1] == "http"
    assert argv[argv.index("-tags") + 1] == "cve"
    assert "dos" in argv[argv.index("-etags") + 1].split(",")
    assert argv[argv.index("-r") + 1].endswith("resolvers.txt")
    assert not Path(targets_file).exists()  # the work folder is removed afterwards
    # The target got the probe at its pinned address with its real Host header, GET only.
    assert [r["method"] for r in target.requests] == ["GET", "GET"]
    assert {r["host"] for r in target.requests} == {f"{DOMAIN}:{target.port}"}
    assert target.requests[0]["path"] == "/icons/.%2e/%2e%2e/etc/passwd"
    # The raw template's bytes arrived as written (no re-encoding), with the real Host.
    assert target.requests[1]["path"] == "/icons/.%%32%65/.%%32%65/etc/passwd"

    cve = by_title(findings, "nuclei CVE-2021-41773 [high]: Apache 2.4.49")
    assert cve.target == DOMAIN and cve.confidence == "lead"
    assert cve.taxonomy == ["OWASP-A03"]
    assert cve.evidence["cve"] == ["CVE-2021-41773"] and cve.evidence["cwe"] == ["cwe-22"]
    assert cve.evidence["cvss_score"] == 7.5
    assert cve.evidence["instances"][0]["matched_at"].startswith(target.base + "/icons/")

    summary = by_title(findings, "Known-vulnerability scan completed:")
    assert summary.confidence == "lead"
    assert summary.title.startswith("Known-vulnerability scan completed: 2 ")
    assert summary.evidence["requests_forwarded"] == 2
    assert summary.evidence["refused_method"] == 2 and "method_note" in summary.evidence
    assert summary.evidence["method_examples"] == ["POST /cgi-bin/sh", "POST /cgi-bin/.%%32%65/bin/sh"]
    assert summary.evidence["tunnels_opened"] == 2 and summary.evidence["tunnel_requests"] == 1
    assert summary.evidence["refused_tunnel"] == 0
    assert summary.evidence["tunnel_note"].startswith("1 request(s) from raw-request templates")
    raw = by_title(findings, "nuclei CVE-2021-42013 [critical]")
    assert raw.evidence["instances"][0]["matched_at"] == target.base + "/icons/.%%32%65/.%%32%65/etc/passwd"
    assert summary.evidence["targets"] == [{"url": target.base + "/", "from": ["vuln_scan.urls"]}]
    assert Path(summary.evidence["artifact"]).read_text().count("CVE-2021-41773") >= 1
    assert "sa-cve-1.invalid" not in Path(summary.evidence["artifact"]).read_text()
    outside = by_title(findings, "nuclei asked to reach 1 request target(s) outside the engagement")
    assert outside.evidence["examples"] == ["GET http://oast.example.org/x"]
    # Findings went into the shared evidence store.
    assert cve in comp.evidence.findings


def test_nuclei_gets_an_isolated_environment(tmp_path, target, nuclei):
    _run(_cfg(tmp_path, nuclei, urls=[target.base + "/"]))
    env = json.loads(nuclei.log.read_text())["env"]
    for name in ("ENABLE_CLOUD_UPLOAD", "PDCP_API_KEY", "HTTPS_PROXY"):
        assert name not in env
    assert env["HOME"] != os.environ.get("HOME")
    assert env["NUCLEI_CONFIG_DIR"].startswith(env["HOME"])
    # macOS adds __CF_USER_TEXT_ENCODING to every new process itself; zhai-probe does not pass it.
    seen = {name for name in env if not name.startswith("__CF_")}
    assert seen <= set(vuln_scan.ENV_KEEP) | {
        "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "NUCLEI_CONFIG_DIR",
        "DISABLE_CLOUD_UPLOAD_WRN", "NO_PROXY"}


def test_scan_covers_webapp_apis_and_discovered_web_services(tmp_path, target, nuclei):
    cfg = _cfg(tmp_path, nuclei)
    cfg.webapp = WebAppScan(start_urls=[target.base + "/shop/index.html?x=1"])
    cfg.apis = [ApiTarget(name="api", base_url=target.base + "/api/v1")]
    services = [
        _service("127.0.0.1", target.port),
        _service("127.0.0.1", 22, service="ssh"),               # not a web service
        _service("10.0.5.10", 8443, service="http", target=DOMAIN, tunnel="ssl"),
        Finding(phase="discovery", target="127.0.0.1", title="Open port", evidence={"port": 80}),
    ]
    found = collect_targets(cfg, services)
    assert [(t.url, t.sources) for t in found] == [
        (target.base + "/", ["webapp.start_urls", "apis[api]"]),
        (f"http://127.0.0.1:{target.port}/", ["infrastructure: http Apache httpd 2.4.49"]),
        (f"https://{DOMAIN}:8443/", ["infrastructure: http Apache httpd 2.4.49"]),
    ]
    cfg.vuln_scan.include_discovered_services = False
    assert [t.url for t in collect_targets(cfg, services)] == [target.base + "/"]


def test_discovered_service_urls():
    urls = discovered_service_urls([
        _service("10.0.5.7", 443, service="https", target="10.0.5.0/24"),
        _service("10.0.5.7", 8080, service="http-proxy", target="10.0.5.0/24"),
        _service("10.0.5.7", 80, service="http", target="10.0.5.0/24"),
        _service("fd00::7", 8000, service="http", target="fd00::/64"),
        _service("10.0.5.7", 5432, service="postgresql", target="10.0.5.0/24"),
    ])
    assert [u for u, _ in urls] == [
        "https://10.0.5.7/", "http://10.0.5.7:8080/", "http://10.0.5.7/", "http://[fd00::7]:8000/"]


def test_out_of_scope_discovered_service_is_dropped_and_configured_url_aborts(tmp_path, target, nuclei):
    cfg = _cfg(tmp_path, nuclei)
    _, findings = _run(cfg, findings=[_service("127.0.0.1", target.port), _service("192.0.2.9", 80)])
    summary = by_title(findings, "Known-vulnerability scan completed")
    assert summary.evidence["out_of_scope_services"] == ["http://192.0.2.9/"]
    assert [t["url"] for t in summary.evidence["targets"]] == [f"http://127.0.0.1:{target.port}/"]

    cfg = _cfg(tmp_path, nuclei, urls=["http://outside.example.org/"])
    with pytest.raises(ScopeError):
        _run(cfg)


def test_nothing_to_scan_is_inconclusive(tmp_path, nuclei):
    cfg = _cfg(tmp_path, nuclei)
    _, findings = _run(cfg)
    assert [f.title for f in findings] == ["Known-vulnerability scan not run: no web services to scan"]
    assert not nuclei.log.exists()


def test_scan_always_needs_a_human_unless_pre_approved(tmp_path, target, nuclei):
    cfg = _cfg(tmp_path, nuclei, urls=[target.base + "/"])
    _, findings = _run(cfg, prompt=lambda banner: None, auto_yes=True)
    assert findings == [] and not nuclei.log.exists()
    assert "high-impact; human required" in (tmp_path / "evidence" / "audit.log").read_text()

    assert "nuclei_cve_scan" in UNATTENDED_STEPS
    cfg.unattended_approvals = ["nuclei_cve_scan"]
    _, findings = _run(cfg, prompt=lambda banner: None)
    assert by_title(findings, "nuclei CVE-2021-41773")


def test_scan_stops_at_the_budget(tmp_path, target, nuclei):
    nuclei.opts(repeat=5, hang=True)
    cfg = _cfg(tmp_path, nuclei, urls=[target.base + "/"], max_requests=2)
    comp, findings = _run(cfg)
    # Earlier nuclei findings this run did not find again were not rechecked, not fixed.
    [entry] = comp.evidence.incomplete_checks
    assert entry["phase"] == "vulnscan" and entry["target"] == DOMAIN
    assert entry["reason"] == ("Known-vulnerability scan stopped early (request budget used or time window "
                               "closed) after 2 request(s)")
    assert re.match(entry["titles"], "nuclei CVE-2026-109619 [critical]: PHP")
    assert not re.match(entry["titles"], "PHP 8.2.15: 51 known CVE(s) for this version")
    assert by_title(findings, "nuclei CVE-2021-41773").target == entry["target"]
    summary = by_title(findings, "Known-vulnerability scan completed")
    assert summary.title.endswith("(partial)") and summary.confidence == "inconclusive" and summary.summary
    assert summary.evidence["stopped"] == "request budget used or time window closed"
    assert summary.evidence["requests_forwarded"] == 2
    assert len(target.requests) == 2


def test_scan_stops_at_the_timeout(tmp_path, target, nuclei):
    nuclei.opts(hang=True)
    # validate() needs at least 60; 0 makes the timeout immediate here.
    cfg = _cfg(tmp_path, nuclei, urls=[target.base + "/"], timeout_seconds=0)
    comp, findings = _run(cfg)
    summary = by_title(findings, "Known-vulnerability scan")
    assert summary.confidence == "inconclusive" and summary.evidence["stopped"] == "timeout"
    assert "stopped early (timeout)" in comp.evidence.incomplete_checks[0]["reason"]


def test_missing_nuclei_or_templates_is_inconclusive(tmp_path, target, nuclei):
    cfg = _cfg(tmp_path, nuclei, urls=[target.base + "/"])
    cfg.vuln_scan.nuclei_command = "no-such-nuclei"
    comp, findings = _run(cfg)
    assert [f.title for f in findings] == ["Known-vulnerability scan not run: nuclei unavailable (no-such-nuclei)"]
    assert [e["reason"] for e in comp.evidence.incomplete_checks] == [
        "Known-vulnerability scan not run: nuclei unavailable"]

    cfg = _cfg(tmp_path, nuclei, urls=[target.base + "/"], templates=str(tmp_path / "missing"))
    _, findings = _run(cfg)
    assert findings[0].title.startswith("Known-vulnerability scan not run: templates folder")
    assert findings[0].confidence == "inconclusive"
    assert not nuclei.log.exists()


def test_disabled_phase_is_skipped_and_needs_no_tool(tmp_path):
    cfg = make_config(tmp_path)
    comp = VulnScanComponent(*make_deps(cfg))
    assert comp.required_tools == ()
    with pytest.raises(PhaseSkipped):
        comp.run([DOMAIN])


def test_build_command_has_no_way_out():
    cmd = build_command("nuclei", templates="/t", targets_file="/w/targets.txt", resolvers_file="/w/r.txt",
                        output="/w/o.jsonl", proxy_url="http://127.0.0.1:9", vs=VulnScan(enabled=True, templates="/t"),
                        rate=5)
    for risky in ("-dashboard", "-pd", "-cloud-upload", "-headless", "-code", "-file", "-esc", "-lfa", "-fr",
                  "-ut", "-up", "-iserver", "-ai", "-llm", "-env-vars"):
        assert risky not in cmd
    assert cmd[cmd.index("-rl") + 1] == "5"
    assert cmd[cmd.index("-s") + 1] == "critical,high,medium"


# --- Config ----------------------------------------------------------------------------


def test_vuln_scan_config_loads_and_validates(tmp_path):
    path = tmp_path / "e.yaml"
    path.write_text(
        "engagement: {name: t, authorized_by: o, authorization_ref: r}\n"
        "scope: {domains: [staging.example.com]}\n"
        "permissions: {active_scanning: true}\n"
        "vuln_scan:\n  enabled: true\n  templates: lab/nuclei-templates\n"
        "  urls: ['http://staging.example.com:8080/app/']\n  severities: [critical, high]\n"
    )
    cfg = EngagementConfig.load(path)
    assert cfg.vuln_scan.templates == "lab/nuclei-templates"
    assert cfg.vuln_scan.tags == ["cve"] and "intrusive" in cfg.vuln_scan.exclude_tags
    assert cfg.validate() == []
    path.write_text(path.read_text() + "  bogus: 1\n")
    with pytest.raises(ConfigError, match="bogus"):
        EngagementConfig.load(path)


@pytest.mark.parametrize(("change", "message"), [
    ({"templates": ""}, "vuln_scan.templates must name"),
    ({"tags": []}, "vuln_scan.tags must list"),
    ({"tags": ["-cve"]}, "is not a nuclei template tag"),
    ({"exclude_tags": ["fuzz"]}, "templates tagged 'dos'"),
    ({"tags": ["cve", "intrusive"]}, "templates tagged 'intrusive'"),
    ({"severities": ["severe"]}, "'severe' is not one of"),
    ({"methods": ["POST"]}, "POST can change data"),
    ({"max_requests": 0}, "max_requests must be between"),
    ({"timeout_seconds": 10}, "timeout_seconds must be at least 60"),
    ({"nuclei_command": "-x"}, "nuclei_command must name"),
    ({"urls": ["ftp://x"]}, "must start with http"),
    ({"include_webapp": False, "include_discovered_services": False}, "nothing to scan"),
])
def test_vuln_scan_problems(change, message):
    vs = VulnScan(enabled=True, **{"templates": "/t", **change})
    problems = vuln_scan_problems(vs, Permissions())
    assert any(message in p for p in problems), problems


def test_harmful_tags_and_post_are_allowed_with_destructive_checks():
    vs = VulnScan(enabled=True, templates="/t", exclude_tags=[], methods=["GET", "POST"])
    assert vuln_scan_problems(vs, Permissions(destructive_checks=True)) == []
    assert vuln_scan_problems(VulnScan(templates=""), Permissions()) == []  # disabled: not checked


def test_preflight_checks_vuln_scan_urls_and_tool(tmp_path):
    cfg = make_config(tmp_path)
    cfg.vuln_scan = VulnScan(enabled=True, templates="/t", urls=["http://outside.example.org/"],
                             nuclei_command="nuclei")
    probe = Probe(cfg, resolver=fake_resolver({DOMAIN: ["10.0.5.10"]}))
    problems, _ = probe.preflight()
    assert any("vuln_scan.urls[0]: host 'outside.example.org' is not in the authorized scope" in p
               for p in problems)
    assert any(s.name == "nuclei" and "vulnscan" in s.needed_by for s in probe.tool_statuses)
