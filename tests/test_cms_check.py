"""CMS checks for WordPress, Drupal and Joomla (roadmap E2, part of the vulnscan phase).

Fake CMS sites run on 127.0.0.1 and answer a fixed set of paths. A stand-in
nuclei (like the one in test_vuln_scan) records the templates it was given and
sends one probe through the scoped proxy.
"""

from __future__ import annotations

import json
import re
import sys
import threading
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from tests._helpers import fake_resolver, make_config, make_deps
from zero_harm_ai_probe import cms_data
from zero_harm_ai_probe.approval import UNATTENDED_STEPS
from zero_harm_ai_probe.components import cms_check, vuln_scan
from zero_harm_ai_probe.components.cms_check import (
    Addon,
    addons_in_page,
    detect,
    popular_plugins,
    select_templates,
)
from zero_harm_ai_probe.components.vuln_scan import VulnScanComponent
from zero_harm_ai_probe.config import Permissions, VulnScan, vuln_scan_problems

DOMAIN = "staging.example.com"
DB_SECRET = "s3cr3t-db-pass-value"

WP_HOME = """<!doctype html><html><head>
<meta name="generator" content="WordPress 6.4.2" />
<link rel='stylesheet' href='/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.8' />
<link rel='stylesheet' href='/wp-content/themes/twentytwentyfour/style.css?ver=1.0' />
<script src='/wp-includes/js/jquery/jquery.min.js?ver=3.7.1'></script>
</head><body>Hello</body></html>"""

WP_PAGES = {
    "/": (200, {"Link": '<http://x/wp-json/>; rel="https://api.w.org/"'}, WP_HOME),
    "/wp-content/plugins/contact-form-7/readme.txt": (200, {}, "=== Contact Form 7 ===\nStable tag: 5.8\n"),
    "/wp-content/plugins/akismet/readme.txt": (200, {}, "=== Akismet ===\nStable tag: 5.3\n"),
    "/wp-content/themes/twentytwentyfour/style.css": (200, {}, "/*\nTheme Name: TT4\nVersion: 1.0\n*/"),
    "/wp-login.php": (200, {}, '<form name="loginform" id="loginform"><input id="user_login"></form>'),
    "/xmlrpc.php": (405, {}, "XML-RPC server accepts POST requests only."),
    "/wp-admin/install.php": (200, {}, "<h1>Already Installed</h1><p>You appear to have already installed "
                                       "WordPress.</p>"),
    "/wp-config.php.bak": (200, {}, f"<?php define( 'DB_PASSWORD', '{DB_SECRET}' );"),
    "/wp-json/wp/v2/users": (200, {"Content-Type": "application/json"},
                             json.dumps([{"id": 1, "slug": "siteadmin"}, {"id": 2, "slug": "editor-jo"}])),
    "/?author=1": (301, {"Location": "http://x/author/siteadmin/"}, ""),
    "/?author=3": (301, {"Location": "http://x/author/third-user/"}, ""),
}

DRUPAL_PAGES = {
    "/": (200, {"X-Generator": "Drupal 10 (https://www.drupal.org)"},
          '<html><head><meta name="Generator" content="Drupal 10 (https://www.drupal.org)">'
          '<script src="/core/misc/drupal.js"></script>'
          '<link href="/modules/contrib/token/css/token.css" rel="stylesheet">'
          '<link href="/core/modules/system/css/x.css" rel="stylesheet">'
          '<link href="/themes/contrib/gin/dist/gin.css" rel="stylesheet"></head></html>'),
    "/core/CHANGELOG.txt": (200, {}, "Drupal 10.1.2, 2023-08-01\n---------\n"),
    "/modules/contrib/token/token.info.yml": (200, {}, "name: Token\ntype: module\nversion: '8.x-1.11'\n"),
    "/user/login": (200, {}, '<form class="user-login-form"><input id="edit-name"></form>'),
    "/jsonapi/user/user": (200, {}, json.dumps({"data": [{"attributes": {"name": "drupaladmin"}}]})),
}

JOOMLA_PAGES = {
    "/": (200, {}, '<html><head><meta name="generator" content="Joomla! - Open Source Content Management">'
                   '<script src="/media/system/js/core.js"></script>'
                   '<link href="/components/com_jevents/assets/x.css"></head></html>'),
    "/administrator/manifests/files/joomla.xml": (200, {}, "<extension><version>4.2.7</version></extension>"),
    "/administrator/": (200, {}, '<form id="form-login"><input name="username" id="mod-login-username"></form>'),
}

PLAIN_PAGES = {"/": (200, {"Server": "nginx"}, "<html><body>Just a site about /wp-content/ things</body></html>")}

FAKE_NUCLEI = r'''
import http.client, json, os, sys
from urllib.parse import urlsplit
args = sys.argv[1:]
def opt(name):
    return args[args.index(name) + 1]
here = os.path.dirname(os.path.abspath(sys.argv[0]))
tdir = opt("-t")
files = sorted(os.path.relpath(os.path.join(d, f), tdir) for d, _, fs in os.walk(tdir) for f in fs)
with open(os.path.join(here, "call.json"), "w") as fh:
    json.dump({"argv": sys.argv, "templates": files}, fh)
proxy = urlsplit(opt("-proxy"))
results = []
for base in [t for t in open(opt("-l")).read().split() if t]:
    conn = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=5)
    url = base + "wp-content/plugins/contact-form-7/readme.txt"
    conn.request("GET", url, headers={"Host": urlsplit(url).netloc})
    body = conn.getresponse().read().decode()
    conn.close()
    if "Stable tag: 5.8" in body:
        results.append({"template-id": "CVE-2023-6449", "host": base, "matched-at": url,
                        "info": {"name": "Contact Form 7 < 5.8.4 - File Upload", "severity": "high",
                                 "classification": {"cve-id": ["cve-2023-6449"], "cwe-id": ["cwe-434"]}}})
with open(opt("-o"), "w") as fh:
    for r in results:
        fh.write(json.dumps(r) + "\n")
'''


class Site:
    """A fake web site answering ``pages`` (path -> status, headers, body); 404 for the rest.

    ``get_handler(path, headers) -> (status, headers, body) | None`` can answer
    GETs dynamically (None falls back to ``pages``). ``post_handler(path, body,
    headers) -> (status, headers, body)`` answers POSTs (for the weak-password
    check); without one, POSTs get 404. Both get the request headers so they
    can read cookies.
    """

    def __init__(self, pages, catch_all=False, post_handler=None, get_handler=None):
        site = self
        self.requests: list[str] = []
        self.posts: list[tuple[str, str]] = []

        def respond(handler, status, headers, body):
            data = body.encode()
            handler.send_response(status)
            for k, v in headers.items():
                handler.send_header(k, v)
            handler.send_header("Content-Length", str(len(data)))
            handler.end_headers()
            handler.wfile.write(data)

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):  # noqa: N802
                site.requests.append(self.path)
                dyn = get_handler(self.path, self.headers) if get_handler else None
                status, headers, body = dyn or pages.get(self.path) or (
                    (200, {}, pages["/"][2]) if catch_all else (404, {}, "not found"))
                respond(self, status, headers, body)

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode()
                site.requests.append("POST " + self.path)
                site.posts.append((self.path, raw))
                status, headers, body = (
                    post_handler(self.path, raw, self.headers) if post_handler
                    else (404, {}, "not found"))
                respond(self, status, headers, body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.base = f"http://{DOMAIN}:{self.port}/"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def sites():
    made = []

    def make(pages, **kw):
        s = Site(pages, **kw)
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()


@pytest.fixture
def templates(tmp_path):
    root = tmp_path / "nuclei-templates"
    (root / "helpers/wordpress/plugins").mkdir(parents=True)
    (root / "helpers/wordpress/plugins/contact-form-7.txt").write_text("5.9.8\n")
    (root / "helpers/wordpress/plugins/akismet.txt").write_text("5.3\n")
    (root / "helpers/wordpress/plugins/elementor.txt").write_text("3.20.0\n")
    cves = root / "http/cves/2023"
    cves.mkdir(parents=True)
    (cves / "CVE-2023-6449.yaml").write_text(
        "id: CVE-2023-6449\ninfo:\n  severity: high\n  tags: cve,wordpress,wp-plugin,contact-form-7\n"
        "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/wp-content/plugins/contact-form-7/readme.txt\"\n")
    (cves / "CVE-2024-0001.yaml").write_text(
        "id: CVE-2024-0001\ninfo:\n  severity: critical\n  tags: cve,wordpress,wp-plugin\nhttp:\n  - path:\n"
        "      - \"{{BaseURL}}/wp-content/plugins/elementor/readme.txt\"\n")
    (root / "http/misconfiguration").mkdir(parents=True)
    (root / "http/misconfiguration/wp-contact-form-7-fpd.yaml").write_text(
        "id: wp-contact-form-7-fpd\ninfo:\n  severity: low\n  tags: wordpress,wp-plugin,fpd,contact-form-7\n"
        "http:\n  - path:\n      - \"{{BaseURL}}/wp-content/plugins/contact-form-7/includes/functions.php\"\n")
    (cves / "CVE-2023-9999.yaml").write_text(
        "id: CVE-2023-9999\ninfo:\n  severity: high\n  tags: cve,joomla\nhttp:\n  - path:\n"
        "      - \"{{BaseURL}}/index.php?option=com_jevents&task=x\"\n")
    return root


@pytest.fixture
def nuclei(tmp_path, monkeypatch):
    script = tmp_path / "bin" / "nuclei"
    script.parent.mkdir()
    script.write_text(f"#!{sys.executable}\n{FAKE_NUCLEI}")
    script.chmod(0o755)
    monkeypatch.setattr(vuln_scan, "POLL_SECONDS", 0.05)
    return SimpleNamespace(path=script, log=script.parent / "call.json")


@pytest.fixture
def cvedata(tmp_path):
    root = tmp_path / "cve"
    root.mkdir()
    (root / "manifest.json").write_text(json.dumps({"fetched_at": datetime.now(timezone.utc).isoformat()}))
    cve = {"id": "CVE-2024-31210", "vulnStatus": "Analyzed",
           "descriptions": [{"lang": "en", "value": "WordPress before 6.4.3 allows code execution."}],
           "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.2,
                                                                         "baseSeverity": "HIGH"}}]},
           "configurations": [{"nodes": [{"cpeMatch": [{
               "vulnerable": True, "criteria": "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*",
               "versionEndExcluding": "6.4.3"}]}]}]}
    (root / "wordpress__wordpress.json").write_text(json.dumps({"cves": [cve]}))
    return root


def _cfg(tmp_path, urls, *, nuclei=None, templates="", require_approval=False, **vs):
    cfg = make_config(tmp_path, active_scanning=True, require_approval=require_approval)
    cfg.scope.ip_ranges.append("127.0.0.1")
    cfg.scope.rate_limit_rps = 1000
    vs.setdefault("cms_nuclei", nuclei is not None)
    cfg.vuln_scan = VulnScan(enabled=True, nuclei=False, cms_check=True, urls=list(urls),
                             templates=str(templates), nuclei_command=str(nuclei.path if nuclei else "nuclei"),
                             include_webapp=False, include_discovered_services=False, **vs)
    return cfg


def _run(cfg, prompt=lambda banner: "y"):
    deps = make_deps(cfg, prompt=prompt, resolver=fake_resolver({DOMAIN: ["127.0.0.1"]}))
    comp = VulnScanComponent(*deps)
    return comp, comp.run([DOMAIN])


def by_title(findings, text):
    matches = [f for f in findings if text in f.title]
    assert matches, f"no finding with {text!r} in {[f.title for f in findings]}"
    return matches[0]


def titles(findings):
    return [f.title for f in findings]


# --- WordPress -----------------------------------------------------------------------------


def test_wordpress_site_is_checked(tmp_path, sites, templates, nuclei, cvedata):
    wp = sites(WP_PAGES)
    cfg = _cfg(tmp_path, [wp.base], nuclei=nuclei, templates=templates, cve_data=str(cvedata))
    comp, findings = _run(cfg)

    site = by_title(findings, "WordPress site found: WordPress 6.4.2, 3 add-on(s) seen")
    assert site.target == DOMAIN and site.confidence == "lead"
    ev = site.evidence
    assert ev["core_version_from"] == "generator tag on the start page"
    addons = {(a["kind"], a["name"]): a for a in ev["addons_seen"]}
    assert addons[("plugin", "contact-form-7")]["version"] == "5.8"
    assert addons[("plugin", "contact-form-7")]["outdated"] is True
    assert addons[("theme", "twentytwentyfour")]["version"] == "1.0"
    # Not in the page: found by the popular-plugin readme probe; up to date.
    assert addons[("plugin", "akismet")]["seen_in"] == ["readme.txt (popular-plugin probe)"]
    assert addons[("plugin", "akismet")]["outdated"] is False
    assert ("plugin", "elementor") not in addons
    assert "not all" in ev["note"]

    outdated = by_title(findings, "WordPress plugin contact-form-7 5.8 is behind the latest release on")
    assert outdated.evidence["addon"]["latest"] == "5.9.8"
    assert outdated.evidence["addon"]["latest_from"] == "nuclei-templates"
    assert outdated.taxonomy == ["OWASP-A03"]
    assert len([f for f in findings if "behind the latest release" in f.title]) == 1
    assert site.summary is True

    core = by_title(findings, "WordPress 6.4.2: 1 known CVE(s) for this core version")
    assert core.evidence["cves"][0]["id"] == "CVE-2024-31210"

    xmlrpc = by_title(findings, "XML-RPC is enabled (/xmlrpc.php)")
    assert xmlrpc.evidence["status"] == 405
    by_title(findings, "login page is reachable")
    backup = by_title(findings, "configuration backup is public (/wp-config.php.bak)")
    assert backup.evidence["severity"] == "critical"
    assert DB_SECRET not in json.dumps([f.evidence for f in findings])
    # The installer says it is already installed: no finding.
    assert not [t for t in titles(findings) if "installer" in t]

    users = by_title(findings, "user names can be listed")
    assert users.evidence["users"] == ["siteadmin", "editor-jo", "third-user"]
    assert users.taxonomy == ["OWASP-A07"] and users.severity == "low"

    # Only GETs, all to the pinned 127.0.0.1 server; nuclei got only the template for a plugin found.
    call = json.loads(nuclei.log.read_text())
    assert call["templates"] == ["http/cves/2023/CVE-2023-6449.yaml"]
    argv = call["argv"]
    assert "-tags" not in argv and "staging" not in " ".join(argv)
    hit = by_title(findings, "nuclei CVE-2023-6449 [high]")
    assert hit.target == DOMAIN
    assert hit.evidence["instances"][0]["matched_at"].startswith(wp.base)
    summary = by_title(findings, "CMS scan completed: 1 known vulnerability finding(s)")
    assert summary.evidence["templates_count"] == 1
    assert summary.evidence["skipped_templates"] == {"http/misconfiguration/wp-contact-form-7-fpd.yaml": "low"}
    assert summary.evidence["templates"] == str(templates)


def test_cms_scan_is_high_impact_and_can_be_pre_approved():
    assert "nuclei_cms_scan" in UNATTENDED_STEPS


def test_no_cms_means_one_request_and_nothing_else(tmp_path, sites, templates, nuclei):
    plain = sites(PLAIN_PAGES)
    cfg = _cfg(tmp_path, [plain.base], nuclei=nuclei, templates=templates)
    _, findings = _run(cfg)
    assert plain.requests == ["/"]
    assert titles(findings) == [
        "CMS check: no WordPress, Drupal or Joomla site found on 1 web service(s); CMS checks skipped"]
    assert not nuclei.log.exists()


def test_only_cms_sites_get_the_checks(tmp_path, sites, templates):
    plain, wp = sites(PLAIN_PAGES), sites(WP_PAGES)
    cfg = _cfg(tmp_path, [plain.base, wp.base], templates=templates, cms_probe_plugins=False)
    _, findings = _run(cfg)
    assert plain.requests == ["/"]
    assert len(wp.requests) > 5
    by_title(findings, "WordPress site found")


def test_catch_all_site_does_not_invent_plugins(tmp_path, sites, templates):
    wp = sites({"/": WP_PAGES["/"]}, catch_all=True)
    cfg = _cfg(tmp_path, [wp.base], templates=templates)
    _, findings = _run(cfg)
    site = by_title(findings, "WordPress site found")
    names = [a["name"] for a in site.evidence["addons_seen"]]
    assert names == ["contact-form-7", "twentytwentyfour"]  # from the page only, versions unknown
    assert all(a["version"] is None for a in site.evidence["addons_seen"])
    assert not [t for t in titles(findings) if "configuration backup" in t or "debug log" in t]


def test_request_cap_stops_the_site_check(tmp_path, sites, templates):
    wp = sites(WP_PAGES)
    cfg = _cfg(tmp_path, [wp.base], templates=templates, cms_max_requests=4)
    comp, findings = _run(cfg)
    [entry] = comp.evidence.incomplete_checks
    assert entry["reason"] == f"CMS check of {wp.base}: stopped early: request cap (4) reached"
    assert re.match(entry["titles"], f"WordPress user listing open on {wp.base}")
    assert not re.match(entry["titles"], f"WordPress user listing open on {wp.base}other/")
    site = by_title(findings, "WordPress site found")
    assert "(partial)" in site.title and site.confidence == "inconclusive"
    assert site.evidence["stopped"] == "request cap (4) reached"
    assert len(wp.requests) == 4


def test_nothing_is_sent_without_approval(tmp_path, sites, templates):
    wp = sites(WP_PAGES)
    cfg = _cfg(tmp_path, [wp.base], templates=templates, require_approval=True)
    _, findings = _run(cfg, prompt=lambda banner: None)
    assert wp.requests == [] and findings == []


def test_detection_approved_but_checks_declined(tmp_path, sites, templates):
    wp = sites(WP_PAGES)
    answers = iter(["y", "n"])
    cfg = _cfg(tmp_path, [wp.base], templates=templates, require_approval=True)
    _, findings = _run(cfg, prompt=lambda banner: next(answers))
    assert wp.requests == ["/"] and findings == []


def test_redirect_to_another_origin_is_not_followed(tmp_path, sites):
    away = sites({"/": (302, {"Location": "http://elsewhere.example.org/"}, "")})
    cfg = _cfg(tmp_path, [away.base], cms_probe_plugins=False)
    _, findings = _run(cfg)
    assert away.requests == ["/"]
    by_title(findings, "no WordPress, Drupal or Joomla site found")


def test_redirect_on_the_same_origin_is_followed(tmp_path, sites):
    pages = dict(WP_PAGES)
    pages["/"] = (302, {"Location": "/blog/"}, "")
    pages["/blog/"] = WP_PAGES["/"]
    wp = sites(pages)
    cfg = _cfg(tmp_path, [wp.base], cms_probe_plugins=False)
    _, findings = _run(cfg)
    by_title(findings, "WordPress site found: WordPress 6.4.2")
    assert "/blog/wp-login.php" in wp.requests


# --- Drupal and Joomla ---------------------------------------------------------------------


def test_drupal_site_is_checked(tmp_path, sites):
    d = sites(DRUPAL_PAGES)
    cfg = _cfg(tmp_path, [d.base])
    _, findings = _run(cfg)
    site = by_title(findings, "Drupal site found: Drupal 10.1.2, 2 add-on(s) seen")
    addons = {(a["kind"], a["name"]): a for a in site.evidence["addons_seen"]}
    assert addons[("module", "token")]["version"] == "8.x-1.11"
    assert ("theme", "gin") in addons and ("module", "system") not in addons
    by_title(findings, "Drupal login page is reachable")
    users = by_title(findings, "Drupal user names can be listed (/jsonapi/user/user)")
    assert users.evidence["users"] == ["drupaladmin"]


def test_joomla_site_is_checked(tmp_path, sites, templates, nuclei):
    j = sites(JOOMLA_PAGES)
    cfg = _cfg(tmp_path, [j.base], nuclei=nuclei, templates=templates, cms_probe_plugins=False)
    _, findings = _run(cfg)
    site = by_title(findings, "Joomla site found: Joomla 4.2.7, 1 add-on(s) seen")
    assert site.evidence["addons_seen"][0]["name"] == "com_jevents"
    by_title(findings, "administrator login is reachable")
    assert json.loads(nuclei.log.read_text())["templates"] == ["http/cves/2023/CVE-2023-9999.yaml"]


# --- Pieces --------------------------------------------------------------------------------


def test_detect_needs_a_name_or_two_signals():
    assert detect({}, "<p>see /wp-content/ for files</p>") == (None, [])
    cms, signals = detect({}, "/wp-content/x /wp-includes/y")
    assert cms == "wordpress" and len(signals) == 2
    assert detect({"x-generator": "Drupal 9"}, "")[0] == "drupal"
    assert detect({}, '<meta name="generator" content="Joomla! - Open Source Content Management">')[0] == "joomla"


def test_addon_names_must_be_plain():
    html = '/wp-content/plugins/ok-plugin/x.js /wp-content/plugins/../../etc/x /wp-content/plugins/%2e%2e/y'
    assert [a.name for a in addons_in_page("wordpress", html)] == ["ok-plugin"]


def test_popular_plugins_and_template_selection(templates):
    assert popular_plugins(templates) == {"akismet": "5.3", "contact-form-7": "5.9.8", "elementor": "3.20.0"}
    picked = select_templates(templates, "wordpress", [Addon("plugin", "contact-form-7")])
    assert picked == {"http/cves/2023/CVE-2023-6449.yaml": ["plugin contact-form-7"],
                      "http/misconfiguration/wp-contact-form-7-fpd.yaml": ["plugin contact-form-7"]}
    assert select_templates(templates, "drupal", [Addon("module", "contact-form-7")]) == {}


def test_config_problems_and_tools():
    perms = Permissions()
    assert vuln_scan_problems(VulnScan(enabled=True, nuclei=False, cms_check=True, cms_nuclei=False,
                                       cms_probe_plugins=False), perms) == []
    problems = vuln_scan_problems(VulnScan(enabled=True, nuclei=False, cms_check=True), perms)
    assert any("templates must name a local nuclei-templates folder for cms_nuclei" in p for p in problems)
    problems = vuln_scan_problems(VulnScan(enabled=True, nuclei=False, cms_check=True, cms_max_requests=0,
                                           templates="t"), perms)
    assert any("cms_max_requests" in p for p in problems)
    cfg = SimpleNamespace(vuln_scan=VulnScan(enabled=True, nuclei=False, cms_check=True, templates="t"))
    assert VulnScanComponent.tools_for(cfg) == ("nuclei",)
    cfg.vuln_scan.cms_nuclei = False
    assert VulnScanComponent.tools_for(cfg) == ()
    assert cms_check.CMS_LABELS["joomla"] == "Joomla"


def test_cms_scan_is_skipped_when_no_template_has_a_wanted_severity(tmp_path, sites, templates, nuclei):
    # Lab run 2026-12-23: every template for the plugins found was medium or low, the lab runs
    # critical/high only, and nuclei stopped with "no templates provided for scan".
    wp = sites(WP_PAGES)
    cfg = _cfg(tmp_path, [wp.base], nuclei=nuclei, templates=templates, cms_probe_plugins=False,
               severities=["critical"])
    _, findings = _run(cfg)
    skipped = by_title(findings, "CMS scan not run: the 2 nuclei template(s) for the add-ons found are outside "
                                 "severities critical")
    assert skipped.confidence == "inconclusive"
    assert skipped.evidence["skipped_templates"] == {
        "http/cves/2023/CVE-2023-6449.yaml": "high", "http/misconfiguration/wp-contact-form-7-fpd.yaml": "low"}
    assert not nuclei.log.exists()


def test_cms_severities_widen_only_the_cms_scan(tmp_path, sites, templates, nuclei):
    # Lab run 2026-12-28: the add-on templates found were low, the CVE scan stays critical/high.
    wp = sites(WP_PAGES)
    cfg = _cfg(tmp_path, [wp.base], nuclei=nuclei, templates=templates, cms_probe_plugins=False,
               severities=["critical", "high"], cms_severities=["critical", "high", "medium", "low"])
    _, findings = _run(cfg)
    call = json.loads(nuclei.log.read_text())
    assert sorted(call["templates"]) == ["http/cves/2023/CVE-2023-6449.yaml",
                                         "http/misconfiguration/wp-contact-form-7-fpd.yaml"]
    argv = call["argv"]
    assert argv[argv.index("-s") + 1] == "critical,high,medium,low"
    summary = by_title(findings, "CMS scan completed")
    assert summary.evidence["severities"] == ["critical", "high", "medium", "low"]
    assert summary.evidence["skipped_templates"] == {}
    assert cfg.vuln_scan.severities == ["critical", "high"]


def test_cms_severities_must_be_nuclei_severities():
    problems = vuln_scan_problems(VulnScan(enabled=True, nuclei=False, cms_check=True, templates="t",
                                           cms_severities=["low", "trivial"]), Permissions())
    assert any("cms_severities: 'trivial' is not one of" in p for p in problems)


def test_users_with_plain_permalinks(tmp_path, sites):
    # Plain permalinks (the default after install): no /wp-json/, no author redirects.
    pages = {k: v for k, v in WP_PAGES.items() if not k.startswith(("/wp-json", "/?author"))}
    pages["/?rest_route=/wp/v2/users"] = WP_PAGES["/wp-json/wp/v2/users"]
    pages["/?author=1"] = (200, {}, '<html><body class="archive author author-labadmin author-1 wp-embed">')
    pages["/?author=2"] = (200, {}, '<html><body class="home blog">')
    wp = sites(pages)
    cfg = _cfg(tmp_path, [wp.base], cms_probe_plugins=False)
    _, findings = _run(cfg)
    users = by_title(findings, "user names can be listed (/?rest_route=/wp/v2/users, /?author=N archive pages)")
    assert users.evidence["users"] == ["siteadmin", "editor-jo", "labadmin"]


# --- Release data (cms_data) -----------------------------------------------------------------

DRUPAL_TOKEN_XML = b"""<?xml version="1.0" encoding="utf-8"?>
<project><short_name>token</short_name><supported_branches>8.x-1.</supported_branches><releases>
<release><version>8.x-1.13</version><status>published</status>
  <terms><term><name>Release type</name><value>Bug fixes</value></term></terms></release>
<release><version>8.x-1.12</version><status>published</status>
  <terms><term><name>Release type</name><value>Security update</value></term></terms></release>
<release><version>8.x-1.11</version><status>published</status>
  <terms><term><name>Release type</name><value>Insecure</value></term></terms></release>
</releases></project>"""


def _fake_fetch(calls):
    def fetch(url):
        calls.append(url)
        if "query_plugins" in url:
            page = 1 if "request%5Bpage%5D=1" in url else 2
            return json.dumps({"plugins": [{"slug": "contact-form-7", "version": "6.2.6"}] if page == 1
                               else []}).encode()
        if "query_themes" in url:
            return json.dumps({"themes": [{"slug": "twentytwentyfour", "version": "1.6"}]
                               if "request%5Bpage%5D=1" in url else []}).encode()
        if "plugin_information" in url:
            return json.dumps({"slug": "my-plugin", "version": "2.0"} if "my-plugin" in url
                              else {"error": "Plugin not found."}).encode()
        if "release-history/token/" in url:
            return DRUPAL_TOKEN_XML
        if "release-history/" in url:
            return b'<?xml version="1.0"?><error>No release history was found</error>'
        raise AssertionError(url)
    return fetch


@pytest.fixture
def release_data(tmp_path):
    calls = []
    folder = tmp_path / "cms-data"
    cms_data.update(folder, names={"wordpress-plugin": {"my-plugin", "paid-plugin"},
                                   "drupal": {"token", "custom_module"}},
                    fetch=_fake_fetch(calls), sleep=lambda s: None, log=lambda m: None,
                    popular_plugins=500, popular_themes=250)
    return SimpleNamespace(folder=folder, calls=calls)


def test_update_cms_data_sends_only_names_and_keeps_earlier_data(release_data):
    calls = release_data.calls
    assert all(c.startswith(("https://api.wordpress.org/", "https://updates.drupal.org/")) for c in calls)
    assert not any("staging" in c or "127.0.0.1" in c for c in calls)
    data = cms_data.load(release_data.folder)
    assert data.wordpress_plugins == {"contact-form-7": "6.2.6", "my-plugin": "2.0"}
    assert data.wordpress_themes == {"twentytwentyfour": "1.6"}
    assert set(data.drupal) == {"token"}
    # A second update with no names keeps what the first one stored.
    cms_data.update(release_data.folder, fetch=_fake_fetch([]), sleep=lambda s: None, log=lambda m: None,
                    popular_plugins=250, popular_themes=250)
    assert "token" in cms_data.load(release_data.folder).drupal


def test_drupal_lookup_reads_insecure_and_security_updates(release_data):
    data = cms_data.load(release_data.folder)
    old = data.lookup("drupal", "module", "token", "8.x-1.11")
    assert old.insecure and old.outdated and old.security_update == "8.x-1.12" and old.latest == "8.x-1.13"
    fixed = data.lookup("drupal", "module", "token", "8.x-1.12")
    assert not fixed.insecure and fixed.security_update is None and fixed.outdated
    assert data.lookup("drupal", "module", "token", "8.x-1.13").outdated is False
    gone = data.lookup("drupal", "module", "token", "7.x-1.5")
    assert gone.unsupported_branch
    assert data.lookup("drupal", "module", "nothing", "1.0") is None


def test_drupal_history_with_a_dtd_is_refused():
    with pytest.raises(ValueError):
        cms_data.parse_drupal_history(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><project/>')


def test_names_from_report(tmp_path):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"findings": {"lead": [
        {"evidence": {"tool": "cms-check", "cms": "WordPress", "addons_seen": [
            {"kind": "plugin", "name": "contact-form-7"}, {"kind": "theme", "name": "astra"},
            {"kind": "plugin", "name": "../bad"}]}},
        {"evidence": {"tool": "cms-check", "cms": "Drupal", "addons_seen": [{"kind": "module", "name": "token"}]}},
        {"evidence": {"tool": "nuclei"}}]}}))
    names = cms_data.names_from_report(report)
    assert names == {"wordpress-plugin": {"contact-form-7"}, "wordpress-theme": {"astra"}, "drupal": {"token"}}


def test_wordpress_theme_and_plugins_use_release_data(tmp_path, sites, templates, release_data):
    wp = sites(WP_PAGES)
    cfg = _cfg(tmp_path, [wp.base], templates=templates, cms_probe_plugins=False,
               cms_data=str(release_data.folder))
    _, findings = _run(cfg)
    theme = by_title(findings, "WordPress theme twentytwentyfour 1.0 is behind the latest release")
    assert theme.evidence["addon"]["latest"] == "1.6" and theme.evidence["addon"]["latest_from"] == "cms_data"
    plugin = by_title(findings, "WordPress plugin contact-form-7 5.8 is behind the latest release")
    assert plugin.evidence["addon"]["latest"] == "6.2.6"  # cms_data wins over nuclei-templates
    site = by_title(findings, "WordPress site found")
    assert site.evidence["cms_data"]["age_days"] is not None
    assert "no_release_data" not in site.evidence


def test_drupal_module_marked_insecure(tmp_path, sites, release_data):
    pages = dict(DRUPAL_PAGES)
    pages["/modules/contrib/token/token.info.yml"] = (200, {}, "name: Token\nversion: '8.x-1.11'\n")
    d = sites(pages)
    cfg = _cfg(tmp_path, [d.base], cms_data=str(release_data.folder))
    _, findings = _run(cfg)
    bad = by_title(findings, "Drupal module token 8.x-1.11 is marked insecure by drupal.org on")
    assert bad.evidence["addon"]["security_update"] == "8.x-1.12" and bad.evidence["severity"] == "high"
    site = by_title(findings, "Drupal site found")
    assert site.evidence["no_release_data"] == ["theme gin"]
    assert "--from-report" in site.evidence["no_release_data_note"]


def test_joomla_says_extensions_have_no_release_data(tmp_path, sites):
    j = sites(JOOMLA_PAGES)
    _, findings = _run(_cfg(tmp_path, [j.base], cms_probe_plugins=False))
    assert "no public release data" in by_title(findings, "Joomla site found").evidence["joomla_note"]


def test_from_report_needs_update_cms_data(capsys):
    from zero_harm_ai_probe.agent import main
    with pytest.raises(SystemExit):
        main(["--from-report", "r.json"])
    assert "--from-report needs --update-cms-data" in capsys.readouterr().err


# --- Weak-password check (WordPress) -------------------------------------------------------


def wp_login(valid, *, throttle_after=None):
    """A ``post_handler`` for wp-login.php. ``valid`` maps user -> good password.

    A good password gets a 302 to wp-admin with the ``wordpress_logged_in``
    cookie, as real WordPress does; anything else gets the 200 login form. After
    ``throttle_after`` POSTs it answers 429.
    """
    state = {"n": 0}

    def handle(path, raw, headers):
        if not path.endswith("wp-login.php"):
            return 404, {}, "not found"
        state["n"] += 1
        if throttle_after is not None and state["n"] > throttle_after:
            return 429, {"Retry-After": "60"}, "too many requests"
        fields = dict(urllib.parse.parse_qsl(raw))
        if fields.get("pwd") and valid.get(fields.get("log")) == fields.get("pwd"):
            return (302, {"Location": "http://x/wp-admin/",
                          "Set-Cookie": "wordpress_logged_in_abc=user%7Chash; path=/; HttpOnly"}, "")
        return 200, {}, '<form id="loginform"><div id="login_error">incorrect password</div></form>'

    return handle


DRUPAL_LOGIN_FORM = ('<form class="user-login-form"><input id="edit-name">'
                     '<input type="hidden" name="form_build_id" value="form-ABC123"></form>')


def drupal_login(valid):
    """A ``post_handler`` for Drupal /user/login. Success redirects to /user/2."""
    def handle(path, raw, headers):
        if not path.endswith("/user/login"):
            return 404, {}, "not found"
        f = dict(urllib.parse.parse_qsl(raw))
        if f.get("pass") and valid.get(f.get("name")) == f.get("pass"):
            return 303, {"Location": "http://x/user/2", "Set-Cookie": "SESS1234abcd=sessionvalue; path=/"}, ""
        return 200, {}, DRUPAL_LOGIN_FORM  # re-render with a fresh form_build_id
    return handle


def drupal_site_pages():
    """DRUPAL_PAGES with a /user/login form that carries a form_build_id."""
    return dict(DRUPAL_PAGES, **{"/user/login": (200, {}, DRUPAL_LOGIN_FORM)})


JOOMLA_TOKEN = "0" * 32
JOOMLA_FORM = (f'<form id="form-login"><input name="username" id="mod-login-username">'
               f'<input type="hidden" name="{JOOMLA_TOKEN}" value="1"></form>')
JOOMLA_CPANEL = ('<div><a href="index.php?option=com_cpanel&task=logout">Log out</a>'
                 '<h1>Control Panel</h1></div>')


def joomla_handlers(valid, *, throttle_after=None):
    """Stateful fake Joomla admin: GET administrator/index.php serves the login
    form (or, with an authenticated session cookie, the control panel); POST
    logs in and marks the session authenticated."""
    authed: set[str] = set()
    state = {"n": 0}

    def session_of(headers):
        m = re.search(r"joomla_sess=([^;]+)", headers.get("Cookie", "") if headers else "")
        return m.group(1) if m else None

    def get(path, headers):
        if path.endswith("administrator/index.php"):
            sid = session_of(headers)
            if sid and sid in authed:
                return 200, {}, JOOMLA_CPANEL
            return 200, {"Set-Cookie": "joomla_sess=S1; path=/"}, JOOMLA_FORM
        return None

    def post(path, raw, headers):
        if not path.endswith("administrator/index.php"):
            return 404, {}, "not found"
        state["n"] += 1
        if throttle_after is not None and state["n"] > throttle_after:
            return 429, {"Retry-After": "60"}, "slow down"
        f = dict(urllib.parse.parse_qsl(raw))
        sid = session_of(headers) or "S1"
        if f.get(JOOMLA_TOKEN) == "1" and f.get("passwd") and valid.get(f.get("username")) == f.get("passwd"):
            authed.add(sid)
            return 303, {"Location": "http://x/administrator/index.php"}, ""
        return 303, {"Location": "http://x/administrator/index.php?option=com_login"}, ""

    return get, post


def _login_cfg(tmp_path, base, **vs):
    vs.setdefault("cms_probe_plugins", False)
    vs.setdefault("cms_login_guessing", True)
    vs.setdefault("cms_login_attempt_interval_seconds", 0)
    cfg = _cfg(tmp_path, [base], **vs)
    cfg.permissions.destructive_checks = True
    return cfg


def test_weak_password_check_finds_a_guessable_login(tmp_path, sites):
    wp = sites(WP_PAGES, post_handler=wp_login({"siteadmin": "s3kr3t-pw"}))
    cfg = _login_cfg(tmp_path, wp.base, cms_login_wordlist=["wrongpw", "s3kr3t-pw", "123456"])
    _, findings = _run(cfg)

    hit = by_title(findings, "weak-password login succeeded for user siteadmin")
    assert hit.confidence == "confirmed" and hit.taxonomy == ["OWASP-A07"] and hit.severity == "critical"
    assert hit.evidence["username"] == "siteadmin" and hit.evidence["wordlist_index"] == 1
    assert hit.evidence["attempts"] == 2
    # The password that worked is never written into the finding.
    assert "s3kr3t-pw" not in json.dumps(hit.evidence)

    summary = by_title(findings, "weak-password login check completed")
    assert summary.summary is True and summary.confidence == "lead"
    assert summary.evidence["users_tried"] == 3 and summary.evidence["weak"] == 1
    # siteadmin stopped at the 2nd try; the other two users tried all 3 passwords.
    logins = [p for p in wp.requests if p.startswith("POST ")]
    assert len(logins) == 2 + 3 + 3


def test_weak_password_check_is_off_by_default(tmp_path, sites):
    wp = sites(WP_PAGES, post_handler=wp_login({"siteadmin": "admin"}))
    cfg = _cfg(tmp_path, [wp.base], cms_probe_plugins=False)  # cms_login_guessing defaults to False
    _, findings = _run(cfg)
    assert not any(p.startswith("POST ") for p in wp.requests)
    assert not [t for t in titles(findings) if "weak-password" in t]


def test_weak_password_check_caps_attempts_below_lockout(tmp_path, sites):
    wp = sites(WP_PAGES, post_handler=wp_login({}))  # no password works
    cfg = _login_cfg(tmp_path, wp.base, cms_login_lockout_threshold=3,
                     cms_login_wordlist=["a", "b", "c", "d", "e"])
    _, findings = _run(cfg)
    # threshold 3 -> at most 2 attempts per user, for all 3 users.
    logins = [p for p in wp.requests if p.startswith("POST ")]
    assert len(logins) == 2 * 3
    summary = by_title(findings, "weak-password login check completed")
    assert summary.evidence["passwords_per_user"] == 2 and summary.evidence["weak"] == 0
    assert not [t for t in titles(findings) if "succeeded" in t]


def test_weak_password_check_stops_at_throttle(tmp_path, sites):
    wp = sites(WP_PAGES, post_handler=wp_login({}, throttle_after=1))
    cfg = _login_cfg(tmp_path, wp.base, cms_login_wordlist=["a", "b", "c"])
    comp, findings = _run(cfg)
    # siteadmin: attempt 1 ok (fail), attempt 2 -> 429. A 429 is global, so the whole site stops there.
    logins = [p for p in wp.requests if p.startswith("POST ")]
    assert len(logins) == 2
    summary = by_title(findings, "weak-password login check completed")
    assert summary.confidence == "inconclusive" and summary.evidence["weak"] == 0
    assert summary.evidence["stopped"] == "rate limited by the site"
    assert "(partial)" in summary.title
    assert any("rate limited" in e["reason"] for e in comp.evidence.incomplete_checks)


def test_weak_password_check_declined_marks_only_login_incomplete(tmp_path, sites):
    wp = sites(WP_PAGES, post_handler=wp_login({"siteadmin": "admin"}))
    cfg = _login_cfg(tmp_path, wp.base, require_approval=True)

    def prompt(banner):
        return "n" if "Weak-password check" in banner else "y"

    comp, findings = _run(cfg, prompt=prompt)
    assert not any(p.startswith("POST ") for p in wp.requests)
    assert not [t for t in titles(findings) if "weak-password" in t]
    # The rest of the CMS check still ran and is reported.
    assert by_title(findings, "WordPress site found")
    assert by_title(findings, "WordPress user names can be listed")
    # Only the login titles are marked not-looked-at-again, not the CMS findings above.
    [entry] = comp.evidence.incomplete_checks
    assert "not approved" in entry["reason"]
    assert re.match(entry["titles"], f"WordPress weak-password login succeeded for user x on {wp.base}")
    assert not re.match(entry["titles"], f"WordPress site found: WordPress 6.4.2 on {wp.base}")


def test_weak_password_check_drupal(tmp_path, sites):
    d = sites(drupal_site_pages(), post_handler=drupal_login({"drupaladmin": "letmein-7"}))
    cfg = _login_cfg(tmp_path, d.base, cms_login_wordlist=["nope", "letmein-7"])
    _, findings = _run(cfg)
    hit = by_title(findings, "Drupal weak-password login succeeded for user drupaladmin")
    assert hit.confidence == "confirmed" and hit.evidence["cms"] == "Drupal"
    assert hit.evidence["wordlist_index"] == 1
    assert "letmein-7" not in json.dumps(hit.evidence)
    # GET of /user/login (prep) then two POSTs.
    assert "/user/login" in d.requests
    assert len([p for p in d.requests if p.startswith("POST ")]) == 2
    summary = by_title(findings, "weak-password login check completed")
    assert summary.evidence["cms"] == "Drupal" and summary.evidence["weak"] == 1


def test_weak_password_check_joomla_with_default_admin(tmp_path, sites):
    get, post = joomla_handlers({"admin": "joomla-pw"})
    j = sites(JOOMLA_PAGES, post_handler=post, get_handler=get)
    # Joomla can't be enumerated, so no users are listed; the check falls back to "admin".
    cfg = _login_cfg(tmp_path, j.base, cms_login_wordlist=["x", "joomla-pw"])
    _, findings = _run(cfg)
    hit = by_title(findings, "Joomla weak-password login succeeded for user admin")
    assert hit.confidence == "confirmed" and hit.evidence["username"] == "admin"
    assert "joomla-pw" not in json.dumps(hit.evidence)
    summary = by_title(findings, "weak-password login check completed")
    assert summary.evidence["cms"] == "Joomla" and summary.evidence["weak"] == 1


def test_weak_password_check_joomla_configured_usernames(tmp_path, sites):
    get, post = joomla_handlers({"webmaster": "joomla-pw"})
    j = sites(JOOMLA_PAGES, post_handler=post, get_handler=get)
    cfg = _login_cfg(tmp_path, j.base, cms_login_wordlist=["x", "joomla-pw"],
                     cms_login_usernames=["webmaster"])
    _, findings = _run(cfg)
    hit = by_title(findings, "Joomla weak-password login succeeded for user webmaster")
    assert hit.confidence == "confirmed"


def test_weak_password_check_joomla_wrong_password_not_reported(tmp_path, sites):
    get, post = joomla_handlers({"admin": "the-real-one"})
    j = sites(JOOMLA_PAGES, post_handler=post, get_handler=get)
    cfg = _login_cfg(tmp_path, j.base, cms_login_wordlist=["x", "y"])
    _, findings = _run(cfg)
    assert not [t for t in titles(findings) if "succeeded" in t]
    assert by_title(findings, "weak-password login check completed").evidence["weak"] == 0


def test_weak_password_check_unreadable_login_form_is_inconclusive(tmp_path, sites):
    # DRUPAL_PAGES' /user/login has no form_build_id, so the form can't be prepared.
    d = sites(DRUPAL_PAGES, post_handler=drupal_login({"drupaladmin": "letmein-7"}))
    cfg = _login_cfg(tmp_path, d.base)
    comp, findings = _run(cfg)
    note = by_title(findings, "weak-password login check not run: the login form could not be read")
    assert note.confidence == "inconclusive"
    assert not any(p.startswith("POST ") for p in d.requests)
    assert any("login form could not be read" in e["reason"] for e in comp.evidence.incomplete_checks)


# --- Weak-password check: config validation ------------------------------------------------


def _vs_login_problems(permissions=None, **vs):
    vs.setdefault("enabled", True)
    vs.setdefault("cms_check", True)
    vs.setdefault("nuclei", False)
    vs.setdefault("cms_nuclei", False)
    vs.setdefault("cms_probe_plugins", False)
    vs.setdefault("cms_login_guessing", True)
    vs.setdefault("urls", ["https://staging.example.com/"])
    perms = permissions or Permissions(active_scanning=True, destructive_checks=True)
    return vuln_scan_problems(VulnScan(**vs), perms)


def test_login_guessing_needs_destructive_checks():
    problems = _vs_login_problems(permissions=Permissions(active_scanning=True))
    assert any("destructive_checks" in p for p in problems)
    assert not _vs_login_problems()  # active_scanning + destructive_checks is enough


def test_login_guessing_needs_cms_check():
    problems = _vs_login_problems(cms_check=False)
    assert any("needs cms_check" in p for p in problems)


def test_login_guessing_rejects_bad_settings():
    assert any("lockout_threshold must be at least 2" in p
               for p in _vs_login_problems(cms_login_lockout_threshold=1))
    assert any("cms_login_wordlist must have 1 to" in p
               for p in _vs_login_problems(cms_login_wordlist=[]))
    assert any("attempt_interval_seconds must be between" in p
               for p in _vs_login_problems(cms_login_attempt_interval_seconds=-1))
