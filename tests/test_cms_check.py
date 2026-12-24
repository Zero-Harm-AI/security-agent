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
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from security_agent.approval import UNATTENDED_STEPS
from security_agent.components import cms_check, vuln_scan
from security_agent.components.cms_check import (
    Addon,
    addons_in_page,
    detect,
    popular_plugins,
    select_templates,
)
from security_agent.components.vuln_scan import VulnScanComponent
from security_agent.config import Permissions, VulnScan, vuln_scan_problems
from tests._helpers import fake_resolver, make_config, make_deps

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
    """A fake web site answering ``pages`` (path -> status, headers, body); 404 for the rest."""

    def __init__(self, pages, catch_all=False):
        site = self
        self.requests: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):  # noqa: N802
                site.requests.append(self.path)
                status, headers, body = pages.get(self.path) or (
                    (200, {}, pages["/"][2]) if catch_all else (404, {}, "not found"))
                data = body.encode()
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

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

    outdated = by_title(findings, "1 add-on(s) seen are behind the latest release")
    assert [a["name"] for a in outdated.evidence["outdated"]] == ["contact-form-7"]
    assert outdated.taxonomy == ["OWASP-A03"]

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
    assert users.taxonomy == ["OWASP-A07"]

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
