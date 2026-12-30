"""Version-to-CVE matching against local NVD data (cve_data), and the vulnscan version check."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from tests._helpers import fake_resolver, make_config, make_deps
from zero_harm_ai_probe import cve_data
from zero_harm_ai_probe.cli import main
from zero_harm_ai_probe.components.base import Finding
from zero_harm_ai_probe.components.vuln_scan import VulnScanComponent
from zero_harm_ai_probe.config import Permissions, VulnScan, vuln_scan_problems

DOMAIN = "staging.example.com"


def nvd_cve(cve_id, cpe, *, score=7.5, severity="HIGH", exact=None, **bounds):
    """An NVD API 2.0 ``cve`` object with one vulnerable cpeMatch."""
    version = exact or "*"
    match = {"vulnerable": True, "criteria": f"cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*", **bounds}
    return {
        "id": cve_id, "published": "2023-02-08T20:15:23.707", "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": f"{cve_id} description"}, {"lang": "es", "value": "x"}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                                       "cvssData": {"baseScore": score, "baseSeverity": severity}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-843"}]}],
        "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [match]}]}],
    }


# Modeled on real NVD entries: CVE-2023-0286 (OpenSSL X.400 type confusion),
# CVE-2014-0160 (Heartbleed), CVE-2021-41773 (Apache 2.4.49 path traversal).
CVES = {
    "openssl:openssl": [
        nvd_cve("CVE-2023-0286", "openssl:openssl", score=7.4,
                versionStartIncluding="1.0.2", versionEndExcluding="1.0.2zg"),
        nvd_cve("CVE-2014-0160", "openssl:openssl", exact="1.0.1f"),
        nvd_cve("CVE-2099-0001", "openssl:openssl"),  # no version bound: never reported from a banner
        {**nvd_cve("CVE-2099-0002", "openssl:openssl", exact="1.0.2k"), "vulnStatus": "Rejected"},
    ],
    "apache:http_server": [
        nvd_cve("CVE-2021-41773", "apache:http_server", score=9.8, severity="CRITICAL", exact="2.4.49"),
    ],
}


def write_data(directory, *, fetched=None, cves=CVES):
    directory.mkdir(parents=True, exist_ok=True)
    for cpe, items in cves.items():
        (directory / (cpe.replace(":", "__") + ".json")).write_text(json.dumps({"cpe": cpe, "cves": items}))
    fetched = fetched or datetime.now(timezone.utc)
    (directory / "manifest.json").write_text(json.dumps({"fetched_at": fetched.isoformat(), "counts": {}}))
    return directory


# --- Versions and banners ------------------------------------------------------------------


@pytest.mark.parametrize(("a", "b", "expected"), [
    ("1.0.2k", "1.0.2zg", -1), ("1.0.2z", "1.0.2za", -1), ("1.0.2", "1.0.2a", -1),
    ("1.0.2k-fips", "1.0.2k", 0), ("2.4.49", "2.4.5", 1), ("2.4", "2.4.1", -1),
    ("8.9p1 Ubuntu 3ubuntu0.6", "8.9p1", 0), ("8.9p1", "8.9", 1), ("v1.25.3", "1.25.3", 0),
    ("3.0.10", "3.0.9", 1),
])
def test_compare_versions(a, b, expected):
    assert cve_data.compare_versions(a, b) == expected


def test_banners_and_nmap_fields():
    assert cve_data.from_banner("Apache/2.4.49 (Unix) OpenSSL/1.0.2k-fips PHP/7.4.33 mod_perl/2.0.11") == [
        ("apache_httpd", "2.4.49"), ("openssl", "1.0.2k-fips"), ("php", "7.4.33")]
    assert cve_data.from_banner("Microsoft-IIS/10.0") == [("iis", "10.0")]
    assert cve_data.from_banner("cloudflare") == []
    assert cve_data.from_banner("PHP/8.2.1-dev") == [("php", "8.2.1-dev")]
    assert cve_data.from_nmap("Apache httpd", "2.4.6", "(CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16") == [
        ("apache_httpd", "2.4.6"), ("openssl", "1.0.2k-fips"), ("php", "5.4.16")]
    assert cve_data.from_nmap("OpenSSH", "8.9p1 Ubuntu 3ubuntu0.6", "Ubuntu Linux; protocol 2.0") == [
        ("openssh", "8.9p1 Ubuntu 3ubuntu0.6")]
    assert cve_data.from_nmap("Apache httpd", None, None) == []


def test_match_uses_exact_versions_and_ranges_only():
    cves = CVES["openssl:openssl"]
    assert [h["id"] for h in cve_data.match(cves, "openssl", "1.0.2k-fips")] == ["CVE-2023-0286"]
    assert [h["id"] for h in cve_data.match(cves, "openssl", "1.0.2zf")] == ["CVE-2023-0286"]
    assert cve_data.match(cves, "openssl", "1.0.2zg") == []
    assert [h["id"] for h in cve_data.match(cves, "openssl", "1.0.1f")] == ["CVE-2014-0160"]
    hit = cve_data.match(cves, "openssl", "1.0.2k")[0]
    assert hit == {"id": "CVE-2023-0286", "cvss": 7.4, "severity": "high", "published": "2023-02-08T20:15:23.707",
                   "cwe": ["CWE-843"], "description": "CVE-2023-0286 description"}
    # Another product's CPE in the same record never matches.
    assert cve_data.match(CVES["apache:http_server"], "openssl", "2.4.49") == []


# --- Download ----------------------------------------------------------------------------


def test_update_pages_through_the_nvd_api_and_sends_only_product_names(tmp_path):
    calls = []

    def fetch(url, headers):
        calls.append((url, headers))
        q = parse_qs(urlsplit(url).query)
        cpe = q["virtualMatchString"][0].removeprefix("cpe:2.3:a:")
        start = int(q["startIndex"][0])
        items = CVES.get(cpe, [])
        page = items[start:start + 2]  # pretend the page size is 2
        return {"totalResults": len(items), "vulnerabilities": [{"cve": c} for c in page]}

    sleeps = []
    manifest = cve_data.update(tmp_path / "cve", fetch=fetch, sleep=sleeps.append, log=lambda m: None,
                               now=datetime(2026, 12, 19, tzinfo=timezone.utc))
    assert manifest["counts"]["openssl:openssl"] == 4 and manifest["fetched_at"] == "2026-12-19T00:00:00+00:00"
    assert all(u.startswith("https://services.nvd.nist.gov/rest/json/cves/2.0?") for u, _ in calls)
    assert all(h == {} for _, h in calls)
    assert sleeps and set(sleeps) == {cve_data.PAUSE_NO_KEY}
    data = cve_data.load(tmp_path / "cve")
    assert [c["id"] for c in data.by_product["openssl"]][:2] == ["CVE-2023-0286", "CVE-2014-0160"]
    assert data.by_product["openssl"][0]["descriptions"] == [{"lang": "en", "value": "CVE-2023-0286 description"}]
    assert data.missing == []

    cve_data.update(tmp_path / "cve2", fetch=fetch, sleep=sleeps.append, log=lambda m: None, api_key="k")
    assert calls[-1][1] == {"apiKey": "k"}


def test_update_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cve_data, "_http_fetch", lambda url, headers: {"totalResults": 0, "vulnerabilities": []})
    monkeypatch.setattr(cve_data.time, "sleep", lambda s: None)
    assert main(["--update-cve-data", str(tmp_path / "d")]) == 0
    assert (tmp_path / "d" / "manifest.json").is_file()

    def boom(url, headers):
        raise OSError("network down")

    monkeypatch.setattr(cve_data, "_http_fetch", boom)
    assert main(["--update-cve-data", str(tmp_path / "d")]) == 1
    assert "network down" in capsys.readouterr().err


# --- The version check in the vulnscan phase ----------------------------------------------


class Banner:
    """A web server that announces its stack in the Server header."""

    def __init__(self, server="Apache/2.4.49 (Unix) OpenSSL/1.0.2k-fips", powered="PHP/7.4.33"):
        t = self
        self.requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def version_string(self):
                return server

            def do_GET(self):  # noqa: N802
                t.requests.append((self.command, self.path, self.headers["Host"]))
                self.send_response(200)
                self.send_header("X-Powered-By", powered)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.base = f"http://{DOMAIN}:{self.port}"


@pytest.fixture
def banner():
    b = Banner()
    yield b
    b.httpd.shutdown()
    b.httpd.server_close()


def _run(tmp_path, *, findings=(), prompt=lambda b: "y", active_scanning=True, **vs):
    cfg = make_config(tmp_path, active_scanning=active_scanning, require_approval=False)
    cfg.scope.ip_ranges.append("127.0.0.1")
    cfg.scope.rate_limit_rps = 1000
    data = tmp_path / "cve"
    if not data.exists():
        write_data(data)
    cfg.vuln_scan = VulnScan(enabled=True, nuclei=False, version_check=True, cve_data=str(data), **vs)
    deps = make_deps(cfg, prompt=prompt, resolver=fake_resolver({DOMAIN: ["127.0.0.1"]}))
    for f in findings:
        deps[4].record(f)
    comp = VulnScanComponent(*deps)
    assert comp.required_tools == ()  # nuclei is not needed for the version check
    return comp.run([DOMAIN])


def by_title(findings, text):
    matches = [f for f in findings if text in f.title]
    assert matches, f"no finding with {text!r} in {[f.title for f in findings]}"
    return matches[0]


def test_version_check_reads_server_headers(tmp_path, banner):
    findings = _run(tmp_path, urls=[banner.base + "/"])
    assert banner.requests == [("GET", "/", f"{DOMAIN}:{banner.port}")]
    ssl = by_title(findings, "OpenSSL 1.0.2k-fips: 1 known CVE(s) for this version")
    assert ssl.target == DOMAIN and ssl.confidence == "lead" and ssl.taxonomy == ["OWASP-A03"]
    assert ssl.evidence["cves"][0]["id"] == "CVE-2023-0286"
    assert ssl.evidence["highest_severity"] == "high"
    assert "Server: Apache/2.4.49" in ssl.evidence["seen_in"][0]
    assert "confirm" in ssl.evidence["note"]
    apache = by_title(findings, "Apache httpd 2.4.49: 1 known CVE(s)")
    assert apache.evidence["highest_cvss"] == 9.8
    summary = by_title(findings, "Version check completed: 2 product version(s) with known CVE(s)")
    assert summary.confidence == "lead"
    php = [p for p in summary.evidence["products"] if p["product"] == "PHP"]
    assert php == [{"host": DOMAIN, "product": "PHP", "version": "7.4.33", "known_cves": 0,
                    "from": [f"{banner.base}/ X-Powered-By: PHP/7.4.33"]}]


def test_version_check_uses_nmap_service_info_without_sending_anything(tmp_path):
    services = [
        Finding(phase="infrastructure", target="10.0.5.0/24", title="Service 10.0.5.7:443/tcp",
                evidence={"host": "10.0.5.7", "port": 443, "protocol": "tcp", "service": "ssh",
                          "product": "OpenSSH", "version": "8.9p1",
                          "extrainfo": "OpenSSL/1.0.1f"}),
        Finding(phase="infrastructure", target="192.0.2.0/24", title="out of scope",
                evidence={"host": "192.0.2.1", "port": 80, "product": "Apache httpd", "version": "2.4.49"}),
    ]
    findings = _run(tmp_path, findings=services, include_webapp=False)
    hb = by_title(findings, "OpenSSL 1.0.1f: 1 known CVE(s)")
    assert hb.target == "10.0.5.7" and hb.evidence["cves"][0]["id"] == "CVE-2014-0160"
    assert not any("192.0.2.1" == f.target for f in findings)


def test_headers_need_approval_and_can_be_turned_off(tmp_path, banner):
    findings = _run(tmp_path, urls=[banner.base + "/"], prompt=lambda b: None, active_scanning=False)
    assert banner.requests == []
    # Nothing else to match, so the check did not run: no "completed" summary.
    [finding] = findings
    assert finding.title == "Version check not run: not approved" and finding.confidence == "inconclusive"
    findings = _run(tmp_path, urls=[banner.base + "/"], fetch_headers=False)
    assert banner.requests == []


def test_missing_or_stale_cve_data(tmp_path, banner):
    cfg_dir = tmp_path / "old"
    write_data(cfg_dir / "cve", fetched=datetime.now(timezone.utc) - timedelta(days=90))
    findings = _run(cfg_dir, urls=[banner.base + "/"])
    summary = by_title(findings, "Version check completed")
    assert summary.confidence == "inconclusive" and "stale_note" in summary.evidence
    assert by_title(findings, "OpenSSL 1.0.2k-fips")  # still reported

    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "cve").mkdir()
    findings = _run(empty, urls=[banner.base + "/"])
    assert findings[0].title.startswith("Version check not run: no CVE data in")
    assert findings[0].confidence == "inconclusive"


def test_version_check_config():
    assert vuln_scan_problems(VulnScan(enabled=True, nuclei=False, version_check=True, cve_data="d"),
                              Permissions()) == []
    problems = vuln_scan_problems(VulnScan(enabled=True, nuclei=False, version_check=True), Permissions())
    assert any("cve_data must name" in p for p in problems)
    problems = vuln_scan_problems(VulnScan(enabled=True, nuclei=False), Permissions())
    assert any("turn on nuclei, version_check, tls_check or cms_check" in p for p in problems)


def test_refused_headers_still_match_nmap_versions_but_say_so(tmp_path, banner):
    services = [
        Finding(phase="infrastructure", target="10.0.5.0/24", title="Service 10.0.5.7:443/tcp",
                evidence={"host": "10.0.5.7", "port": 443, "protocol": "tcp", "service": "ssh",
                          "product": "OpenSSH", "version": "8.9p1", "extrainfo": "OpenSSL/1.0.1f"}),
    ]
    findings = _run(tmp_path, findings=services, urls=[banner.base + "/"], prompt=lambda b: None,
                    active_scanning=False)
    assert banner.requests == []
    assert by_title(findings, "OpenSSL 1.0.1f: 1 known CVE(s)")
    summary = by_title(findings, "Version check completed")
    assert summary.evidence["headers_not_read"] == "not approved"
