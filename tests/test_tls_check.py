"""TLS check (vulnscan): nmap's TLS scripts on in-scope TLS ports, parsed into findings."""

from __future__ import annotations

import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from tests._helpers import fake_resolver, make_config, make_deps
from zero_harm_ai_probe.components import tls_check
from zero_harm_ai_probe.components.base import Finding
from zero_harm_ai_probe.components.vuln_scan import ScanTarget, VulnScanComponent
from zero_harm_ai_probe.config import TLS_SCRIPTS, Permissions, VulnScan, vuln_scan_problems

DOMAIN = "staging.example.com"


def nmap_xml(address="10.0.5.10", port=443, extra_host=""):
    """nmap -oX output shaped like nmap 7.94's, for a badly configured TLS service."""
    return f"""<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><status state="up"/><address addr="{address}" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="{port}"><state state="open"/><service name="https"/>
<script id="ssl-cert" output="Subject: commonName=old.example.com">
  <table key="subject"><elem key="commonName">{DOMAIN}</elem></table>
  <table key="issuer"><elem key="commonName">Example CA</elem></table>
  <table key="pubkey"><elem key="type">rsa</elem><elem key="bits">1024</elem></table>
  <table key="extensions"><table><elem key="name">X509v3 Subject Alternative Name</elem>
    <elem key="value">DNS:{DOMAIN}</elem></table></table>
  <elem key="sig_algo">sha1WithRSAEncryption</elem>
  <table key="validity"><elem key="notBefore">2019-01-01T00:00:00</elem>
    <elem key="notAfter">2020-01-01T00:00:00</elem></table>
  <elem key="pem">-----BEGIN CERTIFICATE-----not kept-----END CERTIFICATE-----</elem>
</script>
<script id="ssl-enum-ciphers" output="...">
  <table key="TLSv1.0"><table key="ciphers">
    <table><elem key="kex_info">rsa 1024</elem><elem key="name">TLS_RSA_WITH_RC4_128_SHA</elem>
      <elem key="strength">F</elem></table>
    <table><elem key="kex_info">ecdh_x25519</elem><elem key="name">TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA</elem>
      <elem key="strength">A</elem></table></table>
    <table key="compressors"><elem>NULL</elem></table>
    <table key="warnings"><elem>Broken cipher RC4 is deprecated by RFC 7465</elem></table></table>
  <table key="TLSv1.2"><table key="ciphers">
    <table><elem key="kex_info">ecdh_x25519</elem><elem key="name">TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256</elem>
      <elem key="strength">A</elem></table></table></table>
  <elem key="least strength">F</elem>
</script>
<script id="sslv2" output="SSLv2 supported"><elem>SSLv2 supported</elem><elem key="ciphers">none</elem></script>
<script id="ssl-heartbleed" output="VULNERABLE">
  <table key="CVE-2014-0160"><elem key="title">The Heartbleed Bug is a serious vulnerability in OpenSSL</elem>
    <elem key="state">VULNERABLE</elem>
    <table key="ids"><elem>CVE:CVE-2014-0160</elem></table>
    <table key="description"><elem>OpenSSL 1.0.1 through 1.0.1f leak memory.</elem></table>
    <table key="refs"><elem>https://www.openssl.org/news/secadv_20140407.txt</elem></table></table>
</script>
<script id="ssl-poodle" output="LIKELY">
  <table key="CVE-2014-3566"><elem key="title">SSL POODLE information leak</elem>
    <elem key="state">LIKELY VULNERABLE</elem></table>
</script>
<script id="ssl-ccs-injection" output="no">
  <table key="CVE-2014-0224"><elem key="title">SSL/TLS MITM vulnerability (CCS Injection)</elem>
    <elem key="state">NOT VULNERABLE</elem></table>
</script>
</port></ports></host>
{extra_host}
</nmaprun>"""


OTHER_HOST = """<host><status state="up"/><address addr="10.9.9.9" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/>
<script id="sslv2" output="SSLv2 supported"><elem>SSLv2 supported</elem></script></port></ports></host>"""


def by_title(findings, text):
    matches = [f for f in findings if text in f.title]
    assert matches, f"no finding with {text!r} in {[f.title for f in findings]}"
    return matches[0]


def _component(tmp_path, *, prompt=lambda b: "y", active_scanning=True, ips=(), **vs):
    cfg = make_config(tmp_path, active_scanning=active_scanning, require_approval=False)
    cfg.scope.ip_ranges.extend(ips)
    vs.setdefault("include_webapp", False)
    cfg.vuln_scan = VulnScan(enabled=True, nuclei=False, tls_check=True, **vs)
    deps = make_deps(cfg, prompt=prompt, resolver=fake_resolver({DOMAIN: ["10.0.5.10"]}))
    return VulnScanComponent(*deps)


@pytest.fixture
def fake_nmap(monkeypatch):
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(stdout=nmap_xml(extra_host=OTHER_HOST), stderr="", returncode=0)

    monkeypatch.setattr(tls_check.subprocess, "run", run)
    return calls


def test_parses_protocols_ciphers_certificate_and_vulns(tmp_path, fake_nmap):
    comp = _component(tmp_path, urls=[f"https://{DOMAIN}/"])
    assert comp.required_tools == ("nmap",)
    findings = comp.run([DOMAIN])

    (cmd,) = fake_nmap
    assert cmd[:3] == ["nmap", "-Pn", "-T2"]
    assert cmd[cmd.index("-p") + 1] == "443"
    assert cmd[cmd.index("--script") + 1] == ",".join(TLS_SCRIPTS)
    assert cmd[cmd.index("--script-args") + 1] == f"tls.servername={DOMAIN}"
    assert cmd[-2:] == ["-n", "10.0.5.10"] and DOMAIN not in cmd[-1]  # pinned address, no lookup

    where = f"{DOMAIN}:443"
    hb = by_title(findings, "TLS: The Heartbleed Bug")
    assert (hb.target, hb.confidence, hb.taxonomy) == (where, "confirmed", ["OWASP-A04"])
    assert hb.severity == "high"
    assert hb.evidence["ids"] == ["CVE:CVE-2014-0160"] and "1.0.1f" in hb.evidence["description"]
    assert by_title(findings, "TLS: SSL POODLE").confidence == "lead"
    assert not any("CCS Injection" in f.title for f in findings)  # NOT VULNERABLE is not an issue

    weak = by_title(findings, "TLS: weak cipher suites offered")
    assert weak.evidence["weak_ciphers"] == ["TLSv1.0 TLS_RSA_WITH_RC4_128_SHA (F)"]
    assert weak.evidence["warnings"] == ["Broken cipher RC4 is deprecated by RFC 7465"]
    old = by_title(findings, "TLS: outdated protocol versions offered")
    assert old.evidence["outdated"] == ["SSLv2", "TLSv1.0"]
    assert weak.severity == old.severity == "medium"

    expired = by_title(findings, "TLS: certificate expired")
    assert expired.evidence["certificate"]["not_after"] == "2020-01-01T00:00:00"
    assert "pem" not in str(expired.evidence).lower()
    assert by_title(findings, "TLS: certificate key too small").evidence["certificate"]["key_bits"] == "1024"
    assert by_title(findings, "TLS: certificate signed with a weak hash")
    assert not any("self-signed" in f.title for f in findings)

    summary = by_title(findings, "TLS check completed: 7 issue(s) on 1 TLS port(s)")
    assert summary.confidence == "lead"
    assert summary.evidence["runs"][0]["out_of_scope_hosts"] == ["10.9.9.9"]
    assert not any(f.target.startswith("10.9.9.9") for f in findings)
    assert summary.evidence["ports"][0]["certificate"]["alt_names"] == f"DNS:{DOMAIN}"


def test_tls_ports_come_from_infrastructure_and_https_targets():
    services = [
        Finding(phase="infrastructure", target="10.0.5.0/24", title="s",
                evidence={"host": "10.0.5.7", "port": 993, "protocol": "tcp", "service": "imaps"}),
        Finding(phase="infrastructure", target="10.0.5.0/24", title="s",
                evidence={"host": "10.0.5.7", "port": 3000, "protocol": "tcp", "service": "http",
                          "tunnel": "ssl"}),
        Finding(phase="infrastructure", target=DOMAIN, title="s",
                evidence={"host": "10.0.5.10", "port": 8443, "protocol": "tcp", "service": "http"}),
        Finding(phase="infrastructure", target=DOMAIN, title="s",
                evidence={"host": "10.0.5.10", "port": 80, "protocol": "tcp", "service": "http"}),
        Finding(phase="infrastructure", target=DOMAIN, title="s",
                evidence={"host": "10.0.5.10", "port": 22, "protocol": "tcp", "service": "ssh"}),
    ]
    web = [ScanTarget(f"https://{DOMAIN}/"), ScanTarget(f"http://{DOMAIN}:8080/"),
           ScanTarget(f"https://{DOMAIN}:8443/app/")]
    ports = tls_check.collect_tls_ports(services, web)
    assert [(p.host, p.port) for p in ports] == [
        ("10.0.5.7", 993), ("10.0.5.7", 3000), (DOMAIN, 8443), (DOMAIN, 443)]
    assert ports[2].sources == ["infrastructure: http port 8443", f"https://{DOMAIN}:8443/app/"]


def test_ip_targets_get_no_server_name_and_ipv6_gets_dash_6():
    cmd = tls_check.build_command("10.0.5.7", [993, 3000], ["10.0.5.7"], ["ssl-cert"], 0)
    assert "--script-args" not in cmd and cmd[cmd.index("--max-rate") + 1] == "1"
    assert cmd[cmd.index("-p") + 1] == "993,3000"
    cmd = tls_check.build_command(DOMAIN, [443], ["2001:db8::5"], ["ssl-cert"], 5)
    assert "-6" in cmd and cmd[-1] == "2001:db8::5"


def test_needs_approval_and_skips_out_of_scope_ports(tmp_path, fake_nmap):
    comp = _component(tmp_path, urls=[f"https://{DOMAIN}/"], prompt=lambda b: None, active_scanning=False)
    findings = comp.run([DOMAIN])
    assert fake_nmap == []
    assert by_title(findings, "TLS check not run: not approved").confidence == "inconclusive"

    comp = _component(tmp_path / "b", include_discovered_services=True)
    comp.evidence.record(Finding(phase="infrastructure", target="192.0.2.0/24", title="s",
                                 evidence={"host": "192.0.2.1", "port": 443, "protocol": "tcp",
                                           "service": "https"}))
    findings = comp.run([DOMAIN])
    assert fake_nmap == []
    none = by_title(findings, "TLS check not run: no TLS ports found")
    assert none.evidence["dropped_out_of_scope"] == ["192.0.2.1:443"]


def test_nmap_failure_is_inconclusive(tmp_path, monkeypatch):
    def broken(cmd, **kwargs):
        return SimpleNamespace(stdout="<nmaprun", stderr="boom", returncode=1)

    monkeypatch.setattr(tls_check.subprocess, "run", broken)
    findings = _component(tmp_path, urls=[f"https://{DOMAIN}/"]).run([DOMAIN])
    summary = by_title(findings, "TLS check completed: 0 issue(s) on 0 TLS port(s)")
    assert summary.confidence == "inconclusive"
    assert "could not parse" in summary.evidence["runs"][0]["error"]


def test_tls_check_config():
    perms = Permissions()
    assert vuln_scan_problems(VulnScan(enabled=True, nuclei=False, tls_check=True), perms) == []
    problems = vuln_scan_problems(VulnScan(enabled=True, nuclei=False, tls_check=True,
                                           tls_scripts=["ssl-cert", "sslv2-drown"]), perms)
    assert problems == ["vuln_scan.tls_scripts: 'sslv2-drown' is not one of " + ", ".join(TLS_SCRIPTS) + "."]
    assert vuln_scan_problems(VulnScan(enabled=True, nuclei=False, tls_check=True, tls_scripts=[]), perms) == [
        "vuln_scan.tls_scripts must list at least one nmap script."]
    assert "turn on nuclei, version_check, tls_check or cms_check" in vuln_scan_problems(
        VulnScan(enabled=True, nuclei=False), perms)[0]
    assert VulnScanComponent.tools_for(SimpleNamespace(vuln_scan=VulnScan(enabled=True, tls_check=True))) == (
        "nuclei", "nmap")


# --- Real nmap against a local TLS server (skipped without nmap or openssl) ------------------


@pytest.fixture
def tls_server(tmp_path):
    if shutil.which("openssl") is None:
        pytest.skip("openssl command not installed")
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", f"/CN={DOMAIN}", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


@pytest.mark.skipif(shutil.which("nmap") is None, reason="nmap not installed")
def test_real_nmap_reads_the_certificate(tmp_path, tls_server):
    cfg = make_config(tmp_path, active_scanning=True, require_approval=False)
    cfg.scope.ip_ranges.append("127.0.0.1")
    cfg.scope.rate_limit_rps = 100
    cfg.vuln_scan = VulnScan(enabled=True, nuclei=False, tls_check=True, include_webapp=False,
                             tls_scripts=["ssl-cert", "ssl-heartbleed"],
                             urls=[f"https://{DOMAIN}:{tls_server}/"])
    comp = VulnScanComponent(*make_deps(cfg, resolver=fake_resolver({DOMAIN: ["127.0.0.1"]})))
    findings = comp.run([DOMAIN])
    summary = by_title(findings, "TLS check completed")
    assert summary.evidence["ports"][0]["certificate"]["subject"] == DOMAIN, summary.evidence
    self_signed = by_title(findings, "TLS: self-signed certificate")
    assert self_signed.target == f"{DOMAIN}:{tls_server}" and self_signed.severity == "low"
    assert not any("Heartbleed" in f.title for f in findings)


def test_prompt_mentions_the_heartbeat_only_with_ssl_heartbleed():
    assert "heartbeat" not in tls_check._traffic(["ssl-cert", "ssl-enum-ciphers"])
    assert "one malformed heartbeat for Heartbleed" in tls_check._traffic(["ssl-cert", "ssl-heartbleed"])
