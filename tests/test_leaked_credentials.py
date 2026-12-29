"""Leaked-credential checks (surface phase): Pwned Passwords and HIBP breached-account lookups."""

from __future__ import annotations

import json
import os
import secrets
import urllib.parse

import pytest
import yaml

from zero_harm_ai_probe.agent import Agent
from zero_harm_ai_probe.components.leaked_credentials import (
    EMAIL_PREFIX,
    HIBP_URL,
    PASSWORD_PREFIX,
    PWNED_PASSWORDS_URL,
    FetchResult,
    _http_fetch,
    clean_breach,
    parse_range,
    sha1_hex,
)
from zero_harm_ai_probe.components.surface import SurfaceComponent
from zero_harm_ai_probe.config import (
    ApiIdentity,
    ApiLogin,
    ApiTarget,
    ConfigError,
    EngagementConfig,
    LeakedCredentials,
    LeakEmail,
    LeakPassword,
)

from ._helpers import fake_resolver, make_config, make_deps, report_file

PASSWORD = "Winter2024!"  # the "leaked" test password
OTHER = "correct horse battery staple 93"
KEY = "0123456789abcdef0123456789abcdef"


def _config(tmp_path, **lc):
    cfg = make_config(tmp_path)
    lc.setdefault("enabled", True)
    cfg.leaked_credentials = LeakedCredentials(**lc)
    return cfg


def _passwords_config(tmp_path, **lc):
    return _config(tmp_path, sources=["pwned_passwords"],
                   passwords=[LeakPassword("svc", "SA_PW_SVC"), LeakPassword("ops", "SA_PW_OPS")], **lc)


def _emails_config(tmp_path, **lc):
    return _config(tmp_path, sources=["hibp_breaches"], email_lookup_authorization="TICKET-1 clause 4",
                   emails=[LeakEmail("ceo", "ceo@example.com"), LeakEmail("help", "help@staging.example.com")],
                   **lc)


def _range_body(*passwords, count=42, padding=3):
    lines = [f"{sha1_hex(p)[5:]}:{count}" for p in passwords]
    lines += [f"{'0' * 34}{i}:0" for i in range(padding)]  # Add-Padding lines
    return "\r\n".join(lines).encode()


class FakeHIBP:
    """Stand-in for both services. ``leaked`` passwords are in every range answer;
    ``breaches`` maps an address to its breach list (absent -> 404)."""

    def __init__(self, *, leaked=(), breaches=None, statuses=None, retry_after=None):
        self.leaked = leaked
        self.breaches = breaches or {}
        self.statuses = list(statuses or [])
        self.retry_after = retry_after
        self.calls: list[tuple[str, dict[str, str]]] = []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, dict(headers)))
        if self.statuses:
            status = self.statuses.pop(0)
            if status != 200:
                return FetchResult(status, b"", self.retry_after)
        if url.startswith(PWNED_PASSWORDS_URL):
            return FetchResult(200, _range_body(*self.leaked))
        assert url.startswith(HIBP_URL)
        address = urllib.parse.unquote(url[len(HIBP_URL):].split("?")[0])
        if address not in self.breaches:
            return FetchResult(404, b"")
        return FetchResult(200, json.dumps(self.breaches[address]).encode())


def _breach(name="Adobe", classes=("Email addresses", "Passwords"), date="2013-10-04"):
    return {"Name": name, "Title": name, "Domain": "adobe.com", "BreachDate": date,
            "AddedDate": "2013-12-04T00:00:00Z", "PwnCount": 152445165, "DataClasses": list(classes),
            "IsVerified": True, "IsFabricated": False, "IsSpamList": False, "IsMalware": False,
            "Description": "<a href='x'>html</a>", "LogoPath": "https://x/logo.png"}


def _component(cfg, fetch, *, environ=None, auto_yes=False, sleeps=None):
    sleep = (lambda s: sleeps.append(s)) if sleeps is not None else (lambda _s: None)
    return SurfaceComponent(*make_deps(cfg, auto_yes=auto_yes), leak_fetch=fetch, sleep=sleep,
                            environ=environ if environ is not None else {})


def _by_title(findings, prefix):
    return [f for f in findings if f.title.startswith(prefix)]


# --- Config -----------------------------------------------------------------------


def test_disabled_by_default_and_phase_skipped(tmp_path):
    cfg = make_config(tmp_path)
    assert cfg.leaked_credentials.enabled is False
    assert cfg.validate() == []
    with pytest.raises(NotImplementedError):
        _component(cfg, FakeHIBP()).run([])


@pytest.mark.parametrize(("change", "message"), [
    ({"sources": []}, "sources must list"),
    ({"sources": ["dehashed"]}, "is not one of"),
    ({"sources": ["pwned_passwords", "pwned_passwords_local"], "pwned_passwords_dir": "/"}, "not both"),
    ({"sources": ["pwned_passwords"]}, "no passwords to check"),
    ({"sources": ["hibp_breaches"], "passwords": [LeakPassword("a", "A")],
      "emails": [LeakEmail("x", "x@example.com")], "email_lookup_authorization": "T"}, "no password source"),
    ({"sources": ["pwned_passwords"], "passwords": [LeakPassword("a", "BAD NAME")]}, "environment variable"),
    ({"sources": ["pwned_passwords"], "passwords": [LeakPassword("a", "A"), LeakPassword("a", "B")]},
     "used twice"),
    ({"sources": ["pwned_passwords"], "check_api_identity_passwords": True}, "no apis[].identities"),
    ({"sources": ["pwned_passwords_local"], "passwords": [LeakPassword("a", "A")]}, "pwned_passwords_dir is"),
    ({"sources": ["pwned_passwords_local"], "passwords": [LeakPassword("a", "A")],
      "pwned_passwords_dir": "/no/such/dir"}, "is not a folder"),
    ({"sources": ["hibp_breaches"], "email_lookup_authorization": "T"}, "emails is empty"),
    ({"sources": ["hibp_breaches"], "emails": [LeakEmail("x", "x@example.com")]},
     "email_lookup_authorization is required"),
    ({"sources": ["hibp_breaches"], "emails": [LeakEmail("x", "x@other.org")],
      "email_lookup_authorization": "T"}, "not a scope domain or a parent"),
    ({"sources": ["hibp_breaches"], "emails": [LeakEmail("x", "not-an-email")],
      "email_lookup_authorization": "T"}, "not a valid email address"),
    ({"sources": ["hibp_breaches"], "emails": [LeakEmail("x", "a@example.com"), LeakEmail("y", "A@example.com")],
      "email_lookup_authorization": "T"}, "listed more than once"),
    ({"sources": ["hibp_breaches"], "emails": [LeakEmail("x", "a@example.com")],
      "email_lookup_authorization": "T", "hibp_requests_per_minute": 0}, "hibp_requests_per_minute"),
    ({"sources": ["pwned_passwords"], "passwords": [LeakPassword("a", "A")],
      "emails": [LeakEmail("x", "a@example.com")]}, "hibp_breaches is not in sources"),
])
def test_validation_refuses(tmp_path, change, message):
    cfg = _config(tmp_path, **change)
    problems = cfg.validate()
    assert any(message in p for p in problems), problems


def test_excluded_email_domain_is_refused(tmp_path):
    cfg = make_config(tmp_path, excluded=["staging.example.com"])
    cfg.scope.domains.append("www.example.com")
    cfg.leaked_credentials = LeakedCredentials(
        enabled=True, sources=["hibp_breaches"], email_lookup_authorization="T",
        emails=[LeakEmail("x", "x@staging.example.com")])
    assert any("excluded" in p for p in cfg.validate())


def test_yaml_loads_nested_entries(tmp_path):
    data = {
        "engagement": {"name": "t", "authorized_by": "o", "authorization_ref": "r"},
        "scope": {"domains": ["staging.example.com"]},
        "reporting": {"evidence_dir": str(tmp_path / "ev"), "allow_unscanned_report": True},
        "leaked_credentials": {
            "enabled": True, "sources": ["pwned_passwords", "hibp_breaches"],
            "passwords": [{"name": "svc", "env": "SA_PW_SVC"}],
            "emails": [{"name": "ceo", "address": "ceo@example.com"}],
            "email_lookup_authorization": "SOW-7 section 3",
        },
    }
    path = tmp_path / "e.yaml"
    path.write_text(yaml.safe_dump(data))
    cfg = EngagementConfig.load(path)
    assert cfg.leaked_credentials.passwords == [LeakPassword("svc", "SA_PW_SVC")]
    assert cfg.leaked_credentials.emails == [LeakEmail("ceo", "ceo@example.com")]
    assert cfg.validate() == []
    data["leaked_credentials"]["emails"] = [{"name": "ceo", "addr": "x"}]
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ConfigError, match="addr"):
        EngagementConfig.load(path)


def test_example_config_leaves_it_off():
    assert EngagementConfig.load("config/engagement.example.yaml").leaked_credentials.enabled is False


@pytest.mark.parametrize("name", ["engagement.lab.yaml", "engagement.lab.unattended.yaml"])
def test_lab_configs_check_only_the_vampi_passwords(name, tmp_path):
    """The lab checks the VAmPI test passwords (hash prefixes only) and sends no email address."""
    cfg = EngagementConfig.load(f"config/{name}")
    cfg.reporting["evidence_dir"] = str(tmp_path / "evidence")
    lc = cfg.leaked_credentials
    assert cfg.validate() == []
    assert lc.enabled and lc.sources == ["pwned_passwords"] and lc.check_api_identity_passwords
    assert lc.emails == []
    component = SurfaceComponent(*make_deps(cfg), leak_fetch=FakeHIBP(leaked=["pass1"]), sleep=lambda _s: None,
                                 environ={"VAMPI_NAME1_PASSWORD": "pass1", "VAMPI_NAME2_PASSWORD": "pass2",
                                          "VAMPI_ADMIN_PASSWORD": "pass1"})
    titles = [f.title for f in component.run([])]
    assert f"{PASSWORD_PREFIX}apis[vampi].identities[name1]" in titles
    assert f"{PASSWORD_PREFIX}apis[vampi].identities[admin]" in titles


# --- Pwned Passwords ---------------------------------------------------------------


def test_parse_range_ignores_padding_and_junk():
    suffix = sha1_hex(PASSWORD)[5:]
    body = f"{suffix}:0\r\nnot a line\r\n{suffix.lower()}:17\r\n"
    assert parse_range(body, suffix) == 0  # first match is a padding line with count 0
    assert parse_range(f"{suffix.lower()}:17\r\n", suffix) == 17
    assert parse_range("ABC:5", suffix) == 0


def test_leaked_password_is_found_and_only_a_prefix_is_sent(tmp_path):
    fake = FakeHIBP(leaked=[PASSWORD])
    env = {"SA_PW_SVC": PASSWORD, "SA_PW_OPS": OTHER}
    component = _component(_passwords_config(tmp_path), fake, environ=env)
    findings = component.run([])

    assert len(fake.calls) == 2
    for (url, headers), pw in zip(fake.calls, (PASSWORD, OTHER), strict=True):
        assert url == PWNED_PASSWORDS_URL + sha1_hex(pw)[:5]
        assert headers == {"Add-Padding": "true"}
    leaks = _by_title(findings, PASSWORD_PREFIX)
    assert [f.title for f in leaks] == [f"{PASSWORD_PREFIX}svc"]
    assert leaks[0].confidence == "confirmed" and leaks[0].severity == "high"
    assert leaks[0].taxonomy == ["OWASP-A07"]
    assert leaks[0].evidence["times_seen"] == 42
    summary = [f for f in findings if f.summary][0]
    assert summary.title == "Leaked-password check completed: 1 of 2 password(s) found in known breaches"
    assert summary.evidence["found"] == ["svc"]

    component.evidence.write_report()
    text = report_file(tmp_path / "evidence").read_text()
    log = (tmp_path / "evidence" / "audit.log").read_text()
    for secret in (PASSWORD, OTHER, sha1_hex(PASSWORD), sha1_hex(PASSWORD)[5:]):
        assert secret not in text
        assert secret not in log


def test_unset_password_variable_makes_the_check_partial(tmp_path):
    component = _component(_passwords_config(tmp_path), FakeHIBP(), environ={"SA_PW_SVC": OTHER})
    findings = component.run([])
    summary = [f for f in findings if f.summary][0]
    assert summary.title.endswith("(partial)")
    assert summary.evidence["not_set"] == ["ops"]
    assert any(e["titles"].startswith("Password") for e in component.evidence.incomplete_checks)


def test_api_identity_passwords_are_checked_when_asked(tmp_path):
    cfg = _config(tmp_path, sources=["pwned_passwords"], check_api_identity_passwords=True)
    cfg.apis = [ApiTarget(name="shop", base_url="https://staging.example.com/api", login=ApiLogin("/login"),
                          identities=[ApiIdentity("alice", username="alice", password_env="SA_ALICE"),
                                      ApiIdentity("bot", token_env="SA_BOT_TOKEN")])]
    assert cfg.validate() == []
    fake = FakeHIBP(leaked=[PASSWORD])
    findings = _component(cfg, fake, environ={"SA_ALICE": PASSWORD}).run([])
    assert [f.title for f in _by_title(findings, PASSWORD_PREFIX)] == [
        f"{PASSWORD_PREFIX}apis[shop].identities[alice]"]
    assert len(fake.calls) == 1


def test_service_refusal_stops_password_checks(tmp_path):
    fake = FakeHIBP(statuses=[403])
    env = {"SA_PW_SVC": PASSWORD, "SA_PW_OPS": OTHER}
    findings = _component(_passwords_config(tmp_path), fake, environ=env).run([])
    assert len(fake.calls) == 1
    summary = [f for f in findings if f.summary][0]
    assert summary.title == "Leaked-password check failed: Pwned Passwords returned HTTP 403"
    assert summary.evidence["not_checked"] == ["svc", "ops"]


def test_server_error_is_retried_once(tmp_path):
    fake = FakeHIBP(leaked=[PASSWORD], statuses=[503])
    cfg = _config(tmp_path, sources=["pwned_passwords"], passwords=[LeakPassword("svc", "SA_PW_SVC")])
    findings = _component(cfg, fake, environ={"SA_PW_SVC": PASSWORD}).run([])
    assert len(fake.calls) == 2
    assert _by_title(findings, PASSWORD_PREFIX)


def test_self_hosted_copy_sends_nothing(tmp_path):
    folder = tmp_path / "pwned"
    folder.mkdir()
    (folder / f"{sha1_hex(PASSWORD)[:5]}.txt").write_bytes(_range_body(PASSWORD, count=7))
    cfg = _config(tmp_path, sources=["pwned_passwords_local"], pwned_passwords_dir=str(folder),
                  passwords=[LeakPassword("svc", "SA_PW_SVC"), LeakPassword("ops", "SA_PW_OPS")])
    assert cfg.validate() == []
    fake = FakeHIBP()
    findings = _component(cfg, fake, environ={"SA_PW_SVC": PASSWORD, "SA_PW_OPS": OTHER}).run([])
    assert fake.calls == []
    leaks = _by_title(findings, PASSWORD_PREFIX)
    assert [f.evidence["times_seen"] for f in leaks] == [7]
    summary = [f for f in findings if f.summary][0]
    assert summary.evidence["sent_to_source"] == "nothing"
    # OTHER's prefix file is missing (an incomplete download): partial, not "clean".
    assert summary.title.endswith("(partial)")
    assert "no " in summary.evidence["stopped"] and ".txt" in summary.evidence["stopped"]


# --- HIBP breached-account lookups --------------------------------------------------


def test_email_lookup_needs_approval(tmp_path):
    fake = FakeHIBP()
    component = _component(_emails_config(tmp_path), fake, environ={"HIBP_API_KEY": KEY})
    findings = component.run([])
    assert fake.calls == []
    assert [f.title for f in findings] == ["Email breach lookup not run: not approved"]
    assert any(e["titles"].startswith("Email") for e in component.evidence.incomplete_checks)


def test_email_lookup_without_key_sends_nothing(tmp_path):
    fake = FakeHIBP()
    findings = _component(_emails_config(tmp_path), fake, auto_yes=True).run([])
    assert fake.calls == []
    assert findings[0].title == "Email breach lookup not run: $HIBP_API_KEY is not set (HIBP API key)"


def test_email_lookup_reports_breaches(tmp_path):
    bogus = {"Name": "<script>", "Title": "x"}
    fake = FakeHIBP(breaches={"ceo@example.com": [_breach(), _breach("Canva", ("Email addresses",)), bogus]})
    sleeps: list[float] = []
    component = _component(_emails_config(tmp_path), fake, environ={"HIBP_API_KEY": KEY},
                           auto_yes=True, sleeps=sleeps)
    findings = component.run([])

    assert len(fake.calls) == 2
    url, headers = fake.calls[0]
    assert url == HIBP_URL + "ceo%40example.com?truncateResponse=false"
    assert headers == {"hibp-api-key": KEY}
    assert sleeps == [6.0]  # 10 requests a minute
    hits = _by_title(findings, EMAIL_PREFIX)
    assert [f.title for f in hits] == [f"{EMAIL_PREFIX}ceo"]
    hit = hits[0]
    assert hit.confidence == "lead"
    assert hit.severity == ("medium" if hit.evidence["passwords_exposed"] else "low")
    assert hit.taxonomy == ["OWASP-A07"]
    assert hit.target == "example.com"
    assert hit.evidence["breach_count"] == 2
    assert hit.evidence["passwords_exposed"] is True
    assert [b["name"] for b in hit.evidence["breaches"]] == ["Adobe", "Canva"]
    assert "description" not in hit.evidence["breaches"][0]
    summary = [f for f in findings if f.summary][0]
    assert summary.title == "Email breach lookup completed: 1 of 2 address(es) found in known breaches"
    assert summary.evidence["not_found"] == ["help"]

    component.evidence.write_report()
    assert KEY not in report_file(tmp_path / "evidence").read_text()
    assert KEY not in (tmp_path / "evidence" / "audit.log").read_text()


def test_unverified_breaches_can_be_left_out(tmp_path):
    fake = FakeHIBP()
    _component(_emails_config(tmp_path, include_unverified=False), fake,
               environ={"HIBP_API_KEY": KEY}, auto_yes=True).run([])
    assert fake.calls[0][0].endswith("?truncateResponse=false&IncludeUnverified=false")


def test_rate_limit_waits_once_then_continues(tmp_path):
    fake = FakeHIBP(statuses=[429], retry_after="3", breaches={"ceo@example.com": [_breach()]})
    sleeps: list[float] = []
    findings = _component(_emails_config(tmp_path), fake, environ={"HIBP_API_KEY": KEY},
                          auto_yes=True, sleeps=sleeps).run([])
    assert len(fake.calls) == 3
    assert 3 in sleeps
    assert _by_title(findings, EMAIL_PREFIX)


def test_repeated_rate_limit_stops_the_lookup(tmp_path):
    fake = FakeHIBP(statuses=[429, 429], retry_after="3")
    component = _component(_emails_config(tmp_path), fake, environ={"HIBP_API_KEY": KEY}, auto_yes=True)
    findings = component.run([])
    assert len(fake.calls) == 2
    summary = findings[0]
    assert summary.title.startswith("Email breach lookup failed: Have I Been Pwned rate limit reached")
    assert summary.evidence["not_checked"] == ["ceo", "help"]


def test_rejected_key_stops_every_lookup(tmp_path):
    fake = FakeHIBP(statuses=[401])
    findings = _component(_emails_config(tmp_path), fake, environ={"HIBP_API_KEY": KEY}, auto_yes=True).run([])
    assert len(fake.calls) == 1
    assert "rejected the API key in $HIBP_API_KEY" in findings[0].title


def test_clean_breach_keeps_only_safe_fields():
    assert clean_breach("x") is None
    assert clean_breach({"Name": "<img src=x>"}) is None
    out = clean_breach({**_breach(), "BreachDate": "yesterday", "PwnCount": True})
    assert out["breach_date"] is None and out["pwn_count"] is None
    assert set(out) <= {"name", "title", "domain", "breach_date", "added_date", "pwn_count", "data_classes",
                        "verified", "fabricated", "spam_list", "malware", "stealer_log"}


def test_http_fetch_refuses_other_urls():
    with pytest.raises(ValueError, match="not a fixed"):
        _http_fetch("https://evil.example/range/ABCDE", {}, 5)
    with pytest.raises(ValueError, match="not a fixed"):
        _http_fetch("http://api.pwnedpasswords.com/range/ABCDE", {}, 5)


# --- Preflight and the whole agent ----------------------------------------------------


def test_preflight_warns_what_each_service_sees(tmp_path, monkeypatch):
    cfg = _emails_config(tmp_path)
    cfg.leaked_credentials.sources.append("pwned_passwords")
    cfg.leaked_credentials.passwords = [LeakPassword("svc", "SA_PW_SVC")]
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.delenv("SA_PW_SVC", raising=False)
    agent = Agent(cfg, resolver=fake_resolver({"staging.example.com": ["10.0.5.10"]}))
    problems, warnings = agent.preflight()
    assert any("needs an API key in $HIBP_API_KEY" in p for p in problems)
    text = "\n".join(warnings)
    assert "first 5 characters of the SHA-1 hash of 1 password(s)" in text
    assert "will be sent 2 email address(es) in full (ceo, help)" in text
    assert "TICKET-1 clause 4" in text
    assert "$SA_PW_SVC" in text
    assert "ceo@example.com" not in text  # names, not addresses

    monkeypatch.setenv("HIBP_API_KEY", KEY)
    problems, _ = agent.preflight()
    assert problems == []


def test_leaked_credentials_alone_run_in_the_surface_phase(tmp_path):
    cfg = _passwords_config(tmp_path)
    findings = _component(cfg, FakeHIBP(), environ={"SA_PW_SVC": OTHER, "SA_PW_OPS": OTHER}).run([])
    assert all(f.phase == "surface" for f in findings)
    assert findings[0].title == "Leaked-password check completed: 0 of 2 password(s) found in known breaches"


# --- Real services (opt-in) -------------------------------------------------------------

#: HIBP's public test key; it works only for addresses on hibp-integration-tests.com.
HIBP_TEST_KEY = "0" * 32
HIBP_TEST_DOMAIN = "hibp-integration-tests.com"


@pytest.mark.skipif(not os.environ.get("SA_REAL_HIBP"),
                    reason="set SA_REAL_HIBP=1 to call the real Pwned Passwords and HIBP APIs")
def test_real_hibp_services_end_to_end(tmp_path):
    """Calls api.pwnedpasswords.com and haveibeenpwned.com for real (no fake fetch).

    Uses HIBP's documented test key and test accounts, so no subscription is
    needed: multiple-breaches@ has three breaches, not-active-breach@ has none.
    """
    cfg = make_config(tmp_path)
    cfg.scope.domains.append(HIBP_TEST_DOMAIN)
    cfg.leaked_credentials = LeakedCredentials(
        enabled=True, sources=["pwned_passwords", "hibp_breaches"],
        passwords=[LeakPassword("common", "SA_REAL_PW_COMMON"), LeakPassword("random", "SA_REAL_PW_RANDOM")],
        emails=[LeakEmail("multiple", f"multiple-breaches@{HIBP_TEST_DOMAIN}"),
                LeakEmail("none", f"not-active-breach@{HIBP_TEST_DOMAIN}")],
        email_lookup_authorization="HIBP integration-test accounts")
    assert cfg.validate() == []
    environ = {"SA_REAL_PW_COMMON": "password", "SA_REAL_PW_RANDOM": secrets.token_urlsafe(32),
               "HIBP_API_KEY": HIBP_TEST_KEY}
    component = SurfaceComponent(*make_deps(cfg, auto_yes=True), environ=environ)
    findings = component.run([])

    by_title = {f.title: f for f in findings}
    assert by_title["Leaked-password check completed: 1 of 2 password(s) found in known breaches"]
    leaked = by_title[f"{PASSWORD_PREFIX}common"]
    assert leaked.evidence["times_seen"] > 1000
    assert f"{PASSWORD_PREFIX}random" not in by_title
    summary = by_title["Email breach lookup completed: 1 of 2 address(es) found in known breaches"]
    assert summary.evidence["not_found"] == ["none"]
    hit = by_title[f"{EMAIL_PREFIX}multiple"]
    assert hit.evidence["breach_count"] >= 2
    assert all(b["name"] and b["breach_date"] for b in hit.evidence["breaches"])
