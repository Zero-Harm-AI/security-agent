"""Attack-surface discovery (surface phase): subdomain suggestions from CT logs."""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import replace

import pytest

from zero_harm_ai_probe.agent import PHASES, Agent
from zero_harm_ai_probe.components.base import PhaseSkipped
from zero_harm_ai_probe.components.surface import (
    CERTSPOTTER_URL,
    SUGGESTION_PREFIX,
    FetchResult,
    SurfaceComponent,
    _http_fetch,
    clean_name,
)
from zero_harm_ai_probe.config import ConfigError, EngagementConfig, SurfaceDiscovery
from zero_harm_ai_probe.scope import ScopeError

from ._helpers import fake_resolver, make_config, make_deps, report_file


def _config(tmp_path, *, excluded=None, **sd):
    cfg = make_config(tmp_path, excluded=excluded)
    cfg.surface_discovery = SurfaceDiscovery(
        enabled=True, roots=["example.com"], sources=["certspotter"], **sd
    )
    return cfg


def _issuance(i, *names, not_after="2027-01-01T00:00:00Z"):
    return {"id": str(i), "dns_names": list(names), "not_after": not_after}


class FakeCT:
    """Cert Spotter stand-in: serves pages of issuances in order, records each request."""

    def __init__(self, *pages, status=200, retry_after=None):
        self.pages = list(pages)
        self.status = status
        self.retry_after = retry_after
        self.calls: list[tuple[str, dict[str, str]]] = []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, dict(headers)))
        if isinstance(self.status, list):
            status = self.status.pop(0)
        else:
            status = self.status
        if status != 200:
            return FetchResult(status, json.dumps({"code": "rate_limited"}).encode() if status == 429 else b"",
                               self.retry_after)
        body = self.pages.pop(0) if self.pages else []
        return FetchResult(200, json.dumps(body).encode())


def _component(cfg, fetch, *, environ=None):
    return SurfaceComponent(*make_deps(cfg), fetch=fetch, sleep=lambda _s: None, environ=environ or {})


def _titles(findings):
    return [f.title for f in findings]


# --- Config -----------------------------------------------------------------------


def test_disabled_phase_is_skipped(tmp_path):
    with pytest.raises(PhaseSkipped):
        _component(make_config(tmp_path), FakeCT()).run([])


def test_surface_is_the_first_phase():
    assert PHASES[0] is SurfaceComponent


@pytest.mark.parametrize(("change", "message"), [
    ({"roots": []}, "roots must list"),
    ({"sources": []}, "sources must list"),
    ({"sources": ["crtsh"]}, "is not one of"),
    ({"roots": ["other.org"]}, "not a scope domain or a parent"),
    ({"roots": ["com"]}, "top-level domain"),
    ({"roots": ["10.0.5.1"]}, "not a valid hostname"),
    ({"roots": ["example.com", "Example.com."]}, "listed more than once"),
    ({"max_pages": 0}, "max_pages"),
    ({"request_interval_seconds": 0}, "request_interval_seconds"),
    ({"certspotter_api_key_env": "BAD NAME"}, "environment variable name"),
])
def test_validation_refuses_bad_settings(tmp_path, change, message):
    cfg = _config(tmp_path)
    cfg.surface_discovery = replace(cfg.surface_discovery, **change)
    assert any(message in p for p in cfg.validate()), cfg.validate()


def test_root_may_be_the_scope_domain_or_its_parent(tmp_path):
    for root in ("example.com", "staging.example.com"):
        cfg = _config(tmp_path)
        cfg.surface_discovery.roots = [root]
        assert cfg.validate() == []


def test_excluded_root_is_refused(tmp_path):
    cfg = _config(tmp_path, excluded=["example.com"])
    assert any("excluded" in p for p in cfg.validate())


def test_config_file_section_loads_strictly(tmp_path):
    path = tmp_path / "e.yaml"
    path.write_text(
        "engagement: {name: t, authorized_by: O, authorization_ref: T-1}\n"
        "scope: {domains: [staging.example.com]}\n"
        "surface_discovery: {enabled: true, roots: [example.com], sources: [certspotter]}\n"
    )
    cfg = EngagementConfig.load(path)
    assert cfg.surface_discovery.enabled and cfg.surface_discovery.sources == ["certspotter"]
    path.write_text(path.read_text().replace("sources:", "source:"))
    with pytest.raises(ConfigError, match="Unknown key"):
        EngagementConfig.load(path)


def test_preflight_names_what_the_third_party_sees(tmp_path):
    agent = Agent(_config(tmp_path), resolver=fake_resolver({"staging.example.com": ["10.0.5.10"]}))
    problems, warnings = agent.preflight()
    assert problems == []
    assert any("api.certspotter.com" in w and "example.com" in w for w in warnings)


# --- Names ------------------------------------------------------------------------


@pytest.mark.parametrize(("raw", "expected"), [
    ("Dev.Example.com.", "dev.example.com"),
    ("*.shop.example.com", "shop.example.com"),
    ("example.com", "example.com"),
    ("evil-example.com", None),
    ("dev.example.com.evil.net", None),
    ("admin@example.com", None),
    ("a b.example.com", None),
    ("*.*.example.com", None),
    ("x" * 64 + ".example.com", None),
    (42, None),
])
def test_clean_name_keeps_only_hostnames_under_the_root(raw, expected):
    assert clean_name(raw, "example.com") == expected


# --- Run --------------------------------------------------------------------------


def test_suggests_out_of_scope_names_and_never_contacts_the_target(tmp_path):
    cfg = _config(tmp_path, excluded=["legacy.example.com"])
    fetch = FakeCT([
        _issuance(1, "staging.example.com", "*.dev.example.com"),
        _issuance(2, "dev.example.com", "old.legacy.example.com", "mail@example.com",
                  not_after="2027-06-01T00:00:00Z"),
        _issuance(3, "unrelated.org"),
    ])
    findings = _component(cfg, fetch).run([])

    # Only Cert Spotter was asked, about the root only.
    assert len(fetch.calls) == 2  # Page 1, then the empty page that ends paging.
    for url, _headers in fetch.calls:
        assert url.startswith(CERTSPOTTER_URL + "?")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        assert query["domain"] == ["example.com"]
        assert "staging" not in url

    summary, *suggestions = findings
    assert summary.summary and summary.target == "example.com"
    assert summary.title == "Subdomain discovery completed for example.com: 1 suggested host(s) not in scope"
    assert summary.evidence["already_in_scope"] == ["staging.example.com"]
    assert summary.evidence["excluded_not_suggested"] == 1
    assert summary.evidence["add_to_scope"] == "    - dev.example.com\n"
    assert _titles(suggestions) == [f"{SUGGESTION_PREFIX}dev.example.com (not scanned)"]
    (s,) = suggestions
    assert s.confidence == "inconclusive" and "port" not in s.evidence
    assert s.evidence["certificates"] == 2
    assert s.evidence["latest_not_after"] == "2027-06-01T00:00:00Z"
    # Nothing was added to scope.
    assert not make_deps(cfg)[0].is_in_scope("dev.example.com")


def test_pages_with_the_last_id_and_waits_between_queries(tmp_path):
    cfg = _config(tmp_path)
    fetch = FakeCT([_issuance(7, "a.example.com")], [_issuance(9, "b.example.com")])
    slept: list[float] = []
    comp = SurfaceComponent(*make_deps(cfg), fetch=fetch, sleep=slept.append, environ={})
    findings = comp.run([])
    assert "after" not in fetch.calls[0][0]
    assert "after=7" in fetch.calls[1][0] and "after=9" in fetch.calls[2][0]
    assert slept == [2, 2]
    assert len(findings) == 3


def test_max_pages_makes_the_run_partial_and_marks_it_incomplete(tmp_path):
    cfg = _config(tmp_path, max_pages=1)
    comp = _component(cfg, FakeCT([_issuance(1, "a.example.com")], [_issuance(2, "b.example.com")]))
    summary = comp.run([])[0]
    assert summary.title.endswith("(partial)")
    (entry,) = comp.evidence.incomplete_checks
    assert entry["target"] == "example.com" and "max_pages" in entry["reason"]


def test_max_names_caps_untrusted_data(tmp_path):
    cfg = _config(tmp_path, max_names=2)
    names = [f"h{i}.example.com" for i in range(10)]
    findings = _component(cfg, FakeCT([_issuance(1, *names)])).run([])
    assert len(findings) == 3 and findings[0].title.endswith("(partial)")


def test_api_key_goes_in_a_header_and_nowhere_else(tmp_path):
    cfg = _config(tmp_path)
    fetch = FakeCT([_issuance(1, "a.example.com")])
    comp = _component(cfg, fetch, environ={"CERTSPOTTER_API_KEY": "k-secret-123"})
    findings = comp.run([])
    assert fetch.calls[0][1]["Authorization"] == "Bearer k-secret-123"
    assert all("k-secret-123" not in url for url, _ in fetch.calls)
    assert "k-secret-123" not in json.dumps([f.evidence for f in findings])
    comp.evidence.write_report()
    assert "k-secret-123" not in report_file(tmp_path / "evidence").read_text()
    assert "k-secret-123" not in (tmp_path / "evidence" / "audit.log").read_text()


def test_rate_limit_is_reported_and_marks_the_check_incomplete(tmp_path):
    cfg = _config(tmp_path)
    comp = _component(cfg, FakeCT(status=429, retry_after="3600"))
    (summary,) = comp.run([])
    assert summary.title.startswith("Subdomain discovery failed for example.com: Cert Spotter rate limit")
    assert "CERTSPOTTER_API_KEY" in summary.title and "3600" in summary.title
    assert comp.evidence.incomplete_checks[0]["titles"].startswith("Subdomain")


def test_server_error_is_retried_once(tmp_path):
    cfg = _config(tmp_path)
    fetch = FakeCT([_issuance(1, "a.example.com")], status=[502, 200, 200])
    findings = _component(cfg, fetch).run([])
    assert len(fetch.calls) == 3 and len(findings) == 2 and not findings[0].title.endswith("(partial)")


def test_network_error_and_bad_json_fail_closed(tmp_path):
    def boom(url, headers, timeout):
        raise OSError("down")

    (summary,) = _component(_config(tmp_path), boom).run([])
    assert "failed" in summary.title

    def junk(url, headers, timeout):
        return FetchResult(200, b"<html>")

    (summary,) = _component(_config(tmp_path), junk).run([])
    assert "invalid JSON" in summary.title


def test_root_outside_scope_aborts_even_if_validation_is_bypassed(tmp_path):
    cfg = _config(tmp_path)
    cfg.surface_discovery.roots = ["other.org"]
    with pytest.raises(ScopeError):
        _component(cfg, FakeCT()).run([])


def test_http_fetch_refuses_any_other_url():
    with pytest.raises(ValueError):
        _http_fetch("https://example.com/v1/issuances", {}, 5)
    with pytest.raises(ValueError):
        _http_fetch("http://api.certspotter.com/v1/issuances", {}, 5)


def test_subdomain_fingerprints_stay_the_same_across_runs(tmp_path):
    cfg = _config(tmp_path)
    first = _component(cfg, FakeCT([_issuance(1, "a.example.com")]))
    first.run([])
    before = json.loads(first.evidence.write_report().read_text())

    second = _component(cfg, FakeCT([_issuance(1, "a.example.com", "b.example.com")]))
    second.run([])
    after = json.loads(second.evidence.write_report().read_text())

    def prints(report):
        return {r["title"]: r["fingerprint"] for g in report["findings"].values() for r in g
                if r["title"].startswith(SUGGESTION_PREFIX)}

    old, now = prints(before), prints(after)
    a, b = (f"{SUGGESTION_PREFIX}{n}.example.com (not scanned)" for n in "ab")
    assert set(old) == {a} and set(now) == {a, b}
    assert old[a] == now[a]
