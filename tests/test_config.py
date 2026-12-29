"""Config loading is strict; validation blocks unsafe or malformed engagements."""

import textwrap

import pytest

from zero_harm_ai_probe.config import ConfigError, EngagementConfig, Permissions, Scope


def _cfg(**overrides):
    base = dict(
        name="t",
        authorized_by="",
        authorization_ref="",
        scope=Scope(),
        permissions=Permissions(),
    )
    base.update(overrides)
    return EngagementConfig(**base)


def _valid(**scope):
    return _cfg(
        authorized_by="Owner",
        authorization_ref="TICKET-1",
        scope=Scope(**{"domains": ["staging.example.com"], **scope}),
    )


def _load(tmp_path, body: str) -> EngagementConfig:
    path = tmp_path / "engagement.yaml"
    path.write_text(textwrap.dedent(body))
    return EngagementConfig.load(path)


def test_empty_scope_is_blocked():
    problems = _cfg().validate()
    assert any("Scope is empty" in p for p in problems)


def test_missing_authorization_is_blocked():
    problems = _cfg().validate()
    assert any("authorization" in p.lower() for p in problems)


def test_valid_config_has_no_problems():
    assert _valid().validate() == []


@pytest.mark.parametrize("field,value", [
    ("domains", ["-iL/etc/hosts"]),
    ("domains", ["bad host.example.com"]),
    ("ip_ranges", ["10.0.5.0/33"]),
    ("excluded", ["not a target!"]),
    ("time_windows", ["2026-11-03T00:00/2026-11-01T00:00"]),
    ("time_windows", ["tomorrow"]),
    ("rate_limit_rps", 0),
])
def test_malformed_scope_entries_are_blocked(field, value):
    assert _valid(**{field: value}).validate()


def test_example_config_loads(tmp_path):
    from pathlib import Path
    example = Path(__file__).resolve().parents[1] / "config" / "engagement.example.yaml"
    cfg = EngagementConfig.load(example)
    assert cfg.permissions.active_scanning is False


def test_lab_config_is_valid_and_loopback_only():
    """config/engagement.lab.yaml (docs/LAB-SETUP.md) must stay runnable and loopback-only."""
    import ipaddress
    from pathlib import Path

    from zero_harm_ai_probe.components.webapp import surface_scope_problems
    from zero_harm_ai_probe.config import endpoint_host
    from zero_harm_ai_probe.scope import ScopeGuard

    lab = Path(__file__).resolve().parents[1] / "config" / "engagement.lab.yaml"
    cfg = EngagementConfig.load(lab)
    assert cfg.validate() == []
    assert cfg.scope.domains == []
    assert all(ipaddress.ip_network(r).is_loopback for r in cfg.scope.ip_ranges)

    def no_dns(host):
        raise AssertionError(f"the lab config must not need DNS ({host})")

    assert surface_scope_problems(cfg, ScopeGuard(cfg.scope, resolver=no_dns)) == []
    urls = [*cfg.webapp.start_urls, *(e.url for e in cfg.ai_surfaces.llm_endpoints),
            *(s.url for s in cfg.ai_surfaces.mcp_servers), *(a.base_url for a in cfg.apis)]
    assert urls and all(ipaddress.ip_address(endpoint_host(u)).is_loopback for u in urls)
    # Nothing pre-approved: every scan, crawl and probe asks first.
    assert cfg.require_human_approval is True
    assert not any(vars(cfg.permissions).values())
    assert all(s.analyzers == ["yara"] for s in cfg.ai_surfaces.mcp_servers)
    # Active checks stay read-only by method; state-changing ones still ask (high impact).
    assert cfg.webapp.active_scan.methods == ["GET"]
    for api in cfg.apis:
        assert api.schemathesis.methods == ["GET"] and api.zap_api_scan.methods == ["GET"]
        assert all(i.password_env and not i.token_env for i in api.identities)  # nothing secret in the file
    # The CVE scan stays critical/high; the few add-on templates of the CMS scan also run medium
    # and low (GET-only path disclosures), and intrusive ones stay excluded.
    assert cfg.vuln_scan.severities == ["critical", "high"]
    assert cfg.vuln_scan.cms_severities == ["critical", "high", "medium", "low"]
    assert "intrusive" in cfg.vuln_scan.exclude_tags and cfg.vuln_scan.methods == ["GET", "HEAD"]


def test_lab_unattended_config_matches_lab_and_pre_approves_without_a_terminal():
    """config/engagement.lab.unattended.yaml is the lab config, runnable with nobody at the terminal."""
    from pathlib import Path

    from zero_harm_ai_probe.approval import HUMAN_ONLY_STEPS, ActionRequest, ApprovalGate
    from zero_harm_ai_probe.scope import ScopeGuard

    config_dir = Path(__file__).resolve().parents[1] / "config"
    lab = EngagementConfig.load(config_dir / "engagement.lab.yaml")
    cfg = EngagementConfig.load(config_dir / "engagement.lab.unattended.yaml")
    assert cfg.validate() == []
    # Same lab: scope, targets and checks are unchanged; only the approval settings differ.
    assert cfg.scope == lab.scope
    assert (cfg.webapp, cfg.apis, cfg.ai_surfaces, cfg.vuln_scan, cfg.leaked_credentials) == (
        lab.webapp, lab.apis, lab.ai_surfaces, lab.vuln_scan, lab.leaked_credentials)
    assert cfg.reporting["evidence_dir"] != lab.reporting["evidence_dir"]
    assert cfg.require_human_approval is False
    assert vars(cfg.permissions) == {**vars(lab.permissions), "active_scanning": True}
    assert not set(cfg.unattended_approvals) & set(HUMAN_ONLY_STEPS)
    # garak/promptfoo stay ordinary steps: no lab endpoint can take actions.
    assert not any(e.can_take_actions for e in cfg.ai_surfaces.llm_endpoints)

    def no_terminal(banner):
        return None

    scope = ScopeGuard(cfg.scope, resolver=lambda host: ["127.0.0.1"])
    gate = ApprovalGate(cfg.require_human_approval, prompt=no_terminal,
                        unattended=cfg.unattended_approvals, scope=scope)
    for step in cfg.unattended_approvals:
        assert gate.request(ActionRequest("webapp", "127.0.0.1", step, high_impact=True,
                                          permitted=True, step=step))
    assert gate.request(ActionRequest("discovery", "127.0.0.1", "nmap -sV", permitted=True))


def test_load_valid_yaml(tmp_path):
    cfg = _load(tmp_path, """
        engagement: {name: x, authorized_by: Owner, authorization_ref: T-1}
        scope: {domains: [staging.example.com], ip_ranges: [10.0.5.0/24]}
        permissions: {active_scanning: true}
        reporting: {evidence_dir: ev}
        require_human_approval: false
    """)
    assert cfg.permissions.active_scanning is True
    assert cfg.require_human_approval is False
    assert cfg.validate() == []


def test_unknown_key_is_rejected(tmp_path):
    with pytest.raises(ConfigError, match="domain"):
        _load(tmp_path, "scope: {domain: [staging.example.com]}\n")


def test_unknown_top_level_key_is_rejected(tmp_path):
    with pytest.raises(ConfigError):
        _load(tmp_path, "permisions: {active_scanning: false}\n")


@pytest.mark.parametrize("value", ['"no"', '"false"', "1", "yes please"])
def test_permission_must_be_a_real_bool(tmp_path, value):
    with pytest.raises(ConfigError, match="active_scanning"):
        _load(tmp_path, f"permissions: {{active_scanning: {value}}}\n")


def test_require_human_approval_must_be_a_bool(tmp_path):
    with pytest.raises(ConfigError):
        _load(tmp_path, 'require_human_approval: "false"\n')


def test_scope_lists_must_be_lists_of_strings(tmp_path):
    with pytest.raises(ConfigError):
        _load(tmp_path, "scope: {domains: staging.example.com}\n")


def test_invalid_yaml_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError):
        _load(tmp_path, "scope: [unclosed\n")


def test_required_tools_loads(tmp_path):
    cfg = _load(tmp_path, "required_tools: [nmap]\n")
    assert cfg.required_tools == ["nmap"]
    assert _load(tmp_path, "scope: {}\n").required_tools == []


def test_required_tools_must_be_a_list_of_strings(tmp_path):
    with pytest.raises(ConfigError, match="required_tools"):
        _load(tmp_path, "required_tools: nmap\n")


def test_required_tools_rejects_blank_entries():
    cfg = _valid()
    cfg.required_tools = [" "]
    assert any("required_tools" in p for p in cfg.validate())
