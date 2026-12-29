"""unattended_approvals: which high-impact steps may run with no human prompt."""

from __future__ import annotations

import logging

import pytest

from tests._helpers import fake_resolver, make_config, no_human, report_file
from zero_harm_ai_probe.agent import Agent
from zero_harm_ai_probe.approval import HUMAN_ONLY_STEPS, UNATTENDED_STEPS, ActionRequest, ApprovalGate
from zero_harm_ai_probe.config import ConfigError, EngagementConfig


class FakeScope:
    def __init__(self, in_scope=("staging.example.com",), in_window=True):
        self.allowed = set(in_scope)
        self.window = in_window

    def is_in_scope(self, target):
        return target in self.allowed

    def in_time_window(self, now=None):
        return self.window


def _req(step="zap_active_scan", **kw):
    kw.setdefault("permitted", True)
    return ActionRequest("webapp", "staging.example.com", "attack", high_impact=True, step=step, **kw)


def _gate(steps=("zap_active_scan",), scope=None, **kw):
    used = []
    kw.setdefault("prompt", no_human)
    gate = ApprovalGate(False, unattended=steps,
                        scope=FakeScope() if scope is None else scope, record=used.append, **kw)
    return gate, used


def test_listed_step_runs_without_a_human_and_is_recorded():
    gate, used = _gate()
    assert gate.request(_req()) is True
    assert [u["step"] for u in used] == ["zap_active_scan"]
    assert used[0]["target"] == "staging.example.com"


def test_empty_list_keeps_todays_behaviour():
    gate, used = _gate(steps=())
    assert gate.request(_req()) is False
    gate, _ = _gate(steps=(), auto_yes=True)
    assert gate.request(_req()) is False  # --auto-approve still never covers high impact
    assert used == []


def test_unlisted_step_still_needs_a_human():
    gate, used = _gate()
    assert gate.request(_req(step="api_lockout_probe")) is False
    assert used == []


def test_high_impact_request_without_a_step_id_is_never_pre_approved():
    gate, _ = _gate()
    assert gate.request(_req(step="")) is False


def test_needs_standing_permission():
    gate, used = _gate()
    assert gate.request(_req(permitted=False)) is False
    assert used == []


def test_every_target_must_be_in_scope():
    gate, _ = _gate()
    assert gate.request(_req(targets=("staging.example.com", "other.example.net"))) is False
    assert gate.request(_req(targets=("staging.example.com",))) is True


def test_outside_the_time_window_falls_back_to_a_human(caplog):
    logger = logging.getLogger("unattended-test")
    gate, used = _gate(scope=FakeScope(in_window=False), logger=logger)
    with caplog.at_level(logging.INFO, logger="unattended-test"):
        assert gate.request(_req()) is False
    assert "outside every authorized time window" in caplog.text
    assert used == []
    # A human can still say yes.
    gate, used = _gate(scope=FakeScope(in_window=False), prompt=lambda _b: "y")
    assert gate.request(_req()) is True and used == []


def test_no_scope_guard_means_no_pre_approval():
    gate = ApprovalGate(False, prompt=no_human, unattended=["zap_active_scan"])
    assert gate.request(_req()) is False


def test_human_only_step_is_ignored_by_the_gate_even_if_passed_in():
    gate, used = _gate(steps=("garak_actions",))
    assert gate.request(_req(step="garak_actions")) is False
    assert used == []


def test_step_ids_do_not_overlap():
    assert not set(UNATTENDED_STEPS) & set(HUMAN_ONLY_STEPS)


# --- Config ---------------------------------------------------------------------------------


def _cfg(tmp_path, steps, **kw):
    kw.setdefault("active_scanning", True)
    kw.setdefault("require_approval", False)
    cfg = make_config(tmp_path, **kw)
    cfg.unattended_approvals = list(steps)
    return cfg


def test_valid_list_passes(tmp_path):
    assert _cfg(tmp_path, ["zap_active_scan", "api_mass_assignment"]).validate() == []


def test_unknown_step_fails_validation(tmp_path):
    problems = _cfg(tmp_path, ["zap_active"]).validate()
    assert len(problems) == 1 and "unknown step 'zap_active'" in problems[0]
    assert "zap_active_scan" in problems[0]  # the message lists the known IDs


@pytest.mark.parametrize("step", sorted(HUMAN_ONLY_STEPS))
def test_llm_endpoints_that_take_actions_cannot_be_pre_approved(tmp_path, step):
    problems = _cfg(tmp_path, [step]).validate()
    assert len(problems) == 1 and "cannot be pre-approved" in problems[0]


def test_needs_active_scanning_and_no_require_human_approval(tmp_path):
    problems = _cfg(tmp_path, ["zap_active_scan"], active_scanning=False, require_approval=True).validate()
    assert any("permissions.active_scanning" in p for p in problems)
    assert any("require_human_approval: false" in p for p in problems)


def test_duplicates_fail_validation(tmp_path):
    assert any("more than once" in p for p in _cfg(tmp_path, ["zap_api_scan", "zap_api_scan"]).validate())


def test_loaded_from_yaml(tmp_path):
    path = tmp_path / "e.yaml"
    path.write_text(
        "engagement: {name: t, authorized_by: o, authorization_ref: r}\n"
        "scope: {domains: [staging.example.com]}\n"
        "permissions: {active_scanning: true}\n"
        "require_human_approval: false\n"
        "unattended_approvals: [zap_active_scan, zap_api_scan]\n"
    )
    assert EngagementConfig.load(path).unattended_approvals == ["zap_active_scan", "zap_api_scan"]
    path.write_text(path.read_text().replace("[zap_active_scan, zap_api_scan]", "zap_active_scan"))
    with pytest.raises(ConfigError, match="unattended_approvals must be a list"):
        EngagementConfig.load(path)


def test_agent_refuses_to_run_with_an_unknown_step(tmp_path):
    agent = Agent(_cfg(tmp_path, ["nope"]), resolver=fake_resolver())
    problems, _ = agent.preflight()
    assert any("unknown step 'nope'" in p for p in problems)


def test_agent_wires_the_list_and_report_shows_it(tmp_path, monkeypatch):
    import json

    monkeypatch.setattr("sys.stdin", None)
    cfg = _cfg(tmp_path, ["zap_active_scan"])
    agent = Agent(cfg, resolver=fake_resolver())
    assert agent.approval.request(ActionRequest(
        "webapp", "staging.example.com", "attack", high_impact=True, permitted=True, step="zap_active_scan")) is True
    agent.reporting.run([])
    report = json.loads(report_file(tmp_path / "evidence").read_text())
    assert report["unattended_approvals"]["allowed"] == ["zap_active_scan"]
    assert [u["step"] for u in report["unattended_approvals"]["used"]] == ["zap_active_scan"]
