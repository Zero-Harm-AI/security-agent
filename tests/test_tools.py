"""Startup preflight of the external tools the phases shell out to."""

import shutil

from tests._helpers import fake_resolver, make_config
from zero_harm_ai_probe import agent as agent_mod
from zero_harm_ai_probe.agent import PHASES, Agent, main
from zero_harm_ai_probe.components import (
    DiscoveryComponent,
    InfrastructureComponent,
    VulnScanComponent,
    WebAppComponent,
)
from zero_harm_ai_probe.tools import check_tools, format_tool_table, tool_problems


def _which(found: dict[str, str]):
    return lambda name: found.get(name)


#: The phases whose tools are needed by every engagement. The webapp phase's
#: tools depend on webapp, ai_surfaces and apis (see tests/test_webapp_ai.py,
#: tests/test_webapp_zap.py and tests/test_api_security.py).
CORE = (DiscoveryComponent, InfrastructureComponent)


def test_phases_declare_their_tools():
    assert DiscoveryComponent.required_tools == ("nmap",)
    assert InfrastructureComponent.required_tools == ("nmap",)
    assert WebAppComponent.required_tools == ("zap.sh", "garak", "promptfoo", "mcp-scanner", "schemathesis")
    assert VulnScanComponent.required_tools == ("nuclei",)
    declared = {tool for phase in PHASES for tool in phase.required_tools}
    assert declared == {"nmap", "nuclei", "zap.sh", "garak", "promptfoo", "mcp-scanner", "schemathesis"}


def test_check_groups_phases_per_tool():
    statuses = check_tools(CORE, which=_which({"nmap": "/usr/bin/nmap"}))
    assert len(statuses) == 1
    nmap = statuses[0]
    assert nmap.found and nmap.path == "/usr/bin/nmap"
    assert nmap.needed_by == ("discovery", "infrastructure")
    assert not nmap.required


def test_missing_tool_warns_by_default():
    statuses = check_tools(CORE, which=_which({}))
    problems, warnings = tool_problems(statuses)
    assert problems == []
    assert len(warnings) == 1 and "nmap" in warnings[0] and "inconclusive" in warnings[0]


def test_strict_makes_missing_tool_blocking():
    problems, warnings = tool_problems(check_tools(CORE, strict=True, which=_which({})))
    assert warnings == []
    assert len(problems) == 1 and "Required tool 'nmap'" in problems[0]


def test_config_required_tools_block_and_can_add_tools():
    statuses = check_tools(CORE, required=["nmap", "garak"], which=_which({"nmap": "/x/nmap"}))
    by_name = {s.name: s for s in statuses}
    assert by_name["nmap"].required and by_name["nmap"].found
    assert by_name["garak"].required and not by_name["garak"].found
    assert by_name["garak"].needed_by == ()
    problems, _ = tool_problems(statuses)
    assert problems == ["Required tool 'garak' not found on PATH (needed by: engagement config)."]


def test_table_lists_found_and_missing():
    table = format_tool_table(check_tools(CORE, required=["garak"], which=_which({"nmap": "/x/nmap"})))
    assert "found" in table and "MISSING" in table and "/x/nmap" in table
    assert format_tool_table([]).startswith("External tools: none")


def test_agent_preflight_includes_tool_check(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    a = Agent(make_config(tmp_path), resolver=fake_resolver())
    problems, warnings = a.preflight()
    assert problems == [] and any("nmap" in w for w in warnings)
    assert [s.name for s in a.tool_statuses] == ["nmap"]
    assert "MISSING" in (tmp_path / "evidence" / "audit.log").read_text()

    problems, _ = a.preflight(strict=True)
    assert any("Required tool 'nmap'" in p for p in problems)


def test_agent_preflight_honors_config_required_tools(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    cfg = make_config(tmp_path)
    cfg.required_tools = ["nmap"]
    problems, _ = Agent(cfg, resolver=fake_resolver()).preflight()
    assert any("Required tool 'nmap'" in p for p in problems)


# --- CLI ---------------------------------------------------------------------

VALID_YAML = """\
engagement: {name: cli, authorized_by: Owner, authorization_ref: T-1}
scope: {domains: [staging.example.com]}
reporting: {evidence_dir: "%s", allow_unscanned_report: true}
"""


def test_cli_check_without_config_warns_and_exits_zero(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert main(["--check", "--config", str(tmp_path / "nope.yaml")]) == 0
    out, err = capsys.readouterr()
    assert "MISSING" in out and "Warning:" in err
    assert not (tmp_path / "evidence").exists()


def test_cli_check_strict_exits_nonzero(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert main(["--check", "--strict", "--config", str(tmp_path / "nope.yaml")]) == 1
    err = capsys.readouterr().err
    # With no config, every phase's tools are listed, including the webapp ones.
    assert "Required tool 'nmap'" in err and "Required tool 'garak'" in err


def test_cli_check_with_config_lists_only_the_tools_it_uses(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(shutil, "which", lambda name: "/x/nmap" if name == "nmap" else None)
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "ev"))
    assert main(["--check", "--strict", "--config", str(path)]) == 0
    assert "garak" not in capsys.readouterr().out

    path.write_text(VALID_YAML % (tmp_path / "ev") + (
        "ai_surfaces:\n"
        "  mcp_servers: [{name: lab, url: 'http://staging.example.com:9001/sse', transport: sse}]\n"
    ))
    assert main(["--check", "--strict", "--config", str(path)]) == 1
    out, err = capsys.readouterr()
    assert "mcp-scanner" in out and "garak" not in out
    assert "Required tool 'mcp-scanner'" in err


def test_cli_check_all_found(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(shutil, "which", lambda name: f"/opt/bin/{name}")
    assert main(["--check", "--strict", "--config", str(tmp_path / "nope.yaml")]) == 0
    assert "/opt/bin/nmap" in capsys.readouterr().out


def test_cli_check_reads_required_tools_from_config(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "ev") + "required_tools: [nmap]\n")
    assert main(["--check", "--config", str(path)]) == 1


def test_cli_strict_refuses_full_run(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setattr(
        agent_mod.ScopeGuard, "resolution_problems", lambda self, resolver: ([], [])
    )
    path = tmp_path / "e.yaml"
    path.write_text(VALID_YAML % (tmp_path / "ev"))
    assert main(["--config", str(path), "--dry-run"]) == 0
    assert "MISSING" in capsys.readouterr().out
    assert main(["--config", str(path), "--dry-run", "--strict"]) == 1
    assert "Refusing to run" in capsys.readouterr().err
