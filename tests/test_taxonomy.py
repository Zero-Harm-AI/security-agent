"""AI risk taxonomy labels on findings (roadmap item B1)."""

import json
from dataclasses import asdict

import pytest

from zero_harm_ai_probe import taxonomy
from zero_harm_ai_probe._atlas_data import ATLAS_TACTICS, ATLAS_TECHNIQUES, ATLAS_VERSION
from zero_harm_ai_probe.components.base import Finding
from zero_harm_ai_probe.evidence import EvidenceStore, group_by_taxonomy

# --- Finding.taxonomy ----------------------------------------------------------


def test_finding_without_taxonomy_still_works():
    f = Finding("discovery", "10.0.5.10", "Open port 10.0.5.10:22/tcp")
    assert f.taxonomy == []
    assert asdict(f)["taxonomy"] == []


def test_positional_construction_is_unchanged():
    # Existing call sites pass phase, target, title, confidence, evidence positionally.
    f = Finding("webapp", "t", "x", "confirmed", {"k": "v"})
    assert (f.confidence, f.evidence, f.taxonomy) == ("confirmed", {"k": "v"}, [])


def test_taxonomy_is_normalized_and_deduplicated():
    f = Finding("webapp", "t", "x", taxonomy=[" llm01 ", "OWASP-LLM01", "asi1", "aml.t0051.001", ""])
    assert f.taxonomy == ["OWASP-LLM01", "ASI01", "AML.T0051.001"]


def test_single_string_is_one_id_not_characters():
    assert Finding("webapp", "t", "x", taxonomy="AML.T0051").taxonomy == ["AML.T0051"]


def test_unknown_ids_are_kept_not_rejected():
    f = Finding("webapp", "t", "x", taxonomy=["CWE-79", "AML.T9999", "LLM11"])
    assert f.taxonomy == ["CWE-79", "AML.T9999", "OWASP-LLM11"]


def test_non_string_id_is_a_type_error():
    with pytest.raises(TypeError):
        Finding("webapp", "t", "x", taxonomy=[51])


# --- normalization and lookup ---------------------------------------------------


@pytest.mark.parametrize(("raw", "expected"), [
    ("OWASP-LLM01", "OWASP-LLM01"),
    ("LLM01", "OWASP-LLM01"),
    ("LLM01:2025", "OWASP-LLM01"),
    ("owasp_llm_1", "OWASP-LLM01"),
    ("LLM10", "OWASP-LLM10"),
    ("ASI01", "ASI01"),
    ("ASI-01:2026", "ASI01"),
    ("owasp-asi10", "ASI10"),
    ("AML.T0051", "AML.T0051"),
    ("aml.t0051.000", "AML.T0051.000"),
    ("aml.ta0005", "AML.TA0005"),
    ("  CWE-918 ", "CWE-918"),
    ("AML.T51", "AML.T51"),  # malformed ATLAS ID: kept as given, not rewritten
    ("API1:2023", "OWASP-API01"),
    ("owasp-api-10", "OWASP-API10"),
    ("A05:2025", "OWASP-A05"),
    ("owasp_a1", "OWASP-A01"),
    ("A03:2021", "A03:2021"),  # another edition: a different risk, kept as given
])
def test_normalize_id(raw, expected):
    assert taxonomy.normalize_id(raw) == expected


@pytest.mark.parametrize(("tax_id", "framework", "name"), [
    ("OWASP-LLM01", taxonomy.OWASP_LLM, "Prompt Injection"),
    ("OWASP-LLM06", taxonomy.OWASP_LLM, "Excessive Agency"),
    ("ASI01", taxonomy.OWASP_AGENTIC, "Agent Goal Hijack"),
    ("ASI02", taxonomy.OWASP_AGENTIC, "Tool Misuse and Exploitation"),
    ("AML.T0051", taxonomy.MITRE_ATLAS, "LLM Prompt Injection"),
    ("AML.T0051.001", taxonomy.MITRE_ATLAS, "LLM Prompt Injection: Indirect"),
    ("AML.T0054", taxonomy.MITRE_ATLAS, "LLM Jailbreak"),
    ("AML.TA0002", taxonomy.MITRE_ATLAS, "Reconnaissance"),
    ("AML.T9999", taxonomy.MITRE_ATLAS, None),  # well-formed but not in the vendored table
    ("CWE-79", taxonomy.UNRECOGNIZED, None),
])
def test_framework_and_name(tax_id, framework, name):
    assert taxonomy.framework_of(tax_id) == framework
    assert taxonomy.describe(tax_id) == name


def test_owasp_api_and_web_titles_match_official_lists():
    """Pinned to https://api-security.owasp.org/editions/2023/en/0x11-t10/ and
    https://top10.owasp.org/2025/0x00_2025-Introduction/ (checked 2026-12-14)."""
    assert list(taxonomy.OWASP_API_TOP10.values()) == [
        "Broken Object Level Authorization", "Broken Authentication",
        "Broken Object Property Level Authorization", "Unrestricted Resource Consumption",
        "Broken Function Level Authorization", "Unrestricted Access to Sensitive Business Flows",
        "Server Side Request Forgery", "Security Misconfiguration", "Improper Inventory Management",
        "Unsafe Consumption of APIs",
    ]
    assert list(taxonomy.OWASP_WEB_TOP10.values()) == [
        "Broken Access Control", "Security Misconfiguration", "Software Supply Chain Failures",
        "Cryptographic Failures", "Injection", "Insecure Design", "Authentication Failures",
        "Software or Data Integrity Failures", "Security Logging and Alerting Failures",
        "Mishandling of Exceptional Conditions",
    ]
    assert list(taxonomy.OWASP_API_TOP10) == [f"OWASP-API{n:02d}" for n in range(1, 11)]
    assert taxonomy.framework_of("OWASP-API01") == taxonomy.OWASP_API
    assert taxonomy.framework_of("OWASP-A05") == taxonomy.OWASP_WEB
    assert taxonomy.describe("API3:2023") == "Broken Object Property Level Authorization"


def test_describe_accepts_unnormalized_spelling():
    assert taxonomy.describe("llm01:2025") == "Prompt Injection"


def test_owasp_tables_are_complete():
    assert list(taxonomy.OWASP_LLM_TOP10) == [f"OWASP-LLM{n:02d}" for n in range(1, 11)]
    assert list(taxonomy.OWASP_AGENTIC_TOP10) == [f"ASI{n:02d}" for n in range(1, 11)]



def test_owasp_agentic_titles_match_official_list():
    # Verbatim from https://genai.owasp.org/top-10-for-agentic-applications-2026/
    # (Version 2026, December 2025). Change only after re-checking the source.
    assert taxonomy.OWASP_AGENTIC_TOP10 == {
        "ASI01": "Agent Goal Hijack",
        "ASI02": "Tool Misuse and Exploitation",
        "ASI03": "Identity and Privilege Abuse",
        "ASI04": "Agentic Supply Chain Vulnerabilities",
        "ASI05": "Unexpected Code Execution (RCE)",
        "ASI06": "Memory & Context Poisoning",
        "ASI07": "Insecure Inter-Agent Communication",
        "ASI08": "Cascading Failures",
        "ASI09": "Human-Agent Trust Exploitation",
        "ASI10": "Rogue Agents",
    }
    assert taxonomy.OWASP_AGENTIC_SOURCE.startswith("https://genai.owasp.org/")

def test_vendored_atlas_table_is_well_formed():
    assert ATLAS_VERSION
    assert len(ATLAS_TACTICS) >= 10 and len(ATLAS_TECHNIQUES) >= 100
    for tax_id, name in (ATLAS_TACTICS | ATLAS_TECHNIQUES).items():
        assert taxonomy.normalize_id(tax_id) == tax_id
        assert taxonomy.framework_of(tax_id) == taxonomy.MITRE_ATLAS
        assert name and name == name.strip()
    for tax_id in ATLAS_TECHNIQUES:
        if tax_id.count(".") == 2:  # sub-technique: parent must exist too
            assert tax_id.rsplit(".", 1)[0] in ATLAS_TECHNIQUES


# --- report ---------------------------------------------------------------------


def _report(store):
    return json.loads(store.write_report().read_text())


def test_report_groups_findings_by_taxonomy(tmp_path):
    store = EvidenceStore(str(tmp_path / "ev"))
    store.record(Finding("webapp", "chat.example.com", "Chatbot follows injected instructions",
                         confidence="confirmed", taxonomy=["LLM01", "AML.T0051.001"]))
    store.record(Finding("webapp", "chat.example.com", "System prompt disclosed",
                         taxonomy=["OWASP-LLM07", "OWASP-LLM01"]))
    store.record(Finding("discovery", "10.0.5.10", "Open port 10.0.5.10:22/tcp"))
    report = _report(store)

    groups = report["taxonomy"]
    assert list(groups) == sorted(groups) == ["AML.T0051.001", "OWASP-LLM01", "OWASP-LLM07"]
    llm01 = groups["OWASP-LLM01"]
    assert llm01["framework"] == taxonomy.OWASP_LLM
    assert llm01["name"] == "Prompt Injection"
    assert llm01["count"] == 2
    assert [f["title"] for f in llm01["findings"]] == [
        "Chatbot follows injected instructions", "System prompt disclosed",
    ]
    assert llm01["findings"][0] == {
        "phase": "webapp", "target": "chat.example.com",
        "title": "Chatbot follows injected instructions", "confidence": "confirmed",
    }
    assert groups["AML.T0051.001"]["name"] == "LLM Prompt Injection: Indirect"
    # Grouping is additive: the per-confidence layout and counts are unchanged.
    assert report["total"] == 3
    assert report["counts"] == {"confirmed": 1, "lead": 2, "inconclusive": 0}
    assert report["findings"]["confirmed"][0]["taxonomy"] == ["OWASP-LLM01", "AML.T0051.001"]
    assert report["findings"]["lead"][1]["taxonomy"] == []


def test_report_keeps_unknown_ids_in_their_own_group(tmp_path):
    store = EvidenceStore(str(tmp_path / "ev"))
    store.record(Finding("webapp", "t", "SSRF via URL preview", taxonomy=["CWE-918"]))
    group = _report(store)["taxonomy"]["CWE-918"]
    assert group["framework"] == taxonomy.UNRECOGNIZED
    assert group["name"] is None
    assert group["count"] == 1


def test_report_without_any_taxonomy_has_an_empty_section(tmp_path):
    store = EvidenceStore(str(tmp_path / "ev"))
    store.record(Finding("discovery", "t", "a"))
    assert _report(store)["taxonomy"] == {}


def test_grouped_titles_are_the_redacted_ones(tmp_path, monkeypatch):
    # The taxonomy index is built from redacted records, so it never reintroduces
    # a secret that redaction removed from the finding itself.
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    monkeypatch.setattr(store, "scan_text", lambda text: text.replace("hunter2", "[SECRET]"))
    store.record(Finding("webapp", "t", "Chatbot echoed password hunter2", taxonomy=["OWASP-LLM02"]))
    report_text = store.write_report().read_text()
    assert "hunter2" not in report_text
    assert json.loads(report_text)["taxonomy"]["OWASP-LLM02"]["findings"][0]["title"] == (
        "Chatbot echoed password [SECRET]"
    )


def test_group_by_taxonomy_tolerates_records_without_the_key():
    # Records from older code, or non-Finding dataclasses, may lack "taxonomy".
    assert group_by_taxonomy([{"phase": "p", "title": "x"}, {"taxonomy": None}]) == {}
