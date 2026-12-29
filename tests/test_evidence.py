"""Evidence store: key-name masking, content scanning, report serialization."""

import json
import os
import sys

import pytest

from zero_harm_ai_probe.components.base import Finding
from zero_harm_ai_probe.evidence import EvidenceStore


def test_sensitive_keys_are_masked(tmp_path):
    # Layer 1: value under a sensitive key is masked even with no detectable pattern.
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    store.record(Finding(
        phase="webapp", target="staging.example.com", title="login flow",
        evidence={"password": "hunter2", "note": "visible"},
    ))
    dicts = store.to_dicts()
    assert dicts[0]["evidence"]["password"] == "***REDACTED***"
    assert dicts[0]["evidence"]["note"] == "visible"


@pytest.mark.parametrize("key", [
    "access_token", "client_secret", "X-Api-Key", "Set-Cookie", "Authorization",
    "refresh_token", "db_password", "private_key", "sessionid", "key",
])
def test_sensitive_key_variants_are_masked(tmp_path, key):
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    store.record(Finding("webapp", "t", "x", evidence={"headers": {key: "abc123"}}))
    assert store.to_dicts()[0]["evidence"]["headers"][key] == "***REDACTED***"


def test_non_string_keys_do_not_crash(tmp_path):
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    store.record(Finding("discovery", "t", "x", evidence={22: "ssh", "ports": [80, 443]}))
    assert store.to_dicts()[0]["evidence"][22] == "ssh"


def test_masking_off_when_redaction_disabled(tmp_path):
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=False)
    store.record(Finding("webapp", "t", "x", evidence={"password": "hunter2"}))
    assert store.to_dicts()[0]["evidence"]["password"] == "hunter2"


def test_content_scanning_redacts_embedded_pii(tmp_path):
    # Layer 2: zero-harm-ai-detectors scans free text. Skipped if not installed.
    pytest.importorskip("zero_harm_ai_detectors")
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    store.record(Finding(
        phase="discovery", target="t", title="scan",
        evidence={"stdout": "contact found: john@example.com"},
    ))
    scanned = store.to_dicts()[0]["evidence"]["stdout"]
    assert "john@example.com" not in scanned


@pytest.mark.parametrize("phrase", [
    "ZAP passive [Medium] Content Security Policy (CSP) Header Not Set: 10 URL(s)",
    "including Cross-Site Scripting (XSS) and data injection attacks",
    "Cross-Origin Resource Sharing (CORS) misconfiguration",
    "Challenge 5 - Tool Shadowing",
    "AITech: Prompt Injection (Tool Poisoning)",
])
def test_content_scanning_keeps_technical_title_case_phrases(tmp_path, phrase):
    # The detector's bare "First Last" tier (confidence 0.2) matched these as
    # person names in the first lab run and made finding titles unreadable.
    pytest.importorskip("zero_harm_ai_detectors")
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    store.record(Finding("webapp", "t", phrase, evidence={"description": phrase}))
    record = store.to_dicts()[0]
    assert record["title"] == phrase
    assert record["evidence"]["description"] == phrase


def test_content_scanning_still_redacts_labelled_names_and_secrets(tmp_path):
    pytest.importorskip("zero_harm_ai_detectors")
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    text = ("Cross-Site Scripting found. Contact: John Smith or Dr. Jane Doe at jane@example.com, "
            "Authorization: Bearer ghp_abcdefghijklmnopqrstuvwxyz0123456789")
    store.record(Finding("webapp", "t", "x", evidence={"note": text}))
    scanned = store.to_dicts()[0]["evidence"]["note"]
    assert scanned.startswith("Cross-Site Scripting found.")
    for leaked in ("John Smith", "Jane Doe", "jane@example.com", "ghp_abcdefghij"):
        assert leaked not in scanned
    assert scanned.count("[REDACTED_PERSON]") == 2


def test_vulnscan_reference_data_is_not_content_scanned(tmp_path):
    # Lab run 2026-12-23: the phone detector took the "024-4439" of CVE-2024-4439 for a phone
    # number, and the report showed "CVE-2[REDACTED_PHONE]" 33 times.
    pytest.importorskip("zero_harm_ai_detectors")
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    cves = [{"id": "CVE-2024-4439", "description": "Stored XSS via display names in the Avatar block."}]
    store.record(Finding("vulnscan", "t", "WordPress 6.4.2: 1 known CVE(s) (CVE-2024-4439)", evidence={
        "cves": cves, "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-4439"],
        "instances": [{"matched_at": "http://t/?phone=555-123-4567", "extracted": ["call 555-123-4567"]}],
        "api_key": "not-from-nvd"}))
    store.record(Finding("webapp", "t", "x", evidence={"description": "call 555-123-4567"}))
    vuln, web = store.to_dicts()
    assert vuln["title"] == "WordPress 6.4.2: 1 known CVE(s) (CVE-2024-4439)"
    assert vuln["evidence"]["cves"] == cves
    assert vuln["evidence"]["references"] == ["https://nvd.nist.gov/vuln/detail/CVE-2024-4439"]
    # What the target sent is still scanned, and key-name masking still applies.
    assert "555-123-4567" not in json.dumps(vuln["evidence"]["instances"])
    assert vuln["evidence"]["api_key"] == "***REDACTED***"
    # Other phases are scanned everywhere.
    assert "555-123-4567" not in web["evidence"]["description"]


@pytest.mark.parametrize("text", [
    "CVE-2024-4439",
    "Seed: 152875468011893919921171953431234567890",
    "https://twitter.com/itsecurityco/status/1446136957117943815",
])
def test_long_numbers_are_not_phone_numbers(tmp_path, text):
    # Lab run 2026-12-23 with zero-harm-ai-detectors 0.2.11: each of these ended in
    # "[REDACTED_PHONE]" (webapp phase, so no reference-data exemption). Fixed in 0.2.12.
    pytest.importorskip("zero_harm_ai_detectors")
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    assert store.scan_text(text) == text


@pytest.mark.parametrize("text", ["call 555-123-4567", "https://wa.me/15551234567"])
def test_phone_numbers_are_still_redacted(tmp_path, text):
    pytest.importorskip("zero_harm_ai_detectors")
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    out = store.scan_text(text)
    assert "[REDACTED_PHONE]" in out and "5551234567" not in out.replace("-", "")


def test_scan_text_asks_the_library_for_a_person_threshold(tmp_path, monkeypatch):
    import zero_harm_ai_probe.evidence as evidence_mod

    calls = []

    class Result:
        redacted_text = "scanned"

    def detect(text, **kwargs):
        calls.append(kwargs)
        return Result()

    monkeypatch.setattr(evidence_mod, "_zhd_detect", detect)
    monkeypatch.setattr(evidence_mod, "_DETECTORS_AVAILABLE", True)
    monkeypatch.setattr(evidence_mod, "_ZHD_THRESHOLDS", True)
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    assert store.scan_text("x") == "scanned"
    assert calls[-1]["min_confidence"] == {"PERSON": 0.3}
    assert "min_redact_confidence" not in calls[-1]  # every other type: any confidence

    # A library without thresholds is called without them (redacts more, never less).
    monkeypatch.setattr(evidence_mod, "_ZHD_THRESHOLDS", False)
    store.scan_text("x")
    assert "min_confidence" not in calls[-1]


def test_report_counts_by_confidence(tmp_path):
    store = EvidenceStore(str(tmp_path / "ev"), redact_secrets=True)
    store.record(Finding("discovery", "t", "a", confidence="confirmed"))
    store.record(Finding("discovery", "t", "b", confidence="lead"))
    path = store.write_report()
    report = json.loads(path.read_text())
    assert report["total"] == 2
    assert report["counts"] == {"confirmed": 1, "lead": 1, "inconclusive": 0}
    assert store.counts() == report["counts"]


def test_unknown_confidence_is_rejected():
    with pytest.raises(ValueError):
        Finding("discovery", "t", "x", confidence="confrimed")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_report_is_owner_only(tmp_path):
    store = EvidenceStore(str(tmp_path / "ev"))
    path = store.write_report()
    assert os.stat(path).st_mode & 0o077 == 0


def test_artifact_names_are_sanitized(tmp_path):
    store = EvidenceStore(str(tmp_path / "ev"))
    path = store.save_artifact("../../nmap-10.0.5.0/24.xml", "<x/>")
    assert path.parent == tmp_path / "ev" / "artifacts"
    assert path.read_text() == "<x/>"
