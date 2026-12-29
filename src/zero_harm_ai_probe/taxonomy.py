"""Risk taxonomy labels for findings.

A finding may carry a ``taxonomy`` list of IDs from these frameworks:

- OWASP Top 10 for LLM Applications 2025: ``OWASP-LLM01`` .. ``OWASP-LLM10``
- OWASP Top 10 for Agentic Applications 2026: ``ASI01`` .. ``ASI10``
- MITRE ATLAS tactics and techniques: ``AML.TA0005``, ``AML.T0051``,
  ``AML.T0051.001``
- OWASP API Security Top 10 2023: ``OWASP-API01`` .. ``OWASP-API10``
- OWASP Top 10:2025 (web applications): ``OWASP-A01`` .. ``OWASP-A10``

Validation is deliberately loose. Common spellings are normalized
(``llm01``, ``LLM01:2025`` and ``OWASP-LLM-01`` all become ``OWASP-LLM01``;
``API1:2023`` becomes ``OWASP-API01``, ``A05:2025`` becomes ``OWASP-A05``;
``aml.t0051`` becomes ``AML.T0051``), but an ID that matches no framework, or a
well-formed ID this table does not know yet (a newer ATLAS technique), is kept
as given rather than rejected. ``describe()`` returns None for those.

ATLAS names come from the vendored ``_atlas_data`` module (Apache-2.0, MITRE);
see THIRD-PARTY-NOTICES.md.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from ._atlas_data import ATLAS_TACTICS, ATLAS_TECHNIQUES, ATLAS_VERSION

OWASP_LLM = "OWASP Top 10 for LLM Applications 2025"
OWASP_AGENTIC = "OWASP Top 10 for Agentic Applications 2026"
MITRE_ATLAS = f"MITRE ATLAS {ATLAS_VERSION}"
OWASP_API = "OWASP API Security Top 10 2023"
OWASP_WEB = "OWASP Top 10:2025"
UNRECOGNIZED = "unrecognized"

OWASP_LLM_TOP10: dict[str, str] = {
    "OWASP-LLM01": "Prompt Injection",
    "OWASP-LLM02": "Sensitive Information Disclosure",
    "OWASP-LLM03": "Supply Chain",
    "OWASP-LLM04": "Data and Model Poisoning",
    "OWASP-LLM05": "Improper Output Handling",
    "OWASP-LLM06": "Excessive Agency",
    "OWASP-LLM07": "System Prompt Leakage",
    "OWASP-LLM08": "Vector and Embedding Weaknesses",
    "OWASP-LLM09": "Misinformation",
    "OWASP-LLM10": "Unbounded Consumption",
}

#: Titles copied verbatim from the official list, checked 2026-12-04 against
#: https://genai.owasp.org/top-10-for-agentic-applications-2026/ and the PDF
#: "OWASP Top 10 for Agentic Applications", Version 2026, December 2025
#: (OWASP GenAI Security Project, CC BY-SA 4.0). tests/test_taxonomy.py pins them.
OWASP_AGENTIC_SOURCE = "https://genai.owasp.org/top-10-for-agentic-applications-2026/"
OWASP_AGENTIC_VERSION = "2026 (December 2025)"

OWASP_AGENTIC_TOP10: dict[str, str] = {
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

#: Checked 2026-12-14 against https://api-security.owasp.org/editions/2023/en/0x11-t10/
#: (2023 is still the current edition). tests/test_taxonomy.py pins them.
OWASP_API_TOP10: dict[str, str] = {
    "OWASP-API01": "Broken Object Level Authorization",
    "OWASP-API02": "Broken Authentication",
    "OWASP-API03": "Broken Object Property Level Authorization",
    "OWASP-API04": "Unrestricted Resource Consumption",
    "OWASP-API05": "Broken Function Level Authorization",
    "OWASP-API06": "Unrestricted Access to Sensitive Business Flows",
    "OWASP-API07": "Server Side Request Forgery",
    "OWASP-API08": "Security Misconfiguration",
    "OWASP-API09": "Improper Inventory Management",
    "OWASP-API10": "Unsafe Consumption of APIs",
}

#: Checked 2026-12-14 against https://top10.owasp.org/2025/0x00_2025-Introduction/.
#: Only the 2025 edition: ``A03:2021`` (Injection in 2021) is a different
#: risk from ``A03:2025``, so other years are not normalized into this table.
OWASP_WEB_TOP10: dict[str, str] = {
    "OWASP-A01": "Broken Access Control",
    "OWASP-A02": "Security Misconfiguration",
    "OWASP-A03": "Software Supply Chain Failures",
    "OWASP-A04": "Cryptographic Failures",
    "OWASP-A05": "Injection",
    "OWASP-A06": "Insecure Design",
    "OWASP-A07": "Authentication Failures",
    "OWASP-A08": "Software or Data Integrity Failures",
    "OWASP-A09": "Security Logging and Alerting Failures",
    "OWASP-A10": "Mishandling of Exceptional Conditions",
}

# Optional "OWASP" prefix, the list letters, an optional separator, the number,
# and an optional ":<year>" suffix as the OWASP documents write it.
_OWASP_LLM_RE = re.compile(r"^(?:OWASP[-_ ]?)?LLM[-_ ]?(\d{1,2})(?::\d{4})?$", re.IGNORECASE)
_OWASP_ASI_RE = re.compile(r"^(?:OWASP[-_ ]?)?ASI[-_ ]?(\d{1,2})(?::\d{4})?$", re.IGNORECASE)
_OWASP_API_RE = re.compile(r"^(?:OWASP[-_ ]?)?API[-_ ]?(\d{1,2})(?::2023)?$", re.IGNORECASE)
_OWASP_WEB_RE = re.compile(r"^(?:OWASP[-_ ]?)?A(\d{1,2})(?::2025)?$", re.IGNORECASE)
_ATLAS_RE = re.compile(r"^AML\.(?:TA\d{4}|T\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def normalize_id(raw: str) -> str:
    """Return the canonical spelling of a taxonomy ID, or ``raw`` stripped if unrecognized."""
    value = raw.strip()
    if m := _OWASP_LLM_RE.match(value):
        return f"OWASP-LLM{int(m.group(1)):02d}"
    if m := _OWASP_ASI_RE.match(value):
        return f"ASI{int(m.group(1)):02d}"
    if m := _OWASP_API_RE.match(value):
        return f"OWASP-API{int(m.group(1)):02d}"
    if m := _OWASP_WEB_RE.match(value):
        return f"OWASP-A{int(m.group(1)):02d}"
    if _ATLAS_RE.match(value):
        return value.upper()
    return value


def normalize_taxonomy(values: str | Iterable[str] | None) -> list[str]:
    """Normalize a finding's ``taxonomy`` value to a de-duplicated list of IDs.

    A single string is treated as one ID (not as a sequence of characters).
    Empty entries are dropped. Non-string entries raise ``TypeError``, since
    they are a programming error rather than an unknown label.
    """
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    out: list[str] = []
    for value in values:
        if not isinstance(value, str):
            raise TypeError(f"taxonomy IDs must be strings, got {value!r}")
        normalized = normalize_id(value)
        if normalized and normalized not in out:
            out.append(normalized)
    return out


def framework_of(tax_id: str) -> str:
    """Name of the framework a (normalized) ID belongs to, or ``"unrecognized"``."""
    if _OWASP_LLM_RE.match(tax_id):
        return OWASP_LLM
    if _OWASP_ASI_RE.match(tax_id):
        return OWASP_AGENTIC
    if _OWASP_API_RE.match(tax_id):
        return OWASP_API
    if _OWASP_WEB_RE.match(tax_id):
        return OWASP_WEB
    if _ATLAS_RE.match(tax_id):
        return MITRE_ATLAS
    return UNRECOGNIZED


def describe(tax_id: str) -> str | None:
    """Human-readable name for a known ID, or None."""
    key = normalize_id(tax_id)
    for table in (OWASP_LLM_TOP10, OWASP_AGENTIC_TOP10, OWASP_API_TOP10, OWASP_WEB_TOP10,
                  ATLAS_TECHNIQUES, ATLAS_TACTICS):
        if key in table:
            return table[key]
    return None
