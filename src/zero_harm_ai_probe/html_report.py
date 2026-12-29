"""Readable HTML version of a report, for people (and clients) to read.

The JSON report stays the record that other tools read. This module turns a
JSON report into one self-contained HTML page: no scripts, no fonts, images
or styles loaded from anywhere, so it opens the same offline, in a mail
attachment or on a file share. It is built only from the JSON, which is
already redacted, so the page never holds more than the JSON does.

Report text comes partly from the scanned targets and from chatbot answers
(page titles, MCP tool descriptions, model output), so all of it is treated
as untrusted:

- every value is HTML-escaped, keys and numbers included;
- the page's Content-Security-Policy allows no scripts, no network requests
  and only its own stylesheet (by hash), so markup that got through anyway
  could not run or load anything;
- nothing from the report becomes a link, a class name or an element ID;
- Unicode direction controls (which can make text read differently from
  what it is) are shown as ``\\u202e``-style escapes.

Long lists and long text are cut (with a note); the JSON keeps everything.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
from pathlib import Path
from typing import Any

#: Lists longer than this show their first items and a note.
MAX_LIST_ITEMS = 20
#: Text longer than this is cut, with a note.
MAX_TEXT = 3000
#: Nesting deeper than this is shown as JSON text.
MAX_DEPTH = 4

_CONFIDENCE_ORDER = ("confirmed", "lead", "inconclusive")
_CONFIDENCE = {
    "confirmed": ("Confirmed", "The tool verified these: it saw the problem happen, "
                               "or matched it with certainty."),
    "lead": ("Leads", "Signs of a possible problem that a person should check before acting on them "
                      "or reporting them."),
    "inconclusive": ("Inconclusive", "Checks that could not finish or could not decide, and things "
                                     "that were deliberately left alone (such as hosts outside the scope)."),
}
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_ALIASES = {"informational": "info", "information": "info", "moderate": "medium"}
_PHASES = {
    "surface": "Attack surface",
    "discovery": "Discovery",
    "infrastructure": "Services",
    "vulnscan": "Known vulnerabilities",
    "webapp": "Web apps, APIs and AI",
    "reporting": "Reporting",
}
#: Evidence keys shown as plain sentences above the details, in this order.
_PROSE_KEYS = (("advice", "What to do"), ("remediation", "What to do"), ("solution", "What to do"),
               ("note", "Note"))
_TITLE_SEVERITY = re.compile(
    r"\[(critical|high|medium|low|info|informational)\]|\((CRITICAL|HIGH|MEDIUM|LOW)\)", re.IGNORECASE)
# Bidirectional overrides/isolates and other invisible direction marks.
_BIDI = re.compile("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# C0/C1 control characters other than tab and newline.
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f]")

_CSS = """
:root{--fg:#1d1f23;--muted:#5d6470;--bg:#fff;--card:#f6f7f9;--line:#d9dde3;
--crit:#8e1b1b;--high:#c2410c;--med:#a16207;--low:#2f6f4f;--info:#4b5563;--warn:#fff4d6;}
@media (prefers-color-scheme:dark){:root{--fg:#e7e9ec;--muted:#a4abb6;--bg:#16181c;--card:#1f2228;
--line:#353a43;--crit:#f87171;--high:#fb923c;--med:#facc15;--low:#6ee7a8;--info:#cbd5e1;--warn:#3a3016;}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,
"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1050px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:1.7em;margin:0 0 4px}h2{font-size:1.3em;margin:36px 0 6px;padding-bottom:4px;
border-bottom:1px solid var(--line)}h3{font-size:1.02em;margin:0}
.muted,.lede{color:var(--muted)}.lede{margin:0 0 14px}
.tiles{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0}
.tile{flex:1 1 150px;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.tile b{display:block;font-size:1.8em;line-height:1.1}
.banner{background:var(--warn);border:1px solid var(--line);border-radius:8px;padding:10px 14px;margin:14px 0}
table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{text-align:left;vertical-align:top;padding:5px 8px;border-bottom:1px solid var(--line)}
th{font-weight:600;color:var(--muted);font-size:.9em}
td.num,th.num{text-align:right;white-space:nowrap}
.finding{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;
margin:12px 0;break-inside:avoid}
.meta{color:var(--muted);font-size:.9em;margin:3px 0 6px}
.prose{margin:6px 0}.prose b{font-weight:600}
.sev{display:inline-block;min-width:66px;text-align:center;border-radius:4px;padding:0 6px;
font-size:.78em;font-weight:700;text-transform:uppercase;color:#fff;margin-right:6px}
.sev-critical{background:var(--crit)}.sev-high{background:var(--high)}.sev-medium{background:var(--med)}
.sev-low{background:var(--low)}.sev-info{background:var(--info)}
a{color:inherit}td.sevcol{white-space:nowrap;width:1%}
@media (prefers-color-scheme:dark){.sev{color:#111}}
.tag{display:inline-block;border:1px solid var(--line);border-radius:4px;padding:0 5px;margin:0 4px 2px 0;
font-size:.8em}
details{margin-top:6px}summary{cursor:pointer;color:var(--muted)}
dl{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:3px 14px;margin:6px 0}
dt{color:var(--muted);font-size:.9em}dd{margin:0;min-width:0}
pre{white-space:pre-wrap;word-break:break-word;margin:0;font:12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,
Consolas,monospace}
dd table{font-size:.9em}
.cut{color:var(--muted);font-style:italic}.wrap{white-space:pre-wrap}.nw{white-space:nowrap}
td,dd{overflow-wrap:anywhere}
footer{margin-top:40px;color:var(--muted);font-size:.85em}
@media print{body{font-size:11pt}main{max-width:none;padding:0}
details::details-content{content-visibility:visible;display:block;height:auto}
details>summary{display:none}.finding{border-color:#999}}
"""


class ReportError(ValueError):
    """The file is not a report this tool wrote."""


def load_report(path: str | Path) -> dict[str, Any]:
    """Read a JSON report and check that it looks like one of ours."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReportError(f"not valid JSON ({exc})") from exc
    if not isinstance(data, dict) or not isinstance(data.get("findings"), dict):
        raise ReportError("not a zhai-probe report (no findings section)")
    return data


def html_path_for(report_path: str | Path) -> Path:
    """Where the HTML version of ``report_path`` goes: same folder and name, ``.html``."""
    return Path(report_path).with_suffix(".html")


def write_html_report(report_path: str | Path, out_path: str | Path | None = None) -> Path:
    """Write the HTML version of a JSON report and return its path.

    The page is readable only by its owner, like the JSON, since it holds
    the same evidence. An existing HTML file at the path is replaced.
    """
    report_path = Path(report_path)
    out = Path(out_path) if out_path is not None else html_path_for(report_path)
    if out.resolve() == report_path.resolve():
        raise ReportError("the HTML file would replace the JSON report")
    page = render_html(load_report(report_path), source=report_path.name)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(page)
    return out


# --- text helpers -------------------------------------------------------------

def _clean(value: Any) -> str:
    text = value if isinstance(value, str) else str(value)
    text = _BIDI.sub(lambda m: f"\\u{ord(m.group()):04x}", text)
    return _CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def esc(value: Any) -> str:
    """Escape any value for HTML text or a quoted attribute."""
    return html.escape(_clean(value), quote=True)


def _text(value: str, limit: int = MAX_TEXT) -> str:
    if len(value) <= limit:
        return esc(value)
    more = len(value) - limit
    return f'{esc(value[:limit])}<span class="cut"> … {more} more characters in the JSON report</span>'


_ACRONYMS = frozenset({
    "api", "apis", "cpe", "cve", "cvss", "cwe", "dns", "epss", "har", "http", "id", "ip", "jwt", "llm",
    "mcp", "rps", "tls", "url", "urls", "wasc", "zap",
})


def _label(key: Any) -> str:
    """``response_excerpt`` -> "Response excerpt", ``jwt_alg`` -> "JWT alg"."""
    words = [w.upper() if w.lower() in _ACRONYMS else w for w in _clean(key).replace("_", " ").split()]
    if not words:
        return esc(key)
    words[0] = words[0][:1].upper() + words[0][1:]
    return esc(" ".join(words))


def _phase(name: Any) -> str:
    return esc(_PHASES.get(str(name), str(name)))


# --- severity -------------------------------------------------------------------

def _norm_severity(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    sev = value.strip().lower()
    sev = _SEVERITY_ALIASES.get(sev, sev)
    return sev if sev in _SEVERITIES else None


def severity_of(record: dict[str, Any]) -> str | None:
    """The severity the producing tool gave, if any (the agent rates nothing itself)."""
    evidence = record.get("evidence")
    if isinstance(evidence, dict):
        for key in ("severity", "highest_severity", "risk"):
            sev = _norm_severity(evidence.get(key))
            if sev:
                return sev
        cves = evidence.get("cves")
        if isinstance(cves, list):
            found = [_norm_severity(c.get("severity")) for c in cves if isinstance(c, dict)]
            ranked = [s for s in found if s]
            if ranked:
                return min(ranked, key=_SEVERITIES.index)
    match = _TITLE_SEVERITY.search(str(record.get("title", "")))
    if match:
        return _norm_severity(match.group(1) or match.group(2))
    return None


def _badge(sev: str | None) -> str:
    if sev is None:
        return ""
    return f'<span class="sev sev-{sev}">{sev}</span>'


def _sort_key(item: tuple[int, dict[str, Any]]) -> tuple[int, int]:
    index, record = item
    sev = severity_of(record)
    return (_SEVERITIES.index(sev) if sev else len(_SEVERITIES), index)


# --- generic value rendering ------------------------------------------------------

def _is_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _is_short_list(value: Any) -> bool:
    """A list of a few short strings or numbers, shown inline ("CWE-22, CWE-787")."""
    return (isinstance(value, list) and len(value) <= MAX_LIST_ITEMS
            and all(isinstance(v, (str, int, float)) and not isinstance(v, bool)
                    and len(str(v)) <= 160 and "\n" not in str(v) for v in value))


def _scalar(value: Any) -> str:
    if value is None:
        return '<span class="muted">none</span>'
    if isinstance(value, bool):
        return "yes" if value else "no"
    if not isinstance(value, str):
        return esc(value)
    if not value:
        return '<span class="muted">(empty)</span>'
    if "\n" in value:
        # JSON bodies and tool output keep their layout; prose keeps its line breaks.
        if value.lstrip()[:1] in ("{", "[", "<") or "Traceback" in value:
            return f"<pre>{_text(value)}</pre>"
        return f'<div class="wrap">{_text(value)}</div>'
    if len(value) <= 24 and " " not in value:  # IDs, dates: keep on one line
        return f'<span class="nw">{esc(value)}</span>'
    return _text(value)


def _more(total: int, shown: int) -> str:
    return f'<div class="cut">… {total - shown} more in the JSON report</div>' if total > shown else ""


def render_value(value: Any, depth: int = 0) -> str:
    """Any JSON value as escaped HTML: tables for lists of records, lists, nested key lists."""
    if _is_scalar(value):
        return _scalar(value)
    if depth >= MAX_DEPTH:
        return f"<pre>{_text(json.dumps(value, ensure_ascii=False, default=str))}</pre>"
    if isinstance(value, dict):
        if not value:
            return '<span class="muted">(none)</span>'
        return render_fields(value, depth + 1)
    if isinstance(value, list):
        if not value:
            return '<span class="muted">(none)</span>'
        shown = value[:MAX_LIST_ITEMS]
        if _is_short_list(shown):
            return esc(", ".join(_clean(v) for v in shown)) + _more(len(value), len(shown))
        if all(isinstance(v, dict) for v in shown):
            columns: list[str] = []
            for row in shown:
                columns.extend(k for k in row if k not in columns)
            cells = [c for row in shown for c in row.values()]
            if len(columns) <= 8 and all(_is_scalar(c) or _is_short_list(c) for c in cells):
                head = "".join(f"<th>{_label(c)}</th>" for c in columns)
                body = "".join(
                    "<tr>" + "".join(f"<td>{render_value(row[c], depth + 1) if c in row else ''}</td>"
                                     for c in columns) + "</tr>" for row in shown)
                return f"<table><tr>{head}</tr>{body}</table>{_more(len(value), len(shown))}"
        items = "".join(f"<li>{render_value(v, depth + 1)}</li>" for v in shown)
        return f"<ul>{items}</ul>{_more(len(value), len(shown))}"
    return esc(value)


def render_fields(fields: dict[str, Any], depth: int = 0, *, skip: tuple[str, ...] = ()) -> str:
    rows = "".join(
        f"<dt>{_label(k)}</dt><dd>{render_value(v, depth)}</dd>"
        for k, v in fields.items() if k not in skip
    )
    return f"<dl>{rows}</dl>" if rows else ""


# --- page sections -------------------------------------------------------------------

def _records(report: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    findings = report.get("findings") or {}
    names = [c for c in _CONFIDENCE_ORDER if c in findings]
    names += [c for c in findings if c not in _CONFIDENCE_ORDER]
    for confidence in names:
        for record in findings.get(confidence) or []:
            if isinstance(record, dict):
                out.append({**record, "confidence": record.get("confidence", confidence)})
    return out


def _finding_card(anchor: str, record: dict[str, Any]) -> str:
    evidence = record.get("evidence") if isinstance(record.get("evidence"), dict) else {}
    tags = "".join(f'<span class="tag">{esc(t)}</span>' for t in record.get("taxonomy") or [])
    meta = f"{_phase(record.get('phase'))} · target {esc(record.get('target', ''))}"
    prose_used: list[str] = []
    prose = ""
    seen_labels: set[str] = set()
    for key, label in _PROSE_KEYS:
        value = evidence.get(key)
        if isinstance(value, str) and value.strip() and not (label == "What to do" and label in seen_labels):
            prose += f'<p class="prose"><b>{label}:</b> {_text(value, 1200)}</p>'
            prose_used.append(key)
            seen_labels.add(label)
    details = render_fields(evidence, skip=tuple(prose_used)) if evidence else ""
    raw = record.get("evidence")
    if not details and not isinstance(raw, dict) and raw not in (None, ""):
        details = render_value(raw)
    if details:
        # Confirmed findings are few and matter most: show their evidence open.
        is_open = " open" if record.get("confidence") == "confirmed" else ""
        details = f"<details{is_open}><summary>Technical details</summary>{details}</details>"
    fp = f' · ID {esc(record["fingerprint"])}' if record.get("fingerprint") else ""
    title = f'{_badge(severity_of(record))}{esc(record.get("title", ""))}'
    tag_line = f"<div>{tags}</div>" if tags else ""
    return (f'<section class="finding" id="{anchor}"><h3>{title}</h3>'
            f'<div class="meta">{meta}{fp}</div>{tag_line}{prose}{details}</section>')


def _phase_table(issues: list[dict[str, Any]]) -> str:
    counts: dict[str, dict[str, int]] = {}
    for r in issues:
        row = counts.setdefault(str(r.get("phase", "")), dict.fromkeys(_CONFIDENCE_ORDER, 0))
        row[str(r.get("confidence"))] = row.get(str(r.get("confidence")), 0) + 1
    if not counts:
        return ""
    order = [p for p in _PHASES if p in counts] + sorted(p for p in counts if p not in _PHASES)
    head = "".join(f'<th class="num">{_CONFIDENCE[c][0]}</th>' for c in _CONFIDENCE_ORDER)
    body = "".join(
        f"<tr><td>{_phase(p)}</td>"
        + "".join(f'<td class="num">{counts[p].get(c, 0)}</td>' for c in _CONFIDENCE_ORDER) + "</tr>"
        for p in order)
    return f"<table><tr><th>Area</th>{head}</tr>{body}</table>"


def _glance(numbered: list[tuple[str, dict[str, Any]]]) -> str:
    if not numbered:
        return '<p class="muted">No findings.</p>'
    rows = ""
    for anchor, r in numbered:
        confidence = str(r.get("confidence"))
        label = _CONFIDENCE[confidence][0] if confidence in _CONFIDENCE else esc(confidence)
        rows += (f'<tr><td class="sevcol">{_badge(severity_of(r)) or "–"}</td><td>{label}</td>'
                 f'<td><a href="#{anchor}">{esc(r.get("title", ""))}</a></td>'
                 f'<td>{_phase(r.get("phase"))}</td></tr>')
    return f"<table><tr><th>Severity</th><th>Confidence</th><th>Finding</th><th>Area</th></tr>{rows}</table>"


def _incomplete(report: dict[str, Any]) -> str:
    entries = [e for e in report.get("incomplete_checks") or [] if isinstance(e, dict)]
    if not entries:
        return ""
    rows = "".join(
        f"<tr><td>{_phase(e.get('phase'))}</td><td>{esc(e.get('target') or 'all')}</td>"
        f"<td>{_text(str(e.get('reason', '')), 600)}</td></tr>" for e in entries)
    return ('<h2>Checks that stopped early</h2><p class="lede">These checks did not finish, so a problem '
            "they look for may be missing from this report without being fixed.</p>"
            f"<table><tr><th>Area</th><th>Target</th><th>Why</th></tr>{rows}</table>")


def _taxonomy(report: dict[str, Any]) -> str:
    groups = report.get("taxonomy")
    if not isinstance(groups, dict) or not groups:
        return ""
    rows = "".join(
        f'<tr><td>{esc(tid)}</td><td>{esc(g.get("name") or "")}</td><td>{esc(g.get("framework") or "")}</td>'
        f'<td class="num">{esc(g.get("count", len(g.get("findings") or [])))}</td></tr>'
        for tid, g in groups.items() if isinstance(g, dict))
    return ('<h2>Risk lists</h2><p class="lede">Findings tagged with entries of standard risk lists '
            "(OWASP Top 10 lists, MITRE ATLAS). A finding can have several tags.</p>"
            '<table><tr><th>ID</th><th>Risk</th><th>List</th><th class="num">Findings</th></tr>'
            f"{rows}</table>")


def _approvals(report: dict[str, Any]) -> str:
    section = report.get("unattended_approvals")
    if not isinstance(section, dict):
        return ""
    allowed = [a for a in section.get("allowed") or []]
    used = [u for u in section.get("used") or [] if isinstance(u, dict)]
    if not allowed and not used:
        return ""
    rows = "".join(
        f"<tr><td>{esc(u.get('step', ''))}</td><td>{esc(u.get('approved_at', ''))}</td>"
        f"<td>{_text(str(u.get('description', '')), 1200)}</td></tr>" for u in used)
    allowed_text = esc(", ".join(_clean(a) for a in allowed)) if allowed else "none"
    table = (f"<table><tr><th>Step</th><th>When (UTC)</th><th>What it did</th></tr>{rows}</table>" if used
             else '<p class="muted">None of them ran.</p>')
    return ('<h2>High-impact steps that ran without a prompt</h2><p class="lede">The engagement pre-approved '
            f"these steps: {allowed_text}. Each time one ran is listed here.</p>{table}")


def _checks_run(summaries: list[dict[str, Any]]) -> str:
    if not summaries:
        return ""
    cards = ""
    for r in summaries:
        evidence = r.get("evidence")
        fields = render_fields(evidence) if isinstance(evidence, dict) else ""
        cards += (f'<details class="finding"><summary><b>{esc(r.get("title", ""))}</b> '
                  f'<span class="muted">· {_phase(r.get("phase"))}</span></summary>{fields}</details>')
    return ('<h2>Checks that ran</h2><p class="lede">One line per check, with the counts and the command it '
            f"ran. Open a line for its details.</p>{cards}")


def render_html(report: dict[str, Any], *, source: str = "") -> str:
    """The whole HTML page for a parsed JSON report."""
    records = _records(report)
    issues = [r for r in records if not r.get("summary")]
    summaries = [r for r in records if r.get("summary")]
    counts = {c: sum(1 for r in issues if r.get("confidence") == c) for c in _CONFIDENCE_ORDER}

    numbered: list[tuple[str, dict[str, Any]]] = []
    sections = ""
    groups = list(_CONFIDENCE_ORDER) + sorted({str(r.get("confidence")) for r in issues} - set(_CONFIDENCE))
    for confidence in groups:
        members = ((i, r) for i, r in enumerate(issues) if str(r.get("confidence")) == confidence)
        group = sorted(members, key=_sort_key)
        if not group:
            continue
        title, lede = _CONFIDENCE.get(confidence, (confidence, ""))
        cards = ""
        for _, record in group:
            anchor = f"f{len(numbered) + 1}"
            numbered.append((anchor, record))
            cards += _finding_card(anchor, record)
        sections += f"<h2>{esc(title)} ({len(group)})</h2><p class=\"lede\">{esc(lede)}</p>{cards}"

    banner = ""
    if report.get("content_scanning") is False:
        banner = ('<div class="banner"><b>Not scanned for secrets.</b> This report was written without '
                  "content scanning, so passwords, keys or personal data the targets sent may appear in it "
                  "unredacted. Check it before sharing.</div>")
    tiles = "".join(
        f'<div class="tile"><b>{n}</b>{label}</div>' for n, label in (
            (len(issues), "findings"), (counts["confirmed"], "confirmed"),
            (counts["lead"], "leads to check"), (counts["inconclusive"], "inconclusive")))
    generated = esc(report.get("generated_at", "unknown time"))
    source_line = f" from <code>{esc(source)}</code>" if source else ""

    css = _CSS.strip()
    css_hash = base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
    csp = (f"default-src 'none'; style-src 'sha256-{css_hash}'; img-src 'none'; base-uri 'none'; "
           "form-action 'none'")
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
        '<meta name="referrer" content="no-referrer">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Security test report, {generated}</title><style>{css}</style></head><body><main>"
        f"<h1>Security test report</h1><p class=\"muted\">Generated {generated} (UTC){source_line}. "
        "Confidential: it describes weaknesses of the systems tested.</p>"
        f"{banner}<div class=\"tiles\">{tiles}</div>"
        "<p class=\"lede\">Severity is the rating the tool that found the problem gave it; a dash "
        f"means it gave none. The {len(summaries)} check summary line(s) "
        "(what each check did) are listed separately under “Checks that ran”.</p>"
        f"{_phase_table(issues)}"
        f"{_incomplete(report)}"
        f"<h2>At a glance</h2>{_glance(numbered)}"
        f"{sections}{_taxonomy(report)}{_approvals(report)}{_checks_run(summaries)}"
        "<footer>Written by zhai-probe (zero-harm-ai-probe) from the redacted JSON report, which holds "
        "the full evidence. Text in this page comes in part from the systems tested and is shown as plain "
        "text.</footer>"
        "</main></body></html>\n"
    )
