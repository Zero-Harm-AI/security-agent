"""Match product versions seen in banners against a local copy of NVD CVE data.

A service often names the software it runs and the libraries under it:
``Server: Apache/2.4.49 (Unix) OpenSSL/1.0.2k-fips PHP/7.4.3``, or nmap's
``-sV`` product, version and extra info. This module turns those strings into
``(product, version)`` pairs and looks each one up in CVE data from the NVD
(National Vulnerability Database), so a vulnerable library such as OpenSSL is
reported even when no probe can reach it.

The CVE data lives in a local folder written by ``zhai-probe
--update-cve-data DIR``. That command is the only step that goes online: it
asks the NVD API for the CVEs of each product in ``PRODUCTS`` (it sends only
those product names, never anything about a target). Scans then match offline
against the folder, so a run always uses data you can date and review.

A version match is a lead, not proof. Linux distributions often fix a CVE
without changing the version string (RHEL's ``OpenSSL/1.0.2k-fips`` has most
of its CVEs patched), and a banner can be wrong or hidden. Findings say so.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Product:
    key: str
    label: str
    #: ``vendor:product`` pairs in NVD's CPE names.
    cpes: tuple[str, ...]
    #: Lower-case names before ``/<version>`` in a Server or X-Powered-By header.
    banner_names: tuple[str, ...] = ()
    #: Lower-case nmap ``-sV`` product names.
    nmap_products: tuple[str, ...] = ()


#: Products the version check knows. Adding one needs its NVD CPE name(s), and
#: a fresh ``--update-cve-data`` to fetch its CVEs.
PRODUCTS: tuple[Product, ...] = (
    Product("openssl", "OpenSSL", ("openssl:openssl",), ("openssl",)),
    Product("apache_httpd", "Apache httpd", ("apache:http_server",), ("apache",), ("apache httpd",)),
    Product("nginx", "nginx", ("f5:nginx", "nginx:nginx"), ("nginx",), ("nginx",)),
    Product("php", "PHP", ("php:php",), ("php",)),
    Product("openssh", "OpenSSH", ("openbsd:openssh",), ("openssh",), ("openssh",)),
    Product("iis", "Microsoft IIS", ("microsoft:internet_information_services",), ("microsoft-iis",),
            ("microsoft iis httpd",)),
    Product("lighttpd", "lighttpd", ("lighttpd:lighttpd",), ("lighttpd",), ("lighttpd",)),
    Product("tomcat", "Apache Tomcat", ("apache:tomcat",), (), ("apache tomcat",)),
    Product("jetty", "Jetty", ("eclipse:jetty",), ("jetty",), ("jetty",)),
    Product("werkzeug", "Werkzeug", ("palletsprojects:werkzeug",), ("werkzeug",), ("werkzeug httpd",)),
    # Content management systems: the core version comes from the CMS check
    # (vuln_scan.cms_check), not from banners. NVD writes Joomla's product as "joomla\!".
    Product("wordpress", "WordPress", ("wordpress:wordpress",)),
    Product("drupal", "Drupal", ("drupal:drupal",)),
    Product("joomla", "Joomla", ("joomla:joomla\\!",)),
)
BY_KEY = {p.key: p for p in PRODUCTS}

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
#: NVD asks for a pause between requests: 6 s without an API key, under 1 s with one.
PAUSE_NO_KEY = 6.0
PAUSE_WITH_KEY = 0.7
MANIFEST = "manifest.json"
#: Data older than this gets a warning in the findings.
STALE_DAYS = 30
MAX_CVES_LISTED = 50

_BANNER_TOKEN = re.compile(r"(?i)(?<![\w.-])([a-z][a-z0-9_.-]*)/v?(\d[\w.+~-]*)")
_VERSION_START = re.compile(r"\d")


# --- Versions -----------------------------------------------------------------------------


def clean_version(raw: str) -> str:
    """The upstream part of a version: ``1.0.2k-fips`` -> ``1.0.2k``, ``8.9p1 Debian`` -> ``8.9p1``."""
    v = raw.strip().lower().removeprefix("v")
    v = re.split(r"[\s\-+~_(]", v, maxsplit=1)[0]
    return v.rstrip(".")


def _tokens(version: str) -> list[int | str]:
    return [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", clean_version(version))]


def compare_versions(a: str, b: str) -> int:
    """-1, 0 or 1. Numbers compare as numbers; letter runs by length, then
    alphabetically, so OpenSSL's ``1.0.2z`` < ``1.0.2za`` < ``1.0.2zg``. A
    longer version that adds a letter is later (``1.0.2`` < ``1.0.2a``); one
    that adds a number is later too (``2.4`` < ``2.4.1``)."""
    ta, tb = _tokens(a), _tokens(b)
    for x, y in zip(ta, tb):  # noqa: B905 - unequal lengths are handled below
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if (len(x), x) < (len(y), y) else 1
        return -1 if isinstance(x, str) else 1  # a letter sorts before a number
    return (len(ta) > len(tb)) - (len(ta) < len(tb))


# --- Reading banners ----------------------------------------------------------------------


@dataclass
class Sighting:
    """A product and version seen on a host, and where."""

    product: str
    version: str
    host: str
    sources: list[str] = field(default_factory=list)


def from_banner(text: str) -> list[tuple[str, str]]:
    """``(product key, version)`` for each known ``Name/version`` token in a header or banner."""
    out: list[tuple[str, str]] = []
    for name, version in _BANNER_TOKEN.findall(text or ""):
        for product in PRODUCTS:
            if name.lower() in product.banner_names and (product.key, version) not in out:
                out.append((product.key, version))
    return out


def from_nmap(product: str | None, version: str | None, extrainfo: str | None) -> list[tuple[str, str]]:
    """``(product key, version)`` from nmap's -sV fields (product name + version, and extra info)."""
    out: list[tuple[str, str]] = []
    name = (product or "").strip().lower()
    if name and version and _VERSION_START.match(version.strip()):
        for p in PRODUCTS:
            if name in p.nmap_products:
                out.append((p.key, version.strip()))
    for pair in from_banner(extrainfo or ""):
        if pair not in out:
            out.append(pair)
    return out


# --- Matching -----------------------------------------------------------------------------


def _criteria(cpe: str) -> tuple[str, str] | None:
    """``(vendor:product, version)`` of a CPE 2.3 name, version joined with its update field."""
    parts = cpe.split(":")
    if len(parts) < 7 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    version, update = parts[5], parts[6]
    if update not in ("*", "-", ""):
        version = f"{version}{update}"
    return f"{parts[3]}:{parts[4]}", version


def cpe_match_hits(match: dict[str, Any], cpes: Iterable[str], version: str) -> bool:
    """True if one NVD ``cpeMatch`` entry marks ``version`` of one of ``cpes`` as vulnerable."""
    if not match.get("vulnerable"):
        return False
    parsed = _criteria(str(match.get("criteria", "")))
    if parsed is None or parsed[0] not in cpes:
        return False
    exact = parsed[1]
    if exact not in ("*", "-"):
        return compare_versions(version, exact) == 0
    bounds = {k: match.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                        "versionEndIncluding", "versionEndExcluding")}
    if not any(bounds.values()):
        return False  # "every version": too vague to report from a banner
    checks = (
        ("versionStartIncluding", lambda c: c >= 0), ("versionStartExcluding", lambda c: c > 0),
        ("versionEndIncluding", lambda c: c <= 0), ("versionEndExcluding", lambda c: c < 0),
    )
    return all(bounds[k] is None or ok(compare_versions(version, str(bounds[k]))) for k, ok in checks)


def _nodes(cve: dict[str, Any]) -> Iterable[dict[str, Any]]:
    for config in cve.get("configurations") or []:
        yield from config.get("nodes") or []


def cve_hits(cve: dict[str, Any], cpes: Iterable[str], version: str) -> bool:
    cpes = tuple(cpes)
    for node in _nodes(cve):
        if node.get("negate"):
            continue
        if any(cpe_match_hits(m, cpes, version) for m in node.get("cpeMatch") or []):
            return True
    return False


def cvss(cve: dict[str, Any]) -> tuple[float | None, str]:
    """Best available base score and severity (CVSS 4.0, then 3.1, 3.0, 2.0; NVD's own first)."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        entries = sorted(entries, key=lambda e: e.get("type") != "Primary")
        for entry in entries:
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            if score is not None:
                severity = data.get("baseSeverity") or entry.get("baseSeverity") or ""
                return float(score), str(severity).lower()
    return None, ""


def summary(cve: dict[str, Any]) -> dict[str, Any]:
    score, severity = cvss(cve)
    text = next((d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    cwes = sorted({d.get("value", "") for w in cve.get("weaknesses") or [] for d in w.get("description") or []
                   if str(d.get("value", "")).startswith("CWE-")})
    return {"id": cve.get("id"), "cvss": score, "severity": severity, "published": cve.get("published"),
            "cwe": cwes, "description": text[:300]}


def match(cves: Iterable[dict[str, Any]], product: str, version: str) -> list[dict[str, Any]]:
    """Summaries of the CVEs whose NVD configurations include ``version`` of ``product``, worst first."""
    cpes = BY_KEY[product].cpes
    seen: set[str] = set()
    hits = []
    for cve in cves:
        cve_id = str(cve.get("id", ""))
        if cve_id in seen or str(cve.get("vulnStatus", "")).lower() == "rejected":
            continue
        if cve_hits(cve, cpes, version):
            seen.add(cve_id)
            hits.append(summary(cve))
    return sorted(hits, key=lambda h: (-(h["cvss"] or 0.0), str(h["id"])))


# --- The local data folder ----------------------------------------------------------------


def _file_name(cpe: str) -> str:
    return cpe.replace("\\", "").replace(":", "__") + ".json"


@dataclass
class CveData:
    directory: Path
    manifest: dict[str, Any]
    by_product: dict[str, list[dict[str, Any]]]
    missing: list[str]

    @property
    def fetched_at(self) -> datetime | None:
        try:
            return datetime.fromisoformat(str(self.manifest.get("fetched_at")))
        except ValueError:
            return None

    def age_days(self, now: datetime | None = None) -> float | None:
        fetched = self.fetched_at
        if fetched is None:
            return None
        return ((now or datetime.now(timezone.utc)) - fetched).total_seconds() / 86400


def load(directory: str | Path) -> CveData:
    """Read a folder written by ``update``. Raises ``OSError``/``ValueError`` if it is not one."""
    root = Path(directory).expanduser()
    manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError(f"{root / MANIFEST} is not a zero-harm-ai-probe CVE data manifest")
    by_product: dict[str, list[dict[str, Any]]] = {}
    missing: list[str] = []
    for product in PRODUCTS:
        cves: list[dict[str, Any]] = []
        for cpe in product.cpes:
            path = root / _file_name(cpe)
            if not path.is_file():
                missing.append(cpe)
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            cves.extend(c for c in data.get("cves", []) if isinstance(c, dict))
        by_product[product.key] = cves
    return CveData(root, manifest, by_product, missing)


def _trim(cve: dict[str, Any]) -> dict[str, Any]:
    """Keep what matching and findings need."""
    keep = ("id", "published", "lastModified", "vulnStatus", "descriptions", "metrics", "weaknesses",
            "configurations")
    out = {k: cve[k] for k in keep if k in cve}
    out["descriptions"] = [d for d in out.get("descriptions") or [] if d.get("lang") == "en"]
    return out


Fetch = Callable[[str, dict[str, str]], dict[str, Any]]


def _http_fetch(url: str, headers: dict[str, str]) -> dict[str, Any]:
    request = urllib.request.Request(url, headers={"User-Agent": "zero-harm-ai-probe", **headers})  # noqa: S310
    with urllib.request.urlopen(request, timeout=120) as resp:  # noqa: S310 - fixed https NVD URL
        return json.loads(resp.read().decode("utf-8"))


def update(directory: str | Path, *, api_key: str | None = None, fetch: Fetch | None = None,
           sleep: Callable[[float], None] | None = None, log: Callable[[str], None] = print,
           now: datetime | None = None) -> dict[str, Any]:
    """Download the CVEs of every product in ``PRODUCTS`` from the NVD API into ``directory``.

    Sends only the CPE product names. Writes one file per CPE and a manifest;
    each file is written whole and then renamed, so an interrupted update
    leaves the previous files readable.
    """
    fetch = fetch or _http_fetch
    sleep = sleep or time.sleep
    root = Path(directory).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    headers = {"apiKey": api_key} if api_key else {}
    pause = PAUSE_WITH_KEY if api_key else PAUSE_NO_KEY
    counts: dict[str, int] = {}
    first = True
    for product in PRODUCTS:
        for cpe in product.cpes:
            cves: list[dict[str, Any]] = []
            start = 0
            while True:
                if not first:
                    sleep(pause)
                first = False
                query = urllib.parse.urlencode({"virtualMatchString": f"cpe:2.3:a:{cpe}",
                                                "resultsPerPage": PAGE_SIZE, "startIndex": start})
                page = fetch(f"{NVD_API}?{query}", headers)
                items = page.get("vulnerabilities") or []
                cves.extend(_trim(v["cve"]) for v in items
                            if isinstance(v, dict) and isinstance(v.get("cve"), dict))
                total = int(page.get("totalResults") or 0)
                start += len(items)
                if not items or start >= total:
                    break
            counts[cpe] = len(cves)
            log(f"{product.label} ({cpe}): {len(cves)} CVE(s)")
            _write_json(root / _file_name(cpe), {"cpe": cpe, "cves": cves})
    manifest = {
        "source": NVD_API, "fetched_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
        "products": {p.key: list(p.cpes) for p in PRODUCTS}, "counts": counts,
    }
    _write_json(root / MANIFEST, manifest)
    return manifest


def _write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, path)
