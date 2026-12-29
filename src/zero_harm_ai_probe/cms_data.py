"""Latest releases of WordPress plugins and themes and Drupal modules and themes, kept offline.

The CMS check (``vuln_scan.cms_check``) can say an add-on is behind its
latest release only if it knows that release. nuclei-templates lists the
latest version of about 240 popular WordPress plugins, but nothing for themes
or Drupal. This module downloads that data into a local folder, the same way
``zero_harm_ai_probe.cve_data`` does for CVEs, so scans stay offline and use data
you can date:

- **WordPress plugins and themes**: the wordpress.org API
  (``api.wordpress.org``), the most popular ones by default, plus any named
  on the command line or seen in an earlier report.
- **Drupal modules and themes**: drupal.org's release history
  (``updates.drupal.org/release-history/<project>/current``), for the projects
  named or seen in an earlier report. Drupal's security team marks each
  release that has a known flaw as *Insecure*, and each fix as a *Security
  update*, so a Drupal module can be reported as insecure, not only as old.

``zhai-probe --update-cms-data DIR`` is the only step that goes online.
It sends only add-on names (``contact-form-7``, ``token``), never anything
about a target. Joomla is not covered: its extensions have no public
release-history service, and the Vulnerable Extensions List feed names
extensions only in free text, without machine-readable versions.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET  # noqa: S405 - drupal.org's own XML, parsed without entity expansion
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .cve_data import compare_versions

WP_PLUGINS_API = "https://api.wordpress.org/plugins/info/1.2/"
WP_THEMES_API = "https://api.wordpress.org/themes/info/1.2/"
DRUPAL_HISTORY = "https://updates.drupal.org/release-history/{project}/current"
MANIFEST = "manifest.json"
FILES = {"wordpress-plugin": "wordpress-plugins.json", "wordpress-theme": "wordpress-themes.json",
         "drupal": "drupal-projects.json"}
#: Most popular WordPress plugins and themes fetched by default (pages of 250).
POPULAR_PLUGINS = 1000
POPULAR_THEMES = 250
PAGE = 250
PAUSE = 0.5
#: Releases kept per Drupal project (newest first).
MAX_RELEASES = 60
STALE_DAYS = 30
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}$")

Fetch = Callable[[str], bytes]


def _http_fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "zero-harm-ai-probe"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=60) as resp:  # noqa: S310 - fixed https URLs
        return resp.read(20_000_000)


# --- Reading the folder -----------------------------------------------------------------------


@dataclass
class DrupalProject:
    supported_branches: list[str]
    #: Newest first: ``{"version", "insecure", "security_update"}``.
    releases: list[dict[str, Any]]


@dataclass
class Lookup:
    """What the data says about one installed add-on."""

    latest: str | None = None
    outdated: bool | None = None
    #: Drupal only: the installed release is marked Insecure by drupal.org.
    insecure: bool = False
    #: Drupal only: a newer release in the same branch is a security update.
    security_update: str | None = None
    #: Drupal only: the installed version is in no supported branch.
    unsupported_branch: bool = False


@dataclass
class CmsData:
    directory: Path
    manifest: dict[str, Any]
    wordpress_plugins: dict[str, str] = field(default_factory=dict)
    wordpress_themes: dict[str, str] = field(default_factory=dict)
    drupal: dict[str, DrupalProject] = field(default_factory=dict)

    def age_days(self, now: datetime | None = None) -> float | None:
        try:
            fetched = datetime.fromisoformat(str(self.manifest.get("fetched_at")))
        except ValueError:
            return None
        return ((now or datetime.now(timezone.utc)) - fetched).total_seconds() / 86400

    def knows(self, cms: str, kind: str, name: str) -> bool:
        if cms == "wordpress":
            return name in (self.wordpress_plugins if kind == "plugin" else self.wordpress_themes)
        return cms == "drupal" and name in self.drupal

    def lookup(self, cms: str, kind: str, name: str, version: str | None) -> Lookup | None:
        """``None`` when the data has nothing on this add-on."""
        if cms == "wordpress":
            latest = (self.wordpress_plugins if kind == "plugin" else self.wordpress_themes).get(name)
            if not latest:
                return None
            return Lookup(latest, compare_versions(version, latest) < 0 if version else None)
        if cms != "drupal" or name not in self.drupal:
            return None
        return drupal_lookup(self.drupal[name], version)


def drupal_branch(version: str, branches: Iterable[str]) -> str | None:
    """The supported branch (``8.x-1.``, ``6.3.``) that ``version`` belongs to."""
    matches = [b for b in branches if b and version.startswith(b)]
    return max(matches, key=len) if matches else None


def _drupal_number(version: str) -> str:
    """``8.x-1.11`` -> ``1.11``: the core prefix is not part of the project's own version."""
    return re.sub(r"^\d+\.x-", "", version)


def drupal_lookup(project: DrupalProject, version: str | None) -> Lookup:
    stable = [r for r in project.releases if not re.search(r"-(alpha|beta|rc|dev)", r["version"])]
    newest = stable or project.releases
    latest_any = newest[0]["version"] if newest else None
    if not version:
        return Lookup(latest_any)
    branch = drupal_branch(version, project.supported_branches)
    if branch is None:
        return Lookup(latest_any, True if latest_any else None, unsupported_branch=True)
    in_branch = [r for r in stable if r["version"].startswith(branch)]
    latest = in_branch[0]["version"] if in_branch else latest_any
    installed = next((r for r in project.releases if r["version"] == version), None)
    newer = [r for r in in_branch
             if compare_versions(_drupal_number(r["version"]), _drupal_number(version)) > 0]
    fix = next((r["version"] for r in reversed(newer) if r["security_update"]), None)
    return Lookup(latest, bool(newer), insecure=bool(installed and installed["insecure"]),
                  security_update=fix)


def load(directory: str | Path) -> CmsData:
    """Read a folder written by ``update``. Raises ``OSError``/``ValueError`` if it is not one."""
    root = Path(directory).expanduser()
    manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError(f"{root / MANIFEST} is not a zero-harm-ai-probe CMS data manifest")
    data = CmsData(root, manifest)
    for key, attr in (("wordpress-plugin", "wordpress_plugins"), ("wordpress-theme", "wordpress_themes")):
        path = root / FILES[key]
        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            setattr(data, attr, {str(k): str(v) for k, v in raw.items() if isinstance(v, str)})
    path = root / FILES["drupal"]
    if path.is_file():
        for name, entry in json.loads(path.read_text(encoding="utf-8")).items():
            if isinstance(entry, dict):
                data.drupal[str(name)] = DrupalProject(list(entry.get("supported_branches") or []),
                                                       list(entry.get("releases") or []))
    return data


# --- Updating ---------------------------------------------------------------------------------


def parse_drupal_history(xml_bytes: bytes) -> DrupalProject | None:
    """drupal.org's release-history XML; ``None`` for "No release history was found"."""
    if b"<!DOCTYPE" in xml_bytes[:2000] or b"<!ENTITY" in xml_bytes:
        raise ValueError("unexpected DTD in drupal.org release history")
    root = ET.fromstring(xml_bytes)  # noqa: S314 - DTDs refused above, so no entity expansion
    if root.tag == "error":
        return None
    branches = [b for b in (root.findtext("supported_branches") or "").split(",") if b]
    releases = []
    for rel in root.iter("release"):
        version = (rel.findtext("version") or "").strip()
        if not version or (rel.findtext("status") or "published") != "published":
            continue
        terms = {(t.findtext("value") or "").strip() for t in rel.iter("term")}
        releases.append({"version": version, "insecure": "Insecure" in terms,
                         "security_update": "Security update" in terms})
        if len(releases) >= MAX_RELEASES:
            break
    return DrupalProject(branches, releases)


def _query(base: str, params: dict[str, Any]) -> str:
    return base + "?" + urllib.parse.urlencode(params)


def names_from_report(path: str | Path) -> dict[str, set[str]]:
    """``{"wordpress-plugin": {...}, "wordpress-theme": {...}, "drupal": {...}}`` seen in a report."""
    report = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    groups = report.get("findings") or {}
    records = [r for items in groups.values() for r in items] if isinstance(groups, dict) else list(groups)
    out: dict[str, set[str]] = {k: set() for k in FILES}
    for r in records:
        ev = r.get("evidence") if isinstance(r, dict) else None
        if not isinstance(ev, dict) or ev.get("tool") != "cms-check":
            continue
        cms = str(ev.get("cms") or "").lower()
        for a in ev.get("addons_seen") or []:
            name, kind = str(a.get("name") or ""), str(a.get("kind") or "")
            if not _NAME.match(name):
                continue
            if cms == "wordpress" and kind in ("plugin", "theme"):
                out[f"wordpress-{kind}"].add(name)
            elif cms == "drupal" and kind in ("module", "theme"):
                out["drupal"].add(name)
    return out


def update(directory: str | Path, *, names: dict[str, set[str]] | None = None, fetch: Fetch | None = None,
           sleep: Callable[[float], None] | None = None, log: Callable[[str], None] = print,
           now: datetime | None = None, popular_plugins: int = POPULAR_PLUGINS,
           popular_themes: int = POPULAR_THEMES) -> dict[str, Any]:
    """Download latest releases into ``directory``, keeping what earlier updates stored.

    ``names`` adds add-ons by name (from ``names_from_report`` or the command
    line). Each file is written whole and then renamed.
    """
    fetch = fetch or _http_fetch
    sleep = sleep or time.sleep
    names = names or {}
    root = Path(directory).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    old: dict[str, dict[str, Any]] = {}
    for key, file in FILES.items():
        path = root / file
        old[key] = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    plugins, themes, drupal = dict(old["wordpress-plugin"]), dict(old["wordpress-theme"]), dict(old["drupal"])
    first = True

    def get(url: str) -> bytes:
        nonlocal first
        if not first:
            sleep(PAUSE)
        first = False
        return fetch(url)

    for kind, base, action, key, total, store in (
        ("plugins", WP_PLUGINS_API, "query_plugins", "plugins", popular_plugins, plugins),
        ("themes", WP_THEMES_API, "query_themes", "themes", popular_themes, themes),
    ):
        for page in range(1, (total + PAGE - 1) // PAGE + 1):
            raw = json.loads(get(_query(base, {"action": action, "request[browse]": "popular",
                                               "request[per_page]": PAGE, "request[page]": page})))
            items = raw.get(key) or []
            for item in items:
                slug, version = str(item.get("slug") or ""), item.get("version")
                if _NAME.match(slug) and isinstance(version, str):
                    store[slug] = version
            if not items:
                break
        log(f"WordPress popular {kind}: {len(store)} known")

    for key, base, action, store in (("wordpress-plugin", WP_PLUGINS_API, "plugin_information", plugins),
                                     ("wordpress-theme", WP_THEMES_API, "theme_information", themes)):
        for slug in sorted(n for n in names.get(key, set()) if _NAME.match(n) and n not in store):
            try:
                info = json.loads(get(_query(base, {"action": action, "request[slug]": slug})))
            except (OSError, ValueError):
                info = {}
            if isinstance(info, dict) and isinstance(info.get("version"), str):
                store[slug] = info["version"]
            else:
                log(f"{key} {slug}: not on wordpress.org (paid or custom); no release data")

    for project in sorted(n for n in names.get("drupal", set()) if _NAME.match(n)):
        try:
            parsed = parse_drupal_history(get(DRUPAL_HISTORY.format(project=urllib.parse.quote(project))))
        except (OSError, ValueError, ET.ParseError) as exc:
            log(f"drupal {project}: release history not read ({exc})")
            continue
        if parsed is None:
            log(f"drupal {project}: not on drupal.org (custom module?); no release data")
            continue
        drupal[project] = {"supported_branches": parsed.supported_branches, "releases": parsed.releases}
    if names.get("drupal"):
        log(f"Drupal projects: {len(drupal)} known")

    for key, data in (("wordpress-plugin", plugins), ("wordpress-theme", themes), ("drupal", drupal)):
        _write_json(root / FILES[key], data)
    manifest = {
        "sources": [WP_PLUGINS_API, WP_THEMES_API, DRUPAL_HISTORY],
        "fetched_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
        "counts": {"wordpress-plugin": len(plugins), "wordpress-theme": len(themes), "drupal": len(drupal)},
    }
    _write_json(root / MANIFEST, manifest)
    return manifest


def _write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)
