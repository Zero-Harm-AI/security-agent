"""CMS checks: WordPress, Drupal and Joomla sites (part of the vulnscan phase, roadmap E2).

Most of the risk on a CMS site is in its plugins (WordPress), modules
(Drupal) and extensions (Joomla), not in the core: hosts usually keep the core
current but often leave the add-ons to the site owner. From outside, the
checks can only see the add-ons that leave a public trace, so findings say
"plugins seen", never "all plugins".

The check runs in two steps, and the second only on sites where a CMS was
found:

1. **Detect.** One GET of each web service's start page (following at most
   two redirects on the same origin). A CMS counts as found when the page or
   headers name it (``<meta name="generator">``, ``X-Generator``,
   ``X-Drupal-Cache``, WordPress's ``api.w.org`` link) or at least two of its
   typical paths appear (``/wp-content/``, ``/sites/default/files/``,
   ``/media/system/js/`` and so on). Sites with no CMS get no further request.
2. **Check, on CMS sites only** (GET only, at most ``cms_max_requests`` per
   site, at the engagement's rate, to the pinned address):

   - *Core version*: the generator tag, WordPress's feed, Drupal's
     ``CHANGELOG.txt``, Joomla's ``joomla.xml`` manifest. Matched against the
     local NVD data (``cve_data``) when it is set.
   - *Plugins, modules, themes seen*: names in the page's asset paths; for
     WordPress the version from each plugin's ``readme.txt`` and theme's
     ``style.css``, and (``cms_probe_plugins``) the ``readme.txt`` of the
     popular plugins nuclei-templates lists, compared with the latest release
     it records (``helpers/wordpress/plugins/<slug>.txt``).
   - *Exposed pages*: login pages, an installer that was never finished,
     XML-RPC, version files, debug logs, configuration backups, directory
     listings. Bodies are only matched, never stored.
   - *User listing*: WordPress's REST API and ``?author=N`` redirects,
     Drupal's JSON:API and user pages.

   Then (``cms_nuclei``) nuclei runs only the templates in the local
   nuclei-templates folder that were written for the add-ons found, through
   the same scoped proxy as the CVE scan (high impact, step
   ``nuclei_cms_scan``).

The pages are target content. They decide only which name goes into a fixed
path pattern (``/wp-content/plugins/<name>/readme.txt``); names must match a
strict pattern, requests stay on the pinned origin, and the number of names
is capped.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from .. import cve_data
from ..approval import ActionRequest
from ..pinned_http import Endpoint, PinnedClient, Response
from .base import Finding

if TYPE_CHECKING:
    from ..config import VulnScan
    from .vuln_scan import ScanTarget, VulnScanComponent

CMS_LABELS = {"wordpress": "WordPress", "drupal": "Drupal", "joomla": "Joomla"}
MAX_REDIRECTS = 2
#: Add-ons read from one page; more are listed by name only.
MAX_COMPONENTS = 40
MAX_USERS = 10
MAX_TEMPLATES = 300
_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}"
_NAME_RE = re.compile(rf"^{_NAME}$")
_VERSION_RE = re.compile(r"^\d[\w.+-]{0,30}$")

# --- Detection signals ----------------------------------------------------------------------

_GENERATOR = re.compile(r"""<meta[^>]+name=["']generator["'][^>]*content=["']([^"']{1,200})["']""", re.I)
_GENERATOR_REV = re.compile(r"""<meta[^>]+content=["']([^"']{1,200})["'][^>]*name=["']generator["']""", re.I)
_PATH_SIGNALS = {
    "wordpress": ("/wp-content/", "/wp-includes/", "/wp-json/", "wp-emoji-release"),
    "drupal": ("/sites/default/files/", "drupal-settings-json", "data-drupal-", "/core/misc/drupal.js",
               "drupalSettings", "Drupal.settings"),
    "joomla": ("/media/system/js/", "/media/jui/", "/components/com_", "/templates/cassiopeia/",
               "joomla-script-options", "/media/templates/site/"),
}


def _generators(html: str) -> list[str]:
    return _GENERATOR.findall(html) + _GENERATOR_REV.findall(html)


def detect(headers: dict[str, str], html: str) -> tuple[str | None, list[str]]:
    """``(cms key or None, signals seen)`` for one start page."""
    signals: dict[str, list[str]] = {k: [] for k in CMS_LABELS}
    for gen in _generators(html):
        g = gen.lower()
        for key in CMS_LABELS:
            if key in g:
                signals[key].append(f"generator: {gen[:80]}")
    xgen = headers.get("x-generator", "").lower()
    for key in CMS_LABELS:
        if key in xgen:
            signals[key].append(f"X-Generator: {headers['x-generator'][:80]}")
    if headers.get("x-drupal-cache") or headers.get("x-drupal-dynamic-cache"):
        signals["drupal"].append("X-Drupal-Cache header")
    if "api.w.org" in headers.get("link", ""):
        signals["wordpress"].append("Link: api.w.org")
    strong = {k for k, v in signals.items() if v}
    for key, paths in _PATH_SIGNALS.items():
        for path in paths:
            if path in html:
                signals[key].append(f"page mentions {path}")
    ranked = sorted(CMS_LABELS, key=lambda k: (k not in strong, -len(signals[k])))
    best = ranked[0]
    if best in strong or len(signals[best]) >= 2:
        return best, signals[best]
    return None, []


# --- Versions -------------------------------------------------------------------------------

_WP_GENERATOR = re.compile(r"WordPress\s+(\d[\d.]*)", re.I)
_WP_FEED = re.compile(r"wordpress\.org/\?v=(\d[\d.]*)", re.I)
_WP_EMOJI = re.compile(r"wp-emoji-release\.min\.js\?ver=(\d[\d.]*)")
_DRUPAL_GENERATOR = re.compile(r"Drupal\s+(\d+)", re.I)
_DRUPAL_CHANGELOG = re.compile(r"^\s*Drupal\s+(\d+\.\d+(?:\.\d+)?)\b", re.M)
_JOOMLA_XML = re.compile(r"<version>\s*(\d[\d.]*)\s*</version>", re.I)
_STABLE_TAG = re.compile(r"(?im)^\s*Stable tag:\s*([\w.-]+)")
_README_TITLE = re.compile(r"^\s*===.+===", re.M)
_STYLE_VERSION = re.compile(r"(?im)^\s*Version:\s*([\w.-]+)")
_INFO_YML_VERSION = re.compile(r"""(?m)^version:\s*['"]?([\w.+-]+)['"]?""")


def _version(raw: str | None) -> str | None:
    if raw and _VERSION_RE.match(raw.strip()):
        return raw.strip()
    return None


# --- Add-ons in page paths ------------------------------------------------------------------

_ADDON_PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    "wordpress": (
        ("plugin", re.compile(rf"/wp-content/plugins/({_NAME})/")),
        ("theme", re.compile(rf"/wp-content/themes/({_NAME})/")),
    ),
    "drupal": (
        ("module", re.compile(rf"(?<!/core)/modules/(?:contrib/|custom/)?({_NAME})/")),
        ("theme", re.compile(rf"(?<!/core)/themes/(?:contrib/|custom/)?({_NAME})/")),
    ),
    "joomla": (
        ("component", re.compile(r"/components/(com_[a-z0-9_]{1,60})/")),
        ("module", re.compile(r"/modules/(mod_[a-z0-9_]{1,60})/")),
        ("template", re.compile(rf"/templates/({_NAME})/")),
    ),
}
_DRUPAL_PATH = re.compile(rf"((?<!/core)/(?:modules|themes)/(?:contrib/|custom/)?({_NAME}))/")


@dataclass
class Addon:
    kind: str
    name: str
    version: str | None = None
    latest: str | None = None
    seen_in: list[str] = field(default_factory=list)
    path: str = ""

    @property
    def outdated(self) -> bool | None:
        if not (self.version and self.latest):
            return None
        return cve_data.compare_versions(self.version, self.latest) < 0

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind, "name": self.name, "version": self.version,
                               "seen_in": self.seen_in[:3]}
        if self.latest:
            out["latest"] = self.latest
            out["outdated"] = self.outdated
        return out


def addons_in_page(cms: str, html: str) -> list[Addon]:
    """Plugins, modules, themes and templates whose asset paths appear in the page."""
    found: dict[tuple[str, str], Addon] = {}
    for kind, pattern in _ADDON_PATTERNS[cms]:
        for name in pattern.findall(html):
            key = (kind, name.lower())
            if key not in found and len(found) < MAX_COMPONENTS:
                found[key] = Addon(kind, name.lower(), seen_in=["start page"])
    if cms == "drupal":
        for path, name in _DRUPAL_PATH.findall(html):
            for kind in ("module", "theme"):
                a = found.get((kind, name.lower()))
                if a and not a.path and f"/{kind}s/" in path:
                    a.path = path
    return list(found.values())


# --- Exposed pages and user listing ---------------------------------------------------------


@dataclass(frozen=True)
class PageCheck:
    path: str
    title: str
    #: Regex the body must match (case-insensitive) for a 200 to count.
    body: str
    #: Regex that, when it matches, means the page is fine (an installer that says "already installed").
    unless: str = ""
    taxonomy: tuple[str, ...] = ("OWASP-A02",)
    severity: str = "medium"
    note: str = ""
    statuses: tuple[int, ...] = (200,)


PAGES: dict[str, tuple[PageCheck, ...]] = {
    "wordpress": (
        PageCheck("wp-login.php", "login page is reachable from the scanned network", r"user_login|loginform",
                  taxonomy=("OWASP-A07",), severity="info",
                  note="Fine for many sites. Limit it (IP allowlist, MFA, rate limiting) if only staff "
                       "log in."),
        PageCheck("xmlrpc.php", "XML-RPC is enabled", r"XML-RPC server accepts POST requests only",
                  statuses=(200, 405), taxonomy=("OWASP-A02", "OWASP-A07"), severity="low",
                  note="XML-RPC allows many password guesses per request and pingback requests to other "
                       "hosts. Disable it unless an app needs it."),
        PageCheck("readme.html", "readme.html shows the WordPress version", r"WordPress", severity="info"),
        PageCheck("wp-admin/install.php", "installer is open (the site was never set up)",
                  r"<form[^>]+setup|language-chooser|wp-install", unless=r"already installed",
                  severity="critical",
                  note="Anyone who finishes the installer controls the site and can run code on it."),
        PageCheck("wp-content/debug.log", "debug log is public", r"PHP (?:Notice|Warning|Fatal|Deprecated)",
                  severity="high", note="Debug logs can show file paths, queries and secrets."),
        PageCheck("wp-config.php.bak", "configuration backup is public", r"DB_PASSWORD", severity="critical",
                  taxonomy=("OWASP-A02", "OWASP-A04"),
                  note="The file holds the database password and secret keys. Rotate them."),
        PageCheck("wp-config.php~", "configuration backup is public", r"DB_PASSWORD", severity="critical",
                  taxonomy=("OWASP-A02", "OWASP-A04"),
                  note="The file holds the database password and secret keys. Rotate them."),
        PageCheck("wp-content/uploads/", "uploads folder lists its files", r"<title>Index of",
                  severity="low"),
    ),
    "drupal": (
        PageCheck("user/login", "login page is reachable from the scanned network",
                  r"user-login-form|edit-name", taxonomy=("OWASP-A07",), severity="info",
                  note="Fine for many sites. Limit it if only staff log in."),
        PageCheck("user/register", "anyone can register an account", r"user-register-form",
                  taxonomy=("OWASP-A07",), severity="low",
                  note="Check that this is intended and that new accounts get no extra rights."),
        PageCheck("core/install.php", "installer is open (the site was never set up)",
                  r"install_select_language|Choose language|install-select", unless=r"already installed",
                  severity="critical", note="Anyone who finishes the installer controls the site."),
        PageCheck("CHANGELOG.txt", "CHANGELOG.txt shows the Drupal version", r"^\s*Drupal \d",
                  severity="info"),
        PageCheck("sites/default/files/", "files folder lists its contents", r"<title>Index of",
                  severity="low"),
        PageCheck("sites/default/settings.php.bak", "configuration backup is public",
                  r"\$databases|hash_salt", severity="critical", taxonomy=("OWASP-A02", "OWASP-A04"),
                  note="The file holds the database password and the hash salt. Rotate them."),
    ),
    "joomla": (
        PageCheck("administrator/", "administrator login is reachable from the scanned network",
                  r"mod-login-username|form-login|name=\"username\"", taxonomy=("OWASP-A07",),
                  severity="info", note="Limit /administrator/ (IP allowlist, MFA) if only staff log in."),
        PageCheck("installation/index.php", "installer folder is still present", r"Joomla",
                  severity="high", note="Delete the installation folder."),
        PageCheck("administrator/manifests/files/joomla.xml", "joomla.xml shows the Joomla version",
                  r"<version>", severity="info"),
        PageCheck("configuration.php.bak", "configuration backup is public", r"class JConfig",
                  severity="critical", taxonomy=("OWASP-A02", "OWASP-A04"),
                  note="The file holds the database password and the secret. Rotate them."),
        PageCheck("configuration.php~", "configuration backup is public", r"class JConfig",
                  severity="critical", taxonomy=("OWASP-A02", "OWASP-A04"),
                  note="The file holds the database password and the secret. Rotate them."),
        PageCheck("images/", "images folder lists its files", r"<title>Index of", severity="low"),
    ),
}

_AUTHOR_LOCATION = re.compile(rf"/author/({_NAME})/?")
#: With plain permalinks ``/?author=N`` is not redirected; the archive's body
#: classes name the author (``archive author author-<slug> author-<N>``).
_BODY_CLASS = re.compile(r"""<body[^>]*\bclass=["']([^"']{0,2000})["']""", re.I)
_AUTHOR_CLASS = re.compile(rf"(?<![\w-])author-({_NAME})(?![\w-])")
_SEVERITY_LINE = re.compile(r"(?m)^\s+severity:\s*([A-Za-z]+)")


def author_from_archive(html: str) -> str | None:
    """The author slug in an author archive's ``<body class>``, if any."""
    m = _BODY_CLASS.search(html)
    if not m or "author" not in m.group(1).split():
        return None
    for name in _AUTHOR_CLASS.findall(m.group(1)):
        if not name.isdigit():
            return name
    return None


def template_meta(path: Path) -> tuple[str, set[str]]:
    """A template's severity and tags, read from its text (``unknown`` and no tags if absent)."""
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return "unknown", set()
    sev = _SEVERITY_LINE.search(text)
    tags = _TAGS_LINE.search(text)
    return ((sev.group(1).lower() if sev else "unknown"),
            {t.strip().lower() for t in tags.group(1).split(",")} if tags else set())
_DRUPAL_USER_TITLE = re.compile(r"<title>\s*([^<|]{1,80}?)\s*\|", re.I)


def popular_plugins(templates: Path) -> dict[str, str]:
    """``slug -> latest version`` from nuclei-templates' ``helpers/wordpress/plugins/<slug>.txt``."""
    folder = templates / "helpers" / "wordpress" / "plugins"
    out: dict[str, str] = {}
    if not folder.is_dir():
        return out
    for path in sorted(folder.glob("*.txt")):
        slug = path.stem.lower()
        if not _NAME_RE.match(slug):
            continue
        try:
            latest = path.read_text(errors="replace").strip().splitlines()
        except OSError:
            continue
        out[slug] = (_version(latest[0]) if latest else None) or ""
    return out


def template_needles(cms: str, addon: Addon) -> list[str]:
    """Strings a nuclei template for ``addon`` contains in its request paths."""
    n = addon.name
    if cms == "wordpress":
        return [f"/wp-content/{'plugins' if addon.kind == 'plugin' else 'themes'}/{n}/"]
    if cms == "drupal":
        return [f"/modules/{n}/", f"/modules/contrib/{n}/"] if addon.kind == "module" else \
               [f"/themes/{n}/", f"/themes/contrib/{n}/"]
    if addon.kind == "component":
        return [f"option={n}&", f"option={n}\"", f"/components/{n}/"]
    if addon.kind == "module":
        return [f"/modules/{n}/"]
    return [f"/templates/{n}/"]


_TAGS_LINE = re.compile(r"(?m)^\s*tags:\s*([^\n]+)")
#: Template tags that are not add-on names, so an add-on with such a name is matched by path only.
_GENERIC_TAGS = {"cve", "wp", "wordpress", "wp-plugin", "wp-theme", "drupal", "joomla", "cms", "xss", "sqli",
                 "lfi", "rce", "vuln", "tech", "panel", "login", "exposure", "listing", "config", "backup",
                 "admin", "api", "search", "theme", "plugin", "core", "system", "user"}


def select_templates(templates: Path, cms: str, addons: list[Addon]) -> dict[str, list[str]]:
    """``relative template path -> add-ons`` for the http templates written for the add-ons found.

    A template counts when it is tagged with the CMS and either requests the
    add-on's own path or carries the add-on's name as a tag.
    """
    needles = {needle: f"{a.kind} {a.name}" for a in addons for needle in template_needles(cms, a)}
    out: dict[str, list[str]] = {}
    root = templates / "http"
    if not needles or not root.is_dir():
        return out
    by_tag = {a.name: f"{a.kind} {a.name}" for a in addons if a.name not in _GENERIC_TAGS}
    for path in sorted(root.rglob("*.yaml")):
        # technologies/: version detection, which the check already does itself.
        if path.is_symlink() or path.relative_to(root).parts[0] == "technologies":
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        if "helpers/" in text:
            continue  # reads a payload file from the templates folder; the copy has none
        m = _TAGS_LINE.search(text)
        tags = {t.strip().lower() for t in m.group(1).split(",")} if m else set()
        if cms not in tags:
            continue
        hits = sorted({who for needle, who in needles.items() if needle in text}
                      | {who for name, who in by_tag.items() if name in tags})
        if hits:
            out[str(path.relative_to(templates))] = hits
            if len(out) >= MAX_TEMPLATES:
                break
    return out


# --- The check ------------------------------------------------------------------------------


class _Budget(Exception):
    """The site's request cap is used up, or the time window closed."""


@dataclass
class Site:
    target: ScanTarget
    client: PinnedClient
    base: str
    cms: str
    signals: list[str]
    page: Response
    requests: int = 1
    partial: str | None = None
    version: str | None = None
    version_from: str = ""
    addons: list[Addon] = field(default_factory=list)


class CmsCheck:
    """Detect WordPress, Drupal and Joomla, then check only the sites where one was found."""

    what = "CMS check"

    def __init__(self, component: VulnScanComponent, vs: VulnScan, targets: list[ScanTarget]) -> None:
        self.c = component
        self.vs = vs
        self.targets = targets

    def _incomplete(self, target: ScanTarget, reason: str, cms: str | None = None) -> None:
        """Earlier findings of this site's CMS check were not looked for again."""
        labels = [CMS_LABELS[cms]] if cms else list(CMS_LABELS.values())
        names = "|".join(re.escape(lab) for lab in labels)
        titles = f"(?:{names}) .*" + re.escape(f" on {target.url}") + "$"
        self.c.mark_incomplete(titles, f"{self.what} of {target.url}: {reason}", target=target.host)

    # --- Requests ---------------------------------------------------------------------

    def _get(self, site: Site, path: str) -> Response | None:
        if site.requests >= self.vs.cms_max_requests:
            site.partial = f"request cap ({self.vs.cms_max_requests}) reached"
            raise _Budget
        if not self.c.scope.in_time_window():
            site.partial = "time window closed"
            raise _Budget
        site.requests += 1
        try:
            return site.client.request("GET", site.base + path.lstrip("/"))
        except (OSError, ValueError) as exc:
            self.c.logger.info("vulnscan: CMS check %s%s failed: %s", site.target.url, path, exc)
            return None

    def _start_page(self, client: PinnedClient, target: ScanTarget) -> tuple[Response | None, str, int]:
        """GET the start page, following at most two redirects on the same origin."""
        path = urlsplit(target.url).path or "/"
        sent = 0
        for _ in range(MAX_REDIRECTS + 1):
            sent += 1
            try:
                resp = client.request("GET", path)
            except (OSError, ValueError) as exc:
                self.c.logger.info("vulnscan: CMS check could not read %s: %s", target.url, exc)
                return None, path, sent
            location = resp.headers.get("location", "")
            if resp.status not in (301, 302, 303, 307, 308) or not location:
                return resp, path, sent
            nxt = urlsplit(location)
            here = target.endpoint
            if nxt.netloc and (nxt.scheme != here.scheme or (nxt.hostname or "").lower() != here.host.lower()
                               or (nxt.port or (443 if nxt.scheme == "https" else 80)) != here.port):
                return resp, path, sent  # another origin: not followed
            path = (nxt.path or "/") if nxt.path.startswith("/") else path.rsplit("/", 1)[0] + "/" + nxt.path
        return resp, path, sent

    # --- Steps ------------------------------------------------------------------------

    def run(self) -> list[Finding]:
        c = self.c
        if not self.targets:
            return []
        hosts = list(dict.fromkeys(t.host for t in self.targets))
        detect_req = ActionRequest(
            phase=c.phase, target=", ".join(hosts),
            description=(f"CMS check: one GET of the start page of each of {len(self.targets)} web "
                         "service(s) "
                         f"({', '.join(t.url for t in self.targets)}) to see whether it runs WordPress, "
                         "Drupal or Joomla, at the pinned addresses and the engagement's rate."),
            high_impact=False, permitted=c.config.permissions.active_scanning, targets=tuple(hosts),
        )
        if not c.approval.request(detect_req):
            c.logger.info("vulnscan: skipped the CMS check (not approved)")
            for t in self.targets:
                self._incomplete(t, "not approved")
            return []
        findings: list[Finding] = []
        sites: list[Site] = []
        no_cms: list[str] = []
        for t in self.targets:
            addresses, new = c.pin_host(t.host)
            findings += new
            if not addresses:
                self._incomplete(t, "no address passed the scope check")
                continue
            e = t.endpoint
            client = PinnedClient(Endpoint(e.scheme, e.host, e.port, "/"), addresses, c._limiter, timeout=20)
            page, path, sent = self._start_page(client, t)
            if page is None:
                self._incomplete(t, "the start page could not be read")
            if page is None or page.status >= 400:
                no_cms.append(t.url)
                continue
            html = page.body[:2_000_000].decode("utf-8", "replace")
            cms, signals = detect(page.headers, html)
            if cms is None:
                no_cms.append(t.url)
                continue
            base = path if path.endswith("/") else path.rsplit("/", 1)[0] + "/"
            c.logger.info("vulnscan: %s looks like %s (%s)", t.url, CMS_LABELS[cms], "; ".join(signals[:3]))
            sites.append(Site(t, client, base, cms, signals, page, requests=sent))
        if not sites:
            c.logger.info("vulnscan: no WordPress, Drupal or Joomla site found; CMS checks skipped")
            return findings + [Finding(
                phase=c.phase, target=", ".join(hosts),
                title=f"{self.what}: no WordPress, Drupal or Joomla site found on {len(self.targets)} web "
                      "service(s); CMS checks skipped",
                confidence="lead", evidence={"checked": [t.url for t in self.targets], "no_cms": no_cms})]

        cms_hosts = list(dict.fromkeys(s.target.host for s in sites))
        probe = (f" and the readme.txt of up to {len(self._popular())} popular WordPress plugins"
                 if self.vs.cms_probe_plugins and any(s.cms == "wordpress" for s in sites) else "")
        check_req = ActionRequest(
            phase=c.phase, target=", ".join(cms_hosts),
            description=(
                "CMS check on the sites where a CMS was found: "
                + ", ".join(f"{s.target.url} ({CMS_LABELS[s.cms]})" for s in sites)
                + ". GET requests only: version files, the plugins/modules/themes the pages show"
                + probe + ", well-known exposed pages (login, installer, XML-RPC, logs, configuration "
                "backups, directory listings) and user listing. At most "
                f"{self.vs.cms_max_requests} requests per site at the engagement's rate."),
            high_impact=False, permitted=c.config.permissions.active_scanning, targets=tuple(cms_hosts),
        )
        if not c.approval.request(check_req):
            c.logger.info("vulnscan: skipped the CMS checks of %s (not approved)", ", ".join(cms_hosts))
            for site in sites:
                self._incomplete(site.target, "not approved", site.cms)
            return findings
        for site in sites:
            findings += self._check_site(site)
        if self.vs.cms_nuclei:
            findings += self._nuclei(sites)
        return findings

    def _popular(self) -> dict[str, str]:
        if not hasattr(self, "_popular_cache"):
            self._popular_cache = popular_plugins(Path(self.vs.templates).expanduser()) \
                if self.vs.templates.strip() else {}
        return self._popular_cache

    def _check_site(self, site: Site) -> list[Finding]:
        html = site.page.body[:2_000_000].decode("utf-8", "replace")
        site.addons = addons_in_page(site.cms, html)
        out: list[Finding] = []
        try:
            self._core_version(site, html)
            self._addon_versions(site)
            if site.cms == "wordpress" and self.vs.cms_probe_plugins:
                self._probe_popular(site)
            out += self._pages(site)
            out += self._users(site)
        except _Budget:
            self.c.logger.warning("vulnscan: CMS check of %s stopped: %s", site.target.url, site.partial)
            self._incomplete(site.target, f"stopped early: {site.partial}", site.cms)
        return self._site_findings(site) + out

    def _core_version(self, site: Site, html: str) -> None:
        def take(version: str | None, source: str) -> bool:
            v = _version(version)
            if v:
                site.version, site.version_from = v, source
            return bool(v)

        gens = " ".join(_generators(html))
        if site.cms == "wordpress":
            m = _WP_GENERATOR.search(gens)
            if m and take(m.group(1), "generator tag on the start page"):
                return
            resp = self._get(site, "feed/")
            m = _WP_FEED.search(resp.body.decode("utf-8", "replace")) if resp and resp.status == 200 else None
            if m and take(m.group(1), "generator in /feed/"):
                return
            m = _WP_EMOJI.search(html)
            if m:
                take(m.group(1), "wp-emoji script version on the start page")
        elif site.cms == "drupal":
            for path in ("core/CHANGELOG.txt", "CHANGELOG.txt"):
                resp = self._get(site, path)
                if resp and resp.status == 200:
                    m = _DRUPAL_CHANGELOG.search(resp.body[:4096].decode("utf-8", "replace"))
                    if m and take(m.group(1), f"/{path}"):
                        return
            m = _DRUPAL_GENERATOR.search(gens + " " + site.page.headers.get("x-generator", ""))
            if m:
                site.version_from = f"major version {m.group(1)} only (generator)"
        else:
            for path in ("administrator/manifests/files/joomla.xml", "language/en-GB/langmetadata.xml",
                         "language/en-GB/en-GB.xml"):
                resp = self._get(site, path)
                if resp and resp.status == 200:
                    m = _JOOMLA_XML.search(resp.body[:8192].decode("utf-8", "replace"))
                    if m and take(m.group(1), f"/{path}"):
                        return

    def _addon_versions(self, site: Site) -> None:
        popular = self._popular()
        for a in site.addons:
            if site.cms == "wordpress":
                if a.kind == "plugin":
                    a.latest = popular.get(a.name) or None
                    resp = self._get(site, f"wp-content/plugins/{a.name}/readme.txt")
                    m = _STABLE_TAG.search(resp.body[:65536].decode("utf-8", "replace")) \
                        if resp and resp.status == 200 else None
                    if m:
                        a.version = _version(m.group(1))
                        a.seen_in.append("readme.txt")
                else:
                    resp = self._get(site, f"wp-content/themes/{a.name}/style.css")
                    m = _STYLE_VERSION.search(resp.body[:8192].decode("utf-8", "replace")) \
                        if resp and resp.status == 200 else None
                    if m:
                        a.version = _version(m.group(1))
                        a.seen_in.append("style.css")
            elif site.cms == "drupal" and a.path:
                resp = self._get(site, f"{a.path.lstrip('/')}/{a.name}.info.yml")
                m = _INFO_YML_VERSION.search(resp.body[:8192].decode("utf-8", "replace")) \
                    if resp and resp.status == 200 else None
                if m:
                    a.version = _version(m.group(1))
                    a.seen_in.append(f"{a.name}.info.yml")

    def _probe_popular(self, site: Site) -> None:
        seen = {a.name for a in site.addons if a.kind == "plugin"}
        for slug, latest in self._popular().items():
            if slug in seen:
                continue
            resp = self._get(site, f"wp-content/plugins/{slug}/readme.txt")
            if not resp or resp.status != 200:
                continue
            text = resp.body[:65536].decode("utf-8", "replace")
            m = _STABLE_TAG.search(text)
            if not (m or _README_TITLE.search(text)):
                continue  # a catch-all 200 page, not a readme
            site.addons.append(Addon("plugin", slug, _version(m.group(1)) if m else None, latest or None,
                                     ["readme.txt (popular-plugin probe)"]))

    def _finding(self, site: Site, title: str, **kw: Any) -> Finding:
        return Finding(phase=self.c.phase, target=site.target.host,
                       title=f"{CMS_LABELS[site.cms]} {title} on {site.target.url}", **kw)

    def _pages(self, site: Site) -> list[Finding]:
        out: list[Finding] = []
        for check in PAGES[site.cms]:
            resp = self._get(site, check.path)
            if not resp or resp.status not in check.statuses:
                continue
            text = resp.body[:262144].decode("utf-8", "replace")
            if not re.search(check.body, text, re.I | re.M):
                continue
            if check.unless and re.search(check.unless, text, re.I):
                continue
            parts = urlsplit(site.target.url)
            url = f"{parts.scheme}://{parts.netloc}{site.base}{check.path}"
            self.c.logger.info("vulnscan: %s %s: %s", CMS_LABELS[site.cms], url, check.title)
            out.append(self._finding(
                site, f"{check.title} ({'/' + check.path})", confidence="lead", taxonomy=list(check.taxonomy),
                evidence={"tool": "cms-check", "cms": CMS_LABELS[site.cms], "url": url, "status": resp.status,
                          "severity": check.severity, "note": check.note or None,
                          "body_stored": False}))
        return out

    def _users(self, site: Site) -> list[Finding]:
        names: list[str] = []
        sources: list[str] = []
        if site.cms == "wordpress":
            # Pretty permalinks serve the REST API at /wp-json/, plain ones only at ?rest_route=.
            for path in ("wp-json/wp/v2/users", "?rest_route=/wp/v2/users"):
                resp = self._get(site, path)
                found = [str(item.get("slug") or "") for item in _json_list(resp)]
                found = [x for x in found if _NAME_RE.match(x)]
                if found:
                    names += [x for x in found if x not in names]
                    sources.append("/" + path)
                    break
            for n in range(1, 4):
                resp = self._get(site, f"?author={n}")
                if not resp:
                    continue
                m = _AUTHOR_LOCATION.search(resp.headers.get("location", ""))
                name = m.group(1) if m and resp.status in (301, 302, 307, 308) else None
                source = "/?author=N redirects"
                if name is None and resp.status == 200:
                    name = author_from_archive(resp.body[:262144].decode("utf-8", "replace"))
                    source = "/?author=N archive pages"
                if name:
                    if name not in names:
                        names.append(name)
                    if source not in sources:
                        sources.append(source)
        elif site.cms == "drupal":
            resp = self._get(site, "jsonapi/user/user")
            data = _json(resp)
            for item in (data.get("data") if isinstance(data, dict) else None) or []:
                attrs = item.get("attributes") if isinstance(item, dict) else None
                name = str((attrs or {}).get("name") or (attrs or {}).get("display_name") or "")[:80]
                if name and name not in names:
                    names.append(name)
            if names:
                sources.append("/jsonapi/user/user")
            resp = self._get(site, "user/1")
            if resp and resp.status == 200:
                m = _DRUPAL_USER_TITLE.search(resp.body[:65536].decode("utf-8", "replace"))
                if m:
                    if m.group(1) not in names:
                        names.append(m.group(1))
                    sources.append("/user/1 profile page")
        if not names:
            return []
        self.c.logger.info("vulnscan: %s on %s lists %d user name(s)", CMS_LABELS[site.cms], site.target.url,
                           len(names))
        return [self._finding(
            site, f"user names can be listed ({', '.join(sources)}): {len(names)} user(s)", confidence="lead",
            taxonomy=["OWASP-A07"],
            evidence={"tool": "cms-check", "cms": CMS_LABELS[site.cms], "from": sources,
                      "users": names[:MAX_USERS], "count": len(names),
                      "note": "These are login-name candidates for password guessing. Hide them (disable the "
                              "REST users endpoint or author archives for anonymous visitors) and make sure "
                              "logins are rate limited."})]

    def _site_findings(self, site: Site) -> list[Finding]:
        label = CMS_LABELS[site.cms]
        kinds = sorted({a.kind for a in site.addons})
        evidence: dict[str, Any] = {
            "tool": "cms-check", "cms": label, "url": site.target.url, "detected_by": site.signals[:5],
            "core_version": site.version, "core_version_from": site.version_from or None,
            "addons_seen": [a.as_dict() for a in site.addons], "requests": site.requests,
            "note": (f"Lists the {' and '.join(k + 's' for k in kinds) or 'add-ons'} seen from outside, "
                     "not all "
                     "that are installed: add-ons that leave no trace in public pages stay hidden. A full "
                     "list needs an admin login or the site owner."),
        }
        if site.partial:
            evidence["stopped"] = site.partial
        version = f" {site.version}" if site.version else " (version not visible)"
        out = [self._finding(
            site, f"site found: {label}{version}, {len(site.addons)} add-on(s) seen"
                  + (" (partial)" if site.partial else ""),
            confidence="inconclusive" if site.partial else "lead", evidence=evidence)]
        outdated = [a for a in site.addons if a.outdated]
        if outdated:
            out.append(self._finding(
                site, f"{len(outdated)} add-on(s) seen are behind the latest release", confidence="lead",
                taxonomy=["OWASP-A03"],
                evidence={"tool": "cms-check", "cms": label, "outdated": [a.as_dict() for a in outdated],
                          "note": "Latest releases are as recorded by the local nuclei-templates folder; "
                                  "update that folder for current data. The readme's Stable tag can differ "
                                  "from the installed version."}))
        out += self._core_cves(site)
        return out

    def _core_cves(self, site: Site) -> list[Finding]:
        if not (site.version and self.vs.cve_data.strip()):
            return []
        try:
            data = cve_data.load(self.vs.cve_data)
        except (OSError, ValueError) as exc:
            self.c.logger.warning("vulnscan: CVE data in %s could not be read: %s", self.vs.cve_data, exc)
            return []
        product = cve_data.BY_KEY[site.cms]
        if not data.by_product.get(site.cms):
            return [self._finding(
                site, f"{site.version}: no CVE data for {product.label} (run --update-cve-data)",
                confidence="inconclusive", evidence={"cve_data": self.vs.cve_data, "missing": data.missing})]
        hits = cve_data.match(data.by_product[site.cms], site.cms, site.version)
        if not hits:
            return []
        worst = hits[0]
        return [self._finding(
            site, f"{site.version}: {len(hits)} known CVE(s) for this core version", confidence="lead",
            taxonomy=["OWASP-A03"],
            evidence={"tool": "cms-check", "product": product.label, "version": site.version,
                      "version_from": site.version_from, "highest_cvss": worst["cvss"],
                      "highest_severity": worst["severity"] or "unknown",
                      "cves": hits[:cve_data.MAX_CVES_LISTED],
                      "note": "Matched by version only. Hosts sometimes back-port fixes; confirm with the "
                              "CMS's security advisories."})]

    # --- nuclei on the add-ons found -------------------------------------------------

    def _nuclei(self, sites: list[Site]) -> list[Finding]:
        from .vuln_scan import NucleiPlan  # circular at import time

        c, vs = self.c, self.vs
        templates = Path(vs.templates).expanduser()
        chosen: dict[str, list[str]] = {}
        targets: list[ScanTarget] = []
        per_site: list[tuple[ScanTarget, set[str]]] = []
        for site in sites:
            picked = select_templates(templates, site.cms, site.addons) if templates.is_dir() else {}
            if picked:
                targets.append(site.target)
                per_site.append((site.target, set(picked)))
                for rel, who in picked.items():
                    chosen.setdefault(rel, [])
                    chosen[rel] += [w for w in who if w not in chosen[rel]]
        if not targets:
            c.logger.info("vulnscan: no nuclei templates for the CMS add-ons found")
            return []
        # nuclei stops with "no templates provided" when -s / -etags leave none, so filter here.
        skipped: dict[str, str] = {}
        for rel in list(chosen):
            severity, tags = template_meta(templates / rel)
            excluded = sorted(tags & set(vs.exclude_tags))
            if severity not in vs.severities or excluded:
                skipped[rel] = f"tag {excluded[0]}" if excluded else severity
                del chosen[rel]
        if not chosen:
            c.logger.info("vulnscan: the %d nuclei template(s) for the CMS add-ons found are all outside "
                          "vuln_scan.severities / exclude_tags; CMS scan not run", len(skipped))
            return [Finding(
                phase=c.phase, target=", ".join(dict.fromkeys(t.host for t in targets)),
                title=f"CMS scan not run: the {len(skipped)} nuclei template(s) for the add-ons found are "
                      f"outside severities {', '.join(vs.severities)} or excluded by tag",
                confidence="inconclusive",
                evidence={"skipped_templates": dict(list(skipped.items())[:50]),
                          "note": "Add their severities to vuln_scan.severities to run them."})]
        targets = [t for t, rels in per_site if rels & set(chosen)]
        with tempfile.TemporaryDirectory(prefix="security-agent-cms-templates-") as tmp:
            folder = Path(tmp) / "templates"
            for rel in chosen:
                dest = folder / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(templates / rel, dest)
            description = (
                f"CMS scan: nuclei runs {len(chosen)} local template(s) written for the plugins, modules "
                f"and themes found (severity {', '.join(vs.severities)}; excluding "
                f"{', '.join(vs.exclude_tags) or 'nothing'}) against {len(targets)} CMS site(s): "
                f"{', '.join(t.url for t in targets)}. Methods "
                f"{', '.join(m.upper() for m in vs.methods)}, at "
                f"most {vs.max_requests} requests, through the loopback proxy that only reaches the pinned "
                "addresses. Templates send real exploit probes.")
            plan = NucleiPlan(
                what="CMS scan", step="nuclei_cms_scan", description=description, templates=folder,
                tags=[], route_label="cms", shown_templates=str(templates),
                evidence={"templates_run": {rel: who for rel, who in list(chosen.items())[:50]},
                          "templates_count": len(chosen),
                          "skipped_templates": dict(list(skipped.items())[:50])})
            return c.run_nuclei(vs, targets, plan)


def _json(resp: Response | None) -> Any:
    if not resp or resp.status != 200:
        return None
    try:
        return json.loads(resp.body[:2_000_000].decode("utf-8", "replace"))
    except ValueError:
        return None


def _json_list(resp: Response | None) -> list[dict[str, Any]]:
    data = _json(resp)
    return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []
