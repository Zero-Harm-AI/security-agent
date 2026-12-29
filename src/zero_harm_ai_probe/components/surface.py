"""Attack-surface discovery: subdomains from certificate transparency logs.

The same phase also runs the leaked-credential checks (known-breach lookups
for the organization's passwords and email addresses) when
``leaked_credentials`` is enabled; see ``leaked_credentials.py``.

Every publicly trusted TLS certificate is published in certificate
transparency (CT) logs, so the names on them (``dev.example.com``,
``old-shop.example.com``) are public, and attackers read them to find forgotten
hosts. This phase reads the same logs through a CT search service and reports
the names under each configured root that the engagement does not cover yet.

It is passive and suggest-only:

- The agent never contacts the target, its web servers or its DNS here. The
  only outbound requests go to the CT services the engagement lists in
  ``surface_discovery.sources``, at fixed https URLs, and the only thing sent
  is each root name (plus an optional API key in a header).
- Nothing it finds is scanned. A name that is not in scope becomes an
  inconclusive finding with no ``port`` key, so no later phase acts on it. A
  person decides whether to add it to ``scope.domains``.
- Names under an excluded domain are dropped, not suggested. Names already in
  scope are only counted.

CT data is treated as untrusted input: wildcards are stripped, and only valid
hostnames under the root are kept, up to ``max_names``. Responses are size
capped, redirects are refused and TLS is verified.

Sources: Cert Spotter (SSLMate, ``api.certspotter.com/v1/issuances``). Without
an API key it allows only a few queries an hour; the key is read from the
environment variable named by ``certspotter_api_key_env`` and is never logged
or stored.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..config import SurfaceDiscovery, is_hostname, normalize_domain, surface_root_problem
from ..scope import ScopeError
from .base import Component, Finding
from .leaked_credentials import Fetch as LeakFetch
from .leaked_credentials import LeakedCredentialCheck

CERTSPOTTER_HOST = "api.certspotter.com"
CERTSPOTTER_URL = f"https://{CERTSPOTTER_HOST}/v1/issuances"
#: Largest response body read from a CT service.
MAX_RESPONSE_BYTES = 20 * 1024 * 1024
#: Finding title prefix for a suggested name (also used for mark_incomplete).
SUGGESTION_PREFIX = "Subdomain in certificate logs, not in scope: "
SOURCE_LABELS = {"certspotter": f"Cert Spotter ({CERTSPOTTER_HOST})"}


@dataclass
class FetchResult:
    status: int
    body: bytes
    retry_after: str | None = None


#: ``fetch(url, headers, timeout) -> FetchResult``; raises ``OSError`` on network errors.
Fetch = Callable[[str, dict[str, str], int], FetchResult]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: the request must stay on the fixed CT service URL."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _http_fetch(url: str, headers: dict[str, str], timeout: int) -> FetchResult:
    if not url.startswith(f"https://{CERTSPOTTER_HOST}/"):
        raise ValueError(f"refusing to fetch {url!r}: not a fixed CT service URL")
    opener = urllib.request.build_opener(_NoRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "zero-harm-ai-probe", **headers})  # noqa: S310
    try:
        with opener.open(request, timeout=timeout) as resp:  # fixed https URL, checked above
            body = resp.read(MAX_RESPONSE_BYTES + 1)
            return FetchResult(resp.status, body, resp.headers.get("Retry-After"))
    except urllib.error.HTTPError as exc:
        body = exc.read(64 * 1024) if exc.fp is not None else b""
        return FetchResult(exc.code, body, exc.headers.get("Retry-After") if exc.headers else None)


def clean_name(raw: Any, root: str) -> str | None:
    """``raw`` as a hostname under (or equal to) ``root``, or None.

    Strips one leading ``*.`` (a wildcard certificate names the parent) and a
    trailing dot, lowercases, and drops anything that is not a valid hostname,
    such as e-mail addresses or text that CT data sometimes carries.
    """
    if not isinstance(raw, str):
        return None
    name = normalize_domain(raw)
    if name.startswith("*."):
        name = name[2:]
    if not name or not is_hostname(name):
        return None
    if name != root and not name.endswith("." + root):
        return None
    return name


@dataclass
class _Seen:
    certificates: int = 0
    latest_not_after: str = ""
    sources: set[str] = field(default_factory=set)


@dataclass
class _Lookup:
    names: dict[str, _Seen] = field(default_factory=dict)
    queries: int = 0
    certificates: int = 0
    error: str | None = None
    truncated: bool = False
    more_pages: bool = False


class SurfaceComponent(Component):
    phase = "surface"

    def __init__(self, *args: Any, fetch: Fetch | None = None,
                 sleep: Callable[[float], None] | None = None,
                 environ: dict[str, str] | None = None, leak_fetch: LeakFetch | None = None,
                 **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._fetch = fetch or _http_fetch
        self._leak_fetch = leak_fetch
        self._sleep = sleep or time.sleep
        self._environ = os.environ if environ is None else environ

    def run(self, targets: list[str]) -> list[Finding]:
        sd = self.config.surface_discovery
        lc = self.config.leaked_credentials
        if not sd.enabled and not lc.enabled:
            raise NotImplementedError(
                "Attack-surface discovery: neither surface_discovery nor leaked_credentials is enabled.")
        findings: list[Finding] = []
        if sd.enabled:
            for root in sd.roots:
                findings.extend(self._discover(sd, root))
        if lc.enabled:
            findings.extend(LeakedCredentialCheck(
                self, fetch=self._leak_fetch, sleep=self._sleep, environ=self._environ).run())
        for finding in findings:
            self.evidence.record(finding)
        return findings

    # --- One root ----------------------------------------------------------------

    def _discover(self, sd: SurfaceDiscovery, raw_root: str) -> list[Finding]:
        root = normalize_domain(raw_root)
        problem = surface_root_problem(root, self.config.scope)
        if problem:  # Validation already refuses this; fail closed if it is bypassed.
            raise ScopeError(f"surface_discovery root refused: {problem}")
        lookup = _Lookup()
        for source in sd.sources:
            if source == "certspotter":
                self._certspotter(sd, root, lookup)
            if lookup.error:
                break

        suggested: list[str] = []
        in_scope: list[str] = []
        excluded: list[str] = []
        for name in sorted(lookup.names):
            if self.scope.is_in_scope(name):
                in_scope.append(name)
            elif self.scope.excluded_domain_covering(name):
                excluded.append(name)
            else:
                suggested.append(name)

        findings = [self._suggestion(root, name, lookup.names[name]) for name in suggested]
        for f in findings:
            self.logger.info("surface: %s", f.title)
        complete = lookup.error is None and not lookup.truncated and not lookup.more_pages
        reason = lookup.error or (
            f"stopped at max_names ({sd.max_names})" if lookup.truncated else
            f"stopped at max_pages ({sd.max_pages}); more certificates remain" if lookup.more_pages else "")
        if not complete:
            self.mark_incomplete(re.escape(SUGGESTION_PREFIX), reason, target=root)
            self.logger.warning("surface: %s: incomplete: %s", root, reason)
        evidence: dict[str, Any] = {
            "root": root,
            "sources": [SOURCE_LABELS[s] for s in sd.sources],
            "sent_to_sources": [root],
            "queries": lookup.queries,
            "certificates": lookup.certificates,
            "names_seen": len(lookup.names),
            "suggested": suggested,
            "already_in_scope": in_scope,
            "excluded_not_suggested": len(excluded),
            "add_to_scope": _scope_snippet(suggested),
        }
        if reason:
            evidence["stopped"] = reason
        if lookup.error is not None and not lookup.certificates:
            title = f"Subdomain discovery failed for {root}: {lookup.error}"
        else:
            title = (f"Subdomain discovery completed for {root}: "
                     f"{len(suggested)} suggested host(s) not in scope" + ("" if complete else " (partial)"))
        self.logger.info("surface: %s (%d certificate(s), %d name(s) seen, %d in scope, %d excluded)",
                         title, lookup.certificates, len(lookup.names), len(in_scope), len(excluded))
        return [Finding(phase=self.phase, target=root, title=title, confidence="inconclusive",
                        evidence=evidence, summary=True)] + findings

    def _suggestion(self, root: str, name: str, seen: _Seen) -> Finding:
        return Finding(
            phase=self.phase, target=root,
            title=f"{SUGGESTION_PREFIX}{name} (not scanned)",
            confidence="inconclusive",
            evidence={
                "name": name,
                "sources": sorted(SOURCE_LABELS[s] for s in seen.sources),
                "certificates": seen.certificates,
                "latest_not_after": seen.latest_not_after or None,
                "suggestion": "Not scanned. If the engagement covers it, add it to scope.domains.",
            },
        )

    # --- Cert Spotter --------------------------------------------------------------

    def _certspotter(self, sd: SurfaceDiscovery, root: str, lookup: _Lookup) -> None:
        headers: dict[str, str] = {}
        key = self._environ.get(sd.certspotter_api_key_env, "") if sd.certspotter_api_key_env else ""
        if key:
            headers["Authorization"] = f"Bearer {key}"
        self.logger.info("surface: asking %s for certificates under %s (%s); only the name %s is sent",
                         SOURCE_LABELS["certspotter"], root, "with API key" if key else "no API key", root)
        after: str | None = None
        for page in range(sd.max_pages):
            if page:
                self._sleep(sd.request_interval_seconds)
            params = [("domain", root), ("include_subdomains", "true"), ("expand", "dns_names")]
            if after:
                params.append(("after", after))
            url = f"{CERTSPOTTER_URL}?{urllib.parse.urlencode(params)}"
            issuances = self._certspotter_page(sd, url, headers, lookup)
            if issuances is None:
                return
            if not issuances:
                return
            last_id = None
            for issuance in issuances:
                if not isinstance(issuance, dict):
                    continue
                lookup.certificates += 1
                last_id = issuance.get("id")
                not_after = issuance.get("not_after")
                not_after = not_after if isinstance(not_after, str) and len(not_after) <= 40 else ""
                names = issuance.get("dns_names")
                for raw in names if isinstance(names, list) else []:
                    name = clean_name(raw, root)
                    if name is None:
                        continue
                    seen = lookup.names.get(name)
                    if seen is None:
                        if len(lookup.names) >= sd.max_names:
                            lookup.truncated = True
                            continue
                        seen = lookup.names[name] = _Seen()
                    seen.certificates += 1
                    seen.sources.add("certspotter")
                    seen.latest_not_after = max(seen.latest_not_after, not_after)
            if not isinstance(last_id, str) or not re.match(r"^[0-9A-Za-z_-]{1,64}$", last_id):
                return  # No usable cursor: cannot page on.
            after = last_id
        lookup.more_pages = True

    def _certspotter_page(self, sd: SurfaceDiscovery, url: str, headers: dict[str, str],
                          lookup: _Lookup) -> list[Any] | None:
        """One query, retried once on a server error. None (with ``lookup.error``) on failure."""
        for attempt in range(2):
            if attempt:
                self._sleep(sd.request_interval_seconds * 2)
            lookup.queries += 1
            try:
                result = self._fetch(url, headers, sd.timeout_seconds)
            except (OSError, ValueError) as exc:
                lookup.error = f"Cert Spotter request failed: {type(exc).__name__}"
                continue
            if result.status >= 500:
                lookup.error = f"Cert Spotter returned HTTP {result.status}"
                continue
            if result.status != 200:
                code = _error_code(result.body)
                if result.status == 429 or code == "rate_limited":
                    wait = f"; retry after {result.retry_after}s" if _is_seconds(result.retry_after) else ""
                    lookup.error = ("Cert Spotter rate limit reached (set an API key in "
                                    f"{sd.certspotter_api_key_env or 'an environment variable'}){wait}")
                else:
                    detail = f" ({code})" if code else ""
                    lookup.error = f"Cert Spotter returned HTTP {result.status}{detail}"
                return None
            if len(result.body) > MAX_RESPONSE_BYTES:
                lookup.error = "Cert Spotter response too large"
                return None
            try:
                data = json.loads(result.body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                lookup.error = "Cert Spotter returned invalid JSON"
                return None
            if not isinstance(data, list):
                lookup.error = "Cert Spotter returned an unexpected response"
                return None
            lookup.error = None
            return data
        return None


def _error_code(body: bytes) -> str | None:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    code = data.get("code") if isinstance(data, dict) else None
    return code if isinstance(code, str) and re.match(r"^[a-z_]{1,40}$", code) else None


def _is_seconds(value: str | None) -> bool:
    return bool(value and value.isdigit() and len(value) <= 6)


def _scope_snippet(names: list[str]) -> str:
    """YAML lines a person can paste under ``scope.domains`` after review."""
    return "".join(f"    - {name}\n" for name in names)
