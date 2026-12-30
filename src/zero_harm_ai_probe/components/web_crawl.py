"""Crawl in-scope web pages over pinned addresses and record the traffic as HAR.

This is the traffic half of the webapp phase's passive scan. zhai-probe does
the crawling itself, not ZAP, so every guardrail is enforced in this code on
every single request:

- **Scope per URL.** Each URL, whether a start URL, a link, a redirect target
  or a robots.txt/sitemap entry, has its host checked with
  ``ScopeGuard.is_in_scope`` before it is queued. Out-of-scope URLs are
  dropped and counted, never requested.
- **Pinned addresses.** Each in-scope host is resolved once (``pin_target``)
  and every request goes to those checked addresses through ``PinnedClient``,
  with the real ``Host`` header and TLS name. Nothing here resolves a name.
- **Rate limit, budget, time window.** Every request waits on the phase's
  shared ``RateLimiter``; the crawl stops at ``max_requests`` or when the
  engagement's time window closes.
- **GET only.** Forms are never submitted, redirects are never followed
  automatically (a ``Location`` is just another URL to check), and URLs
  matching ``skip_url_patterns`` (logout, delete, ...) are not requested.

Why not ZAP's spider: if ZAP crawled, ZAP would send the requests, and none
of the checks above would run on them. ZAP resolves names itself (reopening
DNS rebinding), follows links by its own scope rules, submits forms, and has
its own rate limits instead of the shared ``RateLimiter``. Keeping the crawl
here keeps every guardrail in this project's code; ZAP only analyzes the
recorded HAR (see ``zap_passive``). The cost is no JavaScript execution.
Details: docs/WEBAPP-PASSIVE-SCAN.md, "Why not ZAP's spider?".

Page content is untrusted target input. It is only parsed for links; nothing
in it changes what the crawler is allowed to do.
"""

from __future__ import annotations

import base64
import http.client
import re
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urldefrag, urljoin, urlsplit, urlunsplit

from ..config import WebAppScan
from ..pinned_http import MAX_BODY_BYTES, Endpoint, PinnedClient, RateLimiter
from .base import Finding

if TYPE_CHECKING:
    from ..scope import PinnedTarget
    from .base import Component

USER_AGENT = "zero-harm-ai-probe-crawler/0.1 (authorized security assessment)"
MAX_URL_LENGTH = 2048
#: Out-of-scope hosts and URLs kept as examples in the evidence.
MAX_EXAMPLES = 50
_HTML_TYPES = ("text/html", "application/xhtml+xml")
_XML_TYPES = ("application/xml", "text/xml")
#: Link-bearing attributes. Images and media are skipped: they cost requests
#: and give the passive scanner little to look at. Forms are never submitted.
_LINK_ATTRS = {
    "a": "href", "area": "href", "link": "href",
    "script": "src", "iframe": "src", "frame": "src",
}
_SITEMAP_LOC_RE = re.compile(rb"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
# Path-safe characters, plus "%" so existing escapes are kept as they are.
_PATH_SAFE = "/%:@!$&'()*+,;=-._~"
_QUERY_SAFE = _PATH_SAFE + "?"


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.base: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "base" and self.base is None:
            self.base = dict(attrs).get("href")
            return
        wanted = _LINK_ATTRS.get(tag)
        if wanted is None:
            return
        for name, value in attrs:
            if name == wanted and value:
                self.links.append(value.strip())


def html_links(base_url: str, body: str) -> list[str]:
    """Absolute URLs of the links in an HTML page (unchecked, unnormalized)."""
    parser = _LinkParser()
    try:
        parser.feed(body)
        parser.close()
    except Exception:  # noqa: S110 - malformed markup: keep what was parsed
        pass
    base = urljoin(base_url, parser.base) if parser.base else base_url
    return [urljoin(base, link) for link in parser.links]


def robots_links(base_url: str, body: str) -> list[str]:
    """Paths and sitemaps named in robots.txt (wildcard rules are skipped)."""
    links = []
    for raw in body.splitlines():
        line = raw.split("#", 1)[0].strip()
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not value:
            continue
        if key == "sitemap":
            links.append(urljoin(base_url, value))
        elif key in ("allow", "disallow") and value.startswith("/") and "*" not in value and "$" not in value:
            links.append(urljoin(base_url, value))
    return links


def sitemap_links(body: bytes) -> list[str]:
    """``<loc>`` URLs in a sitemap or sitemap index. A regex, not an XML parser,
    so a hostile sitemap cannot use entity expansion."""
    return [m.group(1).decode("utf-8", "replace") for m in _SITEMAP_LOC_RE.finditer(body)]


def normalize_url(url: str) -> str | None:
    """Canonical form used for scope checks and dedupe, or None if unusable.

    Drops the fragment, lowercases scheme and host, drops a default port, and
    percent-encodes characters that may not appear in a request line.
    """
    url, _ = urldefrag(url.strip())
    if len(url) > MAX_URL_LENGTH or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    scheme = parts.scheme.lower()
    host = parts.hostname.lower().rstrip(".")
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != (443 if scheme == "https" else 80):
        netloc += f":{port}"
    path = quote(parts.path or "/", safe=_PATH_SAFE)
    query = quote(parts.query, safe=_QUERY_SAFE)
    return urlunsplit((scheme, netloc, path, query, ""))


def url_host(url: str) -> str:
    return (urlsplit(url).hostname or "").rstrip(".")


@dataclass
class CrawlResult:
    har_entries: list[dict[str, Any]] = field(default_factory=list)
    pages: int = 0
    requests: int = 0
    errors: int = 0
    out_of_scope_hosts: list[str] = field(default_factory=list)
    out_of_scope_urls: int = 0
    out_of_scope_examples: list[str] = field(default_factory=list)
    skipped_by_pattern: int = 0
    skipped_examples: list[str] = field(default_factory=list)
    budget_exhausted: bool = False
    window_closed: bool = False
    unvisited: int = 0
    pinned: dict[str, list[str]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def har(self) -> dict[str, Any]:
        return {"log": {
            "version": "1.2",
            "creator": {"name": "zero-harm-ai-probe", "version": "0.1"},
            "entries": self.har_entries,
        }}

    def summary(self) -> dict[str, Any]:
        return {
            "pages_recorded": self.pages, "requests_sent": self.requests, "request_errors": self.errors,
            "out_of_scope_urls_dropped": self.out_of_scope_urls,
            "out_of_scope_hosts": list(self.out_of_scope_hosts),
            "skipped_by_pattern": self.skipped_by_pattern, "skipped_examples": list(self.skipped_examples),
            "budget_exhausted": self.budget_exhausted, "time_window_closed": self.window_closed,
            "urls_left_unvisited": self.unvisited, "pinned_addresses": dict(self.pinned),
        }


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")


def _har_headers(headers: Iterable[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": k, "value": v} for k, v in headers]


def _har_content(body: bytes, mime: str) -> dict[str, Any]:
    content: dict[str, Any] = {"size": len(body), "mimeType": mime}
    try:
        content["text"] = body.decode("utf-8")
    except UnicodeDecodeError:
        content["text"] = base64.b64encode(body).decode("ascii")
        content["encoding"] = "base64"
    return content


class Crawler:
    """Breadth-first GET crawl of ``scan.start_urls``. Returns a ``CrawlResult``."""

    def __init__(
        self,
        component: Component,
        limiter: RateLimiter,
        scan: WebAppScan,
        *,
        clock: Callable[[], float] = time.time,
        timeout: float = 20.0,
    ) -> None:
        self.c = component
        self.limiter = limiter
        self.scan = scan
        self.clock = clock
        self.timeout = timeout
        self._skip = [re.compile(p) for p in scan.skip_url_patterns]
        self._pins: dict[str, PinnedTarget] = {}
        self._clients: dict[tuple[str, str, int], PinnedClient] = {}

    # --- Gates ---------------------------------------------------------------

    def _addresses(self, host: str, result: CrawlResult) -> tuple[str, ...]:
        """Pin ``host`` once per crawl; later URLs on it reuse the same answer."""
        pinned = self._pins.get(host.lower())
        if pinned is None:
            pinned, findings = self.c.pin_target(host)
            self._pins[host.lower()] = pinned
            result.findings.extend(findings)
            result.pinned[host] = list(pinned.addresses)
        return pinned.addresses

    def _admit(self, url: str, result: CrawlResult) -> str | None:
        """Normalize ``url`` and return it if it may be requested, else None."""
        norm = normalize_url(url)
        if norm is None:
            return None
        host = url_host(norm)
        if not self.c.scope.is_in_scope(host):
            result.out_of_scope_urls += 1
            if host not in result.out_of_scope_hosts and len(result.out_of_scope_hosts) < MAX_EXAMPLES:
                result.out_of_scope_hosts.append(host)
            if len(result.out_of_scope_examples) < MAX_EXAMPLES:
                result.out_of_scope_examples.append(norm)
            return None
        if any(p.search(norm) for p in self._skip):
            result.skipped_by_pattern += 1
            if len(result.skipped_examples) < MAX_EXAMPLES:
                result.skipped_examples.append(norm)
            return None
        return norm

    def _client(self, url: str, addresses: tuple[str, ...]) -> PinnedClient:
        endpoint = Endpoint.parse(url)
        client = self._clients.get(endpoint.origin)
        if client is None:
            client = PinnedClient(endpoint, addresses, self.limiter, timeout=self.timeout)
            self._clients[endpoint.origin] = client
        return client

    # --- Crawl ---------------------------------------------------------------

    def run(self) -> CrawlResult:
        result = CrawlResult()
        queue: deque[tuple[str, int, str]] = deque()  # (url, depth, kind)
        seen: set[str] = set()

        def enqueue(url: str, depth: int, kind: str = "page") -> None:
            norm = self._admit(url, result)
            if norm is not None and norm not in seen:
                seen.add(norm)
                queue.append((norm, depth, kind))

        for url in self.scan.start_urls:
            enqueue(url, 0)
        if self.scan.fetch_robots:
            for url in self.scan.start_urls:
                enqueue(urljoin(url, "/robots.txt"), 0, "robots")
                enqueue(urljoin(url, "/sitemap.xml"), 0, "sitemap")

        while queue:
            if result.requests >= self.scan.max_requests:
                result.budget_exhausted = True
                break
            if not self.c.scope.in_time_window():
                result.window_closed = True
                break
            url, depth, kind = queue.popleft()
            addresses = self._addresses(url_host(url), result)
            if not addresses:
                continue
            entry, body = self._fetch(url, addresses, result)
            if entry is None:
                continue
            result.har_entries.append(entry)
            result.pages += 1
            status = entry["response"]["status"]
            mime = entry["response"]["content"]["mimeType"]
            self.c.logger.info("webapp: crawled %s %s (%s)", status, url, mime or "no type")
            if depth >= self.scan.max_depth:
                continue
            for link in self._links(url, kind, status, mime, body, entry):
                enqueue(link, depth + 1, "sitemap" if link.lower().endswith(".xml") and kind != "page"
                        else "page")
        result.unvisited = len(queue)
        return result

    def _links(self, url: str, kind: str, status: int, mime: str, body: bytes,
               entry: dict[str, Any]) -> list[str]:
        links: list[str] = []
        location = entry["response"].get("redirectURL")
        if 300 <= status < 400 and location:
            links.append(urljoin(url, location))
        if status >= 400:
            return links
        if kind == "robots":
            links.extend(robots_links(url, body.decode("utf-8", "replace")))
        elif kind == "sitemap" or mime in _XML_TYPES:
            links.extend(sitemap_links(body))
        elif mime in _HTML_TYPES:
            links.extend(html_links(url, body.decode("utf-8", "replace")))
        return links

    def _fetch(self, url: str, addresses: tuple[str, ...],
               result: CrawlResult) -> tuple[dict[str, Any] | None, bytes]:
        parts = urlsplit(url)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        client = self._client(url, addresses)
        started = self.clock()
        result.requests += 1
        try:
            conn, resp = client.open("GET", target, headers=headers)
        except (OSError, http.client.HTTPException) as exc:
            result.errors += 1
            self.c.logger.warning("webapp: crawl request failed for %s: %s", url, exc)
            return None, b""
        try:
            body = resp.read(MAX_BODY_BYTES + 1)
            truncated = len(body) > MAX_BODY_BYTES
            body = body[:MAX_BODY_BYTES]
            resp_headers = resp.getheaders()
        except (OSError, http.client.HTTPException) as exc:
            result.errors += 1
            self.c.logger.warning("webapp: reading %s failed: %s", url, exc)
            return None, b""
        finally:
            conn.close()
        elapsed = max(0.0, (self.clock() - started) * 1000)
        mime = (resp.getheader("Content-Type") or "").split(";")[0].strip().lower()
        version = "HTTP/1.0" if resp.version == 10 else "HTTP/1.1"
        entry = {
            "startedDateTime": _iso(started),
            "time": elapsed,
            "request": {
                "method": "GET", "url": url, "httpVersion": "HTTP/1.1",
                "headers": _har_headers([("Host", parts.netloc), *headers.items()]),
                "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0,
            },
            "response": {
                "status": resp.status, "statusText": resp.reason or "", "httpVersion": version,
                "headers": _har_headers(resp_headers), "cookies": [],
                "content": _har_content(body, mime),
                "redirectURL": resp.getheader("Location") or "",
                "headersSize": -1, "bodySize": len(body),
            },
            "cache": {},
            "timings": {"send": 0, "wait": elapsed, "receive": 0},
            "comment": "body truncated" if truncated else "",
        }
        return entry, body
