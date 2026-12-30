"""Passive web scan: zhai-probe crawls, OWASP ZAP only analyzes.

ZAP never sends a request to the target. The split is:

1. **Crawl (agent).** ``web_crawl.Crawler`` fetches the in-scope start URLs
   and the in-scope links it finds, GET only, over pinned addresses, at the
   engagement's rate limit, within the request budget and time window. The
   traffic is recorded as a HAR file in the evidence directory.
2. **Analyze (ZAP).** A ZAP daemon started for this run (fresh home
   directory, ``-silent`` so it makes no update or telemetry calls, API on
   127.0.0.1 with a random key) imports the HAR without re-sending it
   (``exim/importHar``), runs its passive scan rules over the recorded
   responses, and reports alerts.

ZAP is kept off the network as well as out of the crawl: before the HAR is
imported, its upstream HTTP proxy is set to a **sink** on 127.0.0.1 that
answers every connection with 403 and counts it. The setting is read back
and the scan does not go ahead unless ZAP confirms it. Any attempt that
reaches the sink is recorded as a finding, because it means ZAP tried to send
something it should not have.

Alert text (evidence snippets, ``other`` info) is target content. Findings
quote it truncated, the evidence store redacts it, and nothing in it drives
an action.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import re
import secrets
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from ..approval import ActionRequest
from ..config import WebAppScan, endpoint_host
from ..pinned_http import RateLimiter
from .base import Finding
from .web_crawl import Crawler, CrawlResult

if TYPE_CHECKING:
    from .base import Component

#: Seconds between polls of the ZAP API while it starts and while it scans.
POLL_SECONDS = 1.0
#: Seconds ZAP gets to shut down cleanly before it is terminated.
SHUTDOWN_SECONDS = 30.0
MAX_ALERTS = 10000
_ALERT_PAGE = 500
#: Instances of one alert kept in a finding's evidence.
MAX_INSTANCES = 10
_RISK_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}


class ZapError(RuntimeError):
    """ZAP could not be started, configured, or queried."""


# --- Sink: where ZAP's outbound traffic goes ------------------------------------


_REFUSAL = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


class Sink:
    """Loopback TCP listener that refuses every request and records it.

    ZAP's upstream proxy points here, so any request ZAP itself tries to send
    (a CONNECT for HTTPS, an absolute-URI request for HTTP) ends at this
    socket instead of the network.
    """

    def __init__(self) -> None:
        self.attempts: list[str] = []
        self._lock = threading.Lock()
        sink = self

        class Handler(socketserver.StreamRequestHandler):
            timeout = 5

            def handle(self) -> None:
                try:
                    line = self.rfile.readline(512).decode("latin-1").strip()
                except OSError:
                    line = ""
                with sink._lock:
                    sink.attempts.append(line[:200])
                with contextlib.suppress(OSError):
                    self.wfile.write(_REFUSAL)

        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    def __enter__(self) -> Sink:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()


# --- ZAP API and daemon ------------------------------------------------------------


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ZapAPI:
    """Minimal client for ZAP's JSON API on 127.0.0.1.

    Uses ``http.client`` directly so ``HTTP(S)_PROXY`` environment variables
    can never send API calls (or the key) anywhere but loopback.
    """

    def __init__(self, port: int, key: str, timeout: float = 60.0) -> None:
        self.port = port
        self._key = key
        self.timeout = timeout

    def call(self, component: str, kind: str, name: str, **params: Any) -> dict[str, Any]:
        path = f"/JSON/{component}/{kind}/{name}/"
        if params:
            path += "?" + urlencode({k: str(v) for k, v in params.items()})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        try:
            conn.request("GET", path, headers={"X-ZAP-API-Key": self._key})
            resp = conn.getresponse()
            raw = resp.read(64 * 1024 * 1024)
        except (OSError, http.client.HTTPException) as exc:
            raise ZapError(f"ZAP API {component}/{name}: {exc}") from exc
        finally:
            conn.close()
        try:
            data = json.loads(raw or b"{}")
        except json.JSONDecodeError as exc:
            raise ZapError(f"ZAP API {component}/{name}: not JSON (HTTP {resp.status})") from exc
        if resp.status != 200 or not isinstance(data, dict):
            message = data.get("message") if isinstance(data, dict) else None
            raise ZapError(f"ZAP API {component}/{name}: HTTP {resp.status} {message or ''}".strip())
        return data


def build_command(command: str, port: int, key: str, home: Path, session: str = "passive") -> list[str]:
    return [
        command, "-daemon", "-silent",
        "-host", "127.0.0.1", "-port", str(port),
        "-dir", str(home),
        "-newsession", str(home / "session" / session),
        "-config", f"api.key={key}",
        "-config", "api.addrs.addr.name=127.0.0.1",
        "-config", "api.addrs.addr.regex=false",
    ]


def redacted_command(cmd: list[str]) -> list[str]:
    return ["api.key=***REDACTED***" if part.startswith("api.key=") else part for part in cmd]


class ZapDaemon:
    """Start ZAP for one scan, in a throwaway home directory, and stop it after."""

    def __init__(self, command: str, timeout: float, session: str = "passive") -> None:
        self.command = command
        self.timeout = timeout
        self.port = free_port()
        self._key = secrets.token_hex(24)
        self.home = Path(tempfile.mkdtemp(prefix="zero-harm-ai-probe-zap-"))
        self.cmd = build_command(command, self.port, self._key, self.home, session)
        self.api = ZapAPI(self.port, self._key)
        self.version = ""
        self._proc: subprocess.Popen[bytes] | None = None
        self._log: Any = None

    def __enter__(self) -> ZapDaemon:
        try:
            self._start()
        except BaseException:
            self._stop()
            raise
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop()

    def _start(self) -> None:
        self._log = open(self.home / "zap-stdout.log", "wb")  # noqa: SIM115 - closed in _stop
        try:
            self._proc = subprocess.Popen(
                self.cmd, stdin=subprocess.DEVNULL, stdout=self._log, stderr=subprocess.STDOUT
            )
        except OSError as exc:
            raise ZapError(f"could not start ZAP ({self.command}): {exc}") from exc
        deadline = time.monotonic() + self.timeout
        while True:
            if self._proc.poll() is not None:
                raise ZapError(f"ZAP exited during startup (code {self._proc.returncode})")
            try:
                self.version = str(self.api.call("core", "view", "version").get("version", ""))
                return
            except ZapError:
                if time.monotonic() > deadline:
                    raise ZapError("ZAP API did not come up in time") from None
                time.sleep(POLL_SECONDS)

    def _stop(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            with contextlib.suppress(ZapError):
                self.api.call("core", "action", "shutdown")
            try:
                self._proc.wait(SHUTDOWN_SECONDS)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    self._proc.wait(10)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait()
        if self._log is not None:
            self._log.close()
            self._log = None
        shutil.rmtree(self.home, ignore_errors=True)

    # --- Scan steps ----------------------------------------------------------

    def route_to_sink(self, sink_port: int) -> None:
        """Point ZAP's upstream proxy at the sink (or the scoped proxy, for an
        active scan) and confirm it took effect."""
        self.api.call("network", "action", "setHttpProxy", host="127.0.0.1", port=sink_port)
        self.api.call("network", "action", "setHttpProxyEnabled", enabled="true")
        enabled = _values(self.api.call("network", "view", "isHttpProxyEnabled"))
        proxy = _values(self.api.call("network", "view", "getHttpProxy"))
        if (str(next(iter(enabled.values()), "")).lower() != "true"
                or str(proxy.get("host")) != "127.0.0.1" or str(proxy.get("port")) != str(sink_port)):
            raise ZapError(f"ZAP did not confirm its upstream proxy setting ({enabled}, {proxy})")

    def import_har(self, path: Path) -> None:
        # sendRequests defaults to false: the recorded responses are imported as they are.
        self.api.call("exim", "action", "importHar", filePath=str(path.resolve()))

    def wait_passive(self, deadline: float) -> int:
        """Wait until the passive scanner has no records left. Returns what was left."""
        zero_reads = 0
        while True:
            left = int(self.api.call("pscan", "view", "recordsToScan").get("recordsToScan", 0) or 0)
            zero_reads = zero_reads + 1 if left == 0 else 0
            if zero_reads >= 2 or time.monotonic() > deadline:
                return left
            time.sleep(POLL_SECONDS)

    def message_count(self) -> int:
        return int(self.api.call("core", "view", "numberOfMessages").get("numberOfMessages", 0) or 0)

    def alerts(self) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        while len(alerts) < MAX_ALERTS:
            page = self.api.call("alert", "view", "alerts", start=len(alerts), count=_ALERT_PAGE)
            batch = [a for a in page.get("alerts", []) if isinstance(a, dict)]
            alerts.extend(batch)
            if len(batch) < _ALERT_PAGE:
                break
        return alerts[:MAX_ALERTS]


def _values(data: dict[str, Any]) -> dict[str, Any]:
    """Flatten one level of nesting (``{"httpProxy": {...}}``) in an API reply."""
    flat: dict[str, Any] = {}
    for key, value in data.items():
        if isinstance(value, dict):
            flat.update(value)
        else:
            flat[key] = value
    return flat


# --- Alerts -> findings ------------------------------------------------------------


def _short(value: Any, limit: int = 300) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit] + "…"


def alert_findings(
    component: Component,
    alerts: list[dict[str, Any]],
    *,
    label: str = "ZAP passive",
    tool: str = "zap-passive",
    taxonomy: Callable[[dict[str, Any]], list[str]] | None = None,
) -> list[Finding]:
    """One finding per (host, rule, risk), listing a few instances."""
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
    for alert in alerts:
        if str(alert.get("confidence", "")).lower() == "false positive":
            continue
        name = str(alert.get("alert") or alert.get("name") or "?")
        key = (endpoint_host(str(alert.get("url", ""))) or "?", str(alert.get("pluginId", "?")), name,
               str(alert.get("risk", "Informational")))
        groups.setdefault(key, []).append(alert)
    findings = []
    for (host, plugin, name, risk), items in sorted(
        groups.items(), key=lambda kv: (_RISK_ORDER.get(kv[0][3], 9), kv[0][0], kv[0][2])
    ):
        first = items[0]
        urls = sorted({str(a.get("url", "")) for a in items})
        findings.append(Finding(
            phase=component.phase, target=host,
            title=f"{label} [{risk}] {name}: {len(urls)} URL(s)",
            # ZAP rules are automated matches; a human should confirm them.
            confidence="confirmed" if str(first.get("confidence")) == "Confirmed" else "lead",
            taxonomy=taxonomy(first) if taxonomy else [],
            evidence={
                "tool": tool, "plugin_id": plugin, "risk": risk,
                "zap_confidence": first.get("confidence"),
                "cwe": first.get("cweid"), "wasc": first.get("wascid"),
                "description": _short(first.get("description"), 1000),
                "solution": _short(first.get("solution"), 1000),
                "reference": _short(first.get("reference"), 1000),
                "url_count": len(urls),
                "instances": [
                    {"url": _short(a.get("url"), 500), "method": a.get("method"),
                     "param": _short(a.get("param"), 200), "evidence": _short(a.get("evidence")),
                     "other": _short(a.get("other")),
                     **({"attack": _short(a.get("attack"))} if a.get("attack") else {})}
                    for a in items[:MAX_INSTANCES]
                ],
            },
        ))
    return findings


# --- The check ---------------------------------------------------------------------


class ZapPassiveCheck:
    """Crawl the configured start URLs and passive-scan the traffic with ZAP.

    Returns findings; records nothing (the phase records them).
    """

    def __init__(self, component: Component, limiter: RateLimiter) -> None:
        self.c = component
        self.limiter = limiter
        #: The crawl, once run, so the active scan can reuse its traffic.
        self.crawl: CrawlResult | None = None

    def run(self, scan: WebAppScan, *, discovered: list[str] | None = None,
            dropped: list[str] | None = None) -> list[Finding]:
        """Crawl ``scan.start_urls`` and passive-scan the traffic.

        ``discovered`` names the start URLs that came from the port scan
        (``webapp.include_discovered_services``) rather than the config, and
        ``dropped`` the discovered ones left out because they are not in scope.
        Both only go into the approval text and the evidence.
        """
        c = self.c
        discovered = list(discovered or [])
        dropped = list(dropped or [])
        hosts: list[str] = []
        for url in scan.start_urls:
            host = endpoint_host(url)
            c.scope.require(host)  # Fail closed: ScopeError aborts the run.
            if host not in hosts:
                hosts.append(host)
        target = ", ".join(hosts)
        found = (f" ({len(discovered)} of them web services found by the port scan)"
                 if discovered else "")

        def incomplete(reason: str) -> None:
            c.mark_incomplete(re.escape("ZAP passive ["), "Passive web scan " + reason)

        request = ActionRequest(
            phase=c.phase, target=target,
            description=(
                f"Passive web scan: crawl {len(scan.start_urls)} start URL(s){found} with GET only "
                f"(no forms, depth {scan.max_depth}, up to {scan.max_requests} requests at "
                f"{c.config.scope.rate_limit_rps}/s, in-scope hosts and pinned addresses only), "
                "then OWASP ZAP passive rules over the recorded traffic. ZAP itself sends nothing."
            ),
            permitted=c.config.permissions.active_scanning,
        )
        if not c.approval.request(request):
            c.logger.info("webapp: skipped the passive web scan of %s (not approved)", target)
            incomplete("not approved")
            return [Finding(
                phase=c.phase, target=target, title="Passive web scan not run: not approved",
                confidence="inconclusive", evidence={"start_urls": list(scan.start_urls)},
            )]
        if shutil.which(scan.zap_command) is None:
            c.logger.warning("webapp: %s not found; recording inconclusive", scan.zap_command)
            incomplete("not run: ZAP unavailable")
            return [Finding(
                phase=c.phase, target=target,
                title=f"Passive web scan not run: ZAP unavailable ({scan.zap_command})",
                confidence="inconclusive",
                evidence={"start_urls": list(scan.start_urls), "zap_command": scan.zap_command},
            )]

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        prefix = f"zap-passive-{stamp}"
        crawl: CrawlResult | None = None
        evidence: dict[str, Any] = {"start_urls": list(scan.start_urls), "zap_command": scan.zap_command}
        if discovered or dropped:
            evidence.update(discovered_start_urls=discovered, discovered_out_of_scope=dropped)
        alerts: list[dict[str, Any]] = []
        error: str | None = None
        left = 0
        with Sink() as sink:
            try:
                with ZapDaemon(scan.zap_command, scan.zap_timeout_seconds) as zap:
                    evidence.update(command=redacted_command(zap.cmd), zap_version=zap.version)
                    zap.route_to_sink(sink.port)
                    c.logger.info("webapp: ZAP %s up on 127.0.0.1:%d; outbound traffic goes to the sink",
                                  zap.version, zap.port)
                    crawl = self.crawl = Crawler(c, self.limiter, scan).run()
                    if crawl.har_entries:
                        har_path = c.evidence.save_artifact(f"{prefix}.har", json.dumps(crawl.har()))
                        evidence["har"] = str(har_path)
                        deadline = time.monotonic() + scan.zap_timeout_seconds
                        zap.import_har(har_path)
                        left = zap.wait_passive(deadline)
                        evidence["zap_messages"] = zap.message_count()
                        if not evidence["zap_messages"]:
                            raise ZapError("ZAP imported none of the recorded responses")
                        alerts = zap.alerts()
                        evidence["alerts_file"] = str(c.evidence.save_artifact(
                            f"{prefix}-alerts.json", json.dumps(alerts, indent=2)))
            except (ZapError, OSError) as exc:  # OSError: temp dir, port or artifact write
                error = str(exc)
                c.logger.error("webapp: ZAP passive scan failed: %s", exc)
        evidence["zap_outbound_attempts"] = len(sink.attempts)

        findings: list[Finding] = []
        if crawl is not None:
            findings.extend(crawl.findings)
            evidence.update(crawl.summary())
            findings.extend(self._crawl_findings(target, crawl))
        if sink.attempts:
            c.logger.warning("webapp: ZAP tried to send %d request(s); the sink refused them",
                             len(sink.attempts))
            findings.append(Finding(
                phase=c.phase, target=target,
                title=f"ZAP tried to reach the network {len(sink.attempts)} time(s); all were refused",
                confidence="inconclusive",
                evidence={"attempts": sink.attempts[:20],
                          "note": "ZAP should only analyze imported traffic. Check its version and add-ons."},
            ))
        if error is not None:
            incomplete("did not finish: " + error)
            findings.append(Finding(
                phase=c.phase, target=target,
                title="Passive web scan did not finish: " + error,
                confidence="inconclusive",
                evidence=evidence,
            ))
            return findings
        if crawl is None or not crawl.har_entries:
            incomplete("recorded no responses")
            findings.append(Finding(
                phase=c.phase, target=target,
                title="Passive web scan: the crawl recorded no responses",
                confidence="inconclusive",
                evidence=evidence,
            ))
            return findings

        alert_results = alert_findings(c, alerts)
        complete = not (left or crawl.errors or crawl.window_closed or sink.attempts)
        stops = [why for stopped, why in (
            (crawl.budget_exhausted, f"the crawl reached its limit of {scan.max_requests} requests"),
            (crawl.window_closed, "the time window closed"),
            (left, f"ZAP left {left} record(s) unscanned"),
            (crawl.errors, f"{crawl.errors} request(s) failed"),
        ) if stopped]
        if stops:
            incomplete("stopped early: " + "; ".join(stops))
        evidence.update(alerts=len(alerts), alert_groups=len(alert_results), records_left_unscanned=left)
        c.logger.info("webapp: ZAP passive scan of %d response(s): %d alert(s) in %d group(s)",
                      crawl.pages, len(alerts), len(alert_results))
        findings.append(Finding(
            phase=c.phase, target=target,
            title=f"Passive web scan completed: {crawl.pages} response(s), {len(alert_results)} alert type(s)"
                  + ("" if complete else " (partial)"),
            summary=True,
            confidence="lead" if complete else "inconclusive",
            evidence=evidence,
        ))
        return findings + alert_results

    def _crawl_findings(self, target: str, crawl: CrawlResult) -> list[Finding]:
        if not crawl.out_of_scope_urls:
            return []
        hosts = crawl.out_of_scope_hosts
        return [Finding(
            phase=self.c.phase, target=target,
            title=f"Crawl dropped {crawl.out_of_scope_urls} link(s) to {len(hosts)} out-of-scope host(s) "
                  "(not requested)",
            confidence="inconclusive",
            evidence={"out_of_scope_hosts": list(hosts), "examples": list(crawl.out_of_scope_examples)},
        )]

