"""OpenAPI-driven fuzzing of an API with Schemathesis.

Schemathesis generates requests from the API's OpenAPI document and checks the
responses (server errors, responses that break the schema, operations that
answer without authentication, ...). It is never pointed at the API itself:

- It talks to a ``ScopedProxy`` on 127.0.0.1 (``--url``), which forwards each
  request to the API's pinned address at the engagement's rate, up to
  ``max_requests``, and only with the configured methods (GET by default).
- It is told not to follow redirects (``--max-redirects 0``), and the proxy
  environment variables are cleared, so nothing it does leaves through
  another route.
- The identity's token never appears on its command line: Schemathesis sends
  a random placeholder and the proxy swaps in the real token. Its
  ``ignored_auth`` check removes the header, and the proxy leaves that alone.

The OpenAPI file is a local file named in the config; Schemathesis does not
fetch it. Results come from its JUnit report, saved in the evidence directory.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET  # noqa: N817 - the report is our own tool's local output
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..approval import ActionRequest
from ..config import SAFE_METHODS
from ..pinned_http import Endpoint, PinnedClient, RateLimiter
from ..scoped_proxy import Route, ScopedProxy
from .base import Finding

if TYPE_CHECKING:
    from .api_auth import ApiAuthCheck

#: Schemathesis failure codes, check names or titles (as in its JUnit report,
#: checked against Schemathesis 4.36 ``st explain``) -> taxonomy IDs.
CHECK_TAXONOMY: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("st401", "ignored_auth", "authentication not enforced"), ("OWASP-API02", "OWASP-A07")),
    (("st402", "object_level_authorization", "object-level authorization bypass"),
     ("OWASP-API01", "OWASP-A01")),
    (("st301", "use_after_free", "deleted resource still available"), ("OWASP-API01",)),
    (("st101", "st102", "not_a_server_error", "server error"), ("OWASP-API08", "OWASP-A10")),
    (("st201", "negative_data_rejection", "schema-violating request accepted"), ("OWASP-API08",)),
)
_PROXY_ENV = re.compile(r"^(https?|all|no)_proxy$", re.IGNORECASE)
MAX_TEXT = 1500


def check_taxonomy(text: str) -> list[str]:
    lowered = text.lower()
    tags: list[str] = []
    for words, ids in CHECK_TAXONOMY:
        if any(w in lowered for w in words):
            tags.extend(i for i in ids if i not in tags)
    return tags


def parse_junit(path: Path) -> tuple[int, list[dict[str, str]], list[dict[str, str]]]:
    """Return ``(test cases, failures, errors)`` from a Schemathesis JUnit report."""
    try:
        root = ET.parse(path).getroot()  # noqa: S314 - written by the local Schemathesis process
    except (OSError, ET.ParseError):
        return 0, [], []
    cases = 0
    failures: list[dict[str, str]] = []
    errors: list[dict[str, str]] = []
    for case in root.iter("testcase"):
        cases += 1
        name = case.get("name") or case.get("classname") or "?"
        for kind, bucket in (("failure", failures), ("error", errors)):
            for item in case.findall(kind):
                text = " ".join(filter(None, [item.get("message"), item.text])).strip()
                bucket.append({"operation": name, "text": text[:MAX_TEXT]})
    return cases, failures, errors


def build_command(command: str, spec: str, url: str, junit: str, methods: list[str], *, max_examples: int,
                  checks: list[str], auth: tuple[str, str] | None) -> list[str]:
    cmd = [command, "run", spec, "--url", url, "--max-examples", str(max_examples),
           "--max-redirects", "0", "--workers", "1", "--report", "junit", "--report-junit-path", junit,
           "--generation-database", "none"]
    for method in methods:
        cmd += ["--include-method", method.upper()]
    if checks:
        cmd += ["--checks", ",".join(checks)]
    if auth is not None:
        cmd += ["--header", f"{auth[0]}: {auth[1]}"]
    return cmd


class SchemathesisCheck:
    """Run Schemathesis for one API. Returns findings; records nothing."""

    def __init__(self, auth: ApiAuthCheck, limiter: RateLimiter) -> None:
        self.auth = auth
        self.c = auth.c
        self.limiter = limiter

    def run(self) -> list[Finding]:
        api, c = self.auth.api, self.c
        st = api.schemathesis
        if not st.enabled:
            return []
        findings = self.auth.prepare()

        def incomplete(reason: str) -> None:
            c.mark_incomplete(re.escape(f"{api.name}: Schemathesis: "), f"{api.name}: Schemathesis {reason}",
                              target=self.auth.host)

        if not self.auth.addresses:
            incomplete("not run: no address passed the scope check")
            return findings
        unsafe = [m.upper() for m in st.methods if m.upper() not in SAFE_METHODS]
        request = ActionRequest(
            phase=c.phase, target=self.auth.host,
            description=(
                f"Schemathesis fuzzing of {api.name} from {api.openapi_spec}: methods "
                f"{', '.join(m.upper() for m in st.methods)}, {st.max_examples} example(s) per operation, "
                f"at most {st.max_requests} requests at {c.config.scope.rate_limit_rps}/s through a loopback "
                f"proxy to {', '.join(self.auth.addresses)}"
                + (f" as {st.identity}" if st.identity else ", without credentials")
                + (f"; {', '.join(unsafe)} requests can change data" if unsafe else "")
            ),
            high_impact=bool(unsafe),
            permitted=c.config.permissions.active_scanning,
            step="schemathesis_writes" if unsafe else "",
        )
        if not c.approval.request(request):
            c.logger.info("webapp: %s: Schemathesis skipped (not approved)", api.name)
            incomplete("not approved")
            return findings
        target = self.auth.host
        if shutil.which(st.command) is None:
            c.logger.warning("webapp: %s not found; recording inconclusive", st.command)
            incomplete(f"not run: {st.command} unavailable")
            return findings + [Finding(
                phase=c.phase, target=target,
                title=f"{api.name}: Schemathesis not run: {st.command} unavailable",
                confidence="inconclusive", evidence={"api": api.name, "command": st.command})]
        if not Path(api.openapi_spec or "").is_file():
            incomplete("not run: OpenAPI file not found")
            return findings + [Finding(
                phase=c.phase, target=target,
                title=f"{api.name}: Schemathesis not run: OpenAPI file {api.openapi_spec} not found",
                confidence="inconclusive", evidence={"api": api.name, "spec": api.openapi_spec})]
        auth: tuple[str, str] | None = None
        placeholder = None
        if st.identity is not None:
            token = self.auth.token(st.identity)
            findings.extend(self.auth._drain())
            if token is None:
                incomplete(f"not run: no token for {st.identity}")
                return findings
            placeholder = "sa-placeholder-" + secrets.token_hex(8)
            auth = (api.auth_header, self.auth.client.auth_value(token))  # type: ignore[union-attr]

        base = Endpoint.parse(api.base_url)
        client = PinnedClient(Endpoint(base.scheme, base.host, base.port, "/"), self.auth.addresses,
                              self.limiter, timeout=30)
        route = Route("default", client, auth=auth, placeholder=placeholder)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        junit = c.evidence.directory / "artifacts" / f"schemathesis-{api.name}-{stamp}.xml"
        junit.parent.mkdir(parents=True, exist_ok=True)
        env = {k: v for k, v in os.environ.items() if not _PROXY_ENV.match(k)}
        env["NO_PROXY"] = "127.0.0.1,localhost"
        proxy = ScopedProxy([], methods=st.methods, max_requests=st.max_requests,
                            in_window=c.scope.in_time_window, default_route=route,
                            skip_patterns=api.skip_url_patterns)
        error: str | None = None
        proc: subprocess.CompletedProcess[str] | None = None
        with proxy, tempfile.TemporaryDirectory(prefix="zero-harm-ai-probe-st-") as workdir:
            url = proxy.base_url + base.path.rstrip("/")
            spec = str(Path(api.openapi_spec or "").resolve())
            cmd = build_command(
                st.command, spec, url, str(junit.resolve()), st.methods,
                max_examples=st.max_examples, checks=st.checks,
                auth=(api.auth_header, f"{api.auth_scheme} {placeholder}".strip()) if placeholder else None)
            c.logger.info("webapp: running %s (proxy -> %s)", " ".join(cmd), api.base_url)
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=st.timeout_seconds,
                                      check=False, cwd=workdir, env=env)
            except (subprocess.TimeoutExpired, OSError) as exc:
                error = f"{type(exc).__name__}: {exc}"

        evidence: dict[str, Any] = {"api": api.name, "spec": api.openapi_spec, "command": cmd,
                                    "identity": st.identity, **proxy.summary()}
        if proc is not None:
            evidence.update(returncode=proc.returncode,
                            output_tail=proxy.text_to_real(proc.stdout or "")[-2000:],
                            stderr_tail=proxy.text_to_real(proc.stderr or "")[-1000:])
        cases, failures, errors = parse_junit(junit)
        if junit.exists():
            evidence["junit_report"] = str(junit)
        if error is not None or proc is None or proc.returncode not in (0, 1) or not cases:
            reason = error or ("no test cases in the report" if proc and proc.returncode in (0, 1)
                               else f"exit code {proc.returncode if proc else '?'}")
            c.logger.error("webapp: %s: Schemathesis did not finish: %s", api.name, reason)
            incomplete(f"did not finish: {reason}")
            return findings + [Finding(
                phase=c.phase, target=target, title=f"{api.name}: Schemathesis did not finish: {reason}",
                confidence="inconclusive", evidence=evidence)]

        by_operation: dict[str, list[str]] = {}
        for item in failures:
            by_operation.setdefault(item["operation"], []).append(proxy.text_to_real(item["text"]))
        results = []
        for operation, texts in sorted(by_operation.items()):
            joined = "\n---\n".join(texts)
            results.append(Finding(
                phase=c.phase, target=target, title=f"{api.name}: Schemathesis: {operation} failed "
                f"{len(texts)} check(s)", confidence="lead", taxonomy=check_taxonomy(joined),
                # Mostly spec mismatches and server errors; worse ones show up in the API checks.
                severity="low",
                evidence={"api": api.name, "operation": operation,
                          "failures": [t[:MAX_TEXT] for t in texts[:10]]},
            ))
        complete = not (errors or proxy.exhausted or proxy.errors)
        if not complete:
            incomplete("stopped early: " + ("request budget used or time window closed" if proxy.exhausted
                                            else f"{len(errors) or proxy.errors} error(s)"))
        evidence.update(test_cases=cases, failures=len(failures), errors=errors[:10])
        c.logger.info("webapp: %s: Schemathesis: %d operation(s) with failures, %d request(s) forwarded",
                      api.name, len(results), proxy.forwarded)
        return findings + results + [Finding(
            phase=c.phase, target=target,
            title=f"{api.name}: Schemathesis completed: {len(results)} operation(s) with failures"
                  + ("" if complete else " (partial)"),
            summary=True,
            confidence="lead" if complete else "inconclusive", evidence=evidence)]
