"""Leaked-credential checks: known-breach lookups for the organization's credentials.

Second half of attack-surface discovery (roadmap E3). Attackers try passwords
and addresses from earlier breaches first (credential stuffing), so the agent
checks whether credentials of the organization are already in that data. Two
checks, both run inside the ``surface`` phase and both opt-in through
``leaked_credentials``:

- **Passwords** the engagement already holds (``leaked_credentials.passwords``
  and, if asked, the test accounts in ``apis[].identities``) are checked
  against Pwned Passwords. Online, by k-anonymity: only the first 5 hex
  characters of the password's SHA-1 hash go to ``api.pwnedpasswords.com``,
  with ``Add-Padding`` so the response size tells nothing either; the match
  is done locally. Offline (``pwned_passwords_local``), the same lookup reads
  a self-hosted copy from disk and nothing leaves the machine.
- **Email addresses** in ``leaked_credentials.emails`` are looked up with the
  Have I Been Pwned breached-account API, which is sent each address in full.
  That is target data going to an outside service, so the engagement must
  record the client's written OK (``email_lookup_authorization``), preflight
  warns, and the lookup goes through the approval gate.

The target is never contacted. Requests go only to the fixed https URLs below,
TLS is verified, redirects are refused, responses are size capped, and the
HIBP API key is read from an environment variable and is only put in the
``hibp-api-key`` header: never logged, stored or reported. Passwords and
hashes never appear in logs, evidence or the report; findings name a
password only by its label and an email address by its name (the address
itself is redacted by the evidence store).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from ..approval import ActionRequest
from ..config import LeakedCredentials, email_domain, surface_root_problem
from ..scope import ScopeError
from .base import Finding

PWNED_PASSWORDS_HOST = "api.pwnedpasswords.com"
PWNED_PASSWORDS_URL = f"https://{PWNED_PASSWORDS_HOST}/range/"
HIBP_HOST = "haveibeenpwned.com"
HIBP_URL = f"https://{HIBP_HOST}/api/v3/breachedaccount/"
_ALLOWED_PREFIXES = (PWNED_PASSWORDS_URL, HIBP_URL)
#: Largest response read. A padded range answer is about 40 KB; a full
#: breach list for one address is far below this.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
#: Most breaches kept per address.
MAX_BREACHES = 500
#: Longest Retry-After the lookup waits for before stopping.
MAX_RETRY_WAIT_SECONDS = 120
SOURCE_LABELS = {
    "pwned_passwords": f"Pwned Passwords ({PWNED_PASSWORDS_HOST})",
    "pwned_passwords_local": "Pwned Passwords (self-hosted copy, no network)",
    "hibp_breaches": f"Have I Been Pwned ({HIBP_HOST})",
}
#: Finding title prefixes (also used for mark_incomplete).
PASSWORD_PREFIX = "Password found in known data breaches: "  # noqa: S105 - a title
EMAIL_PREFIX = "Email address found in known data breaches: "
PASSWORD_SUMMARY = "Leaked-password check"  # noqa: S105 - a title
EMAIL_SUMMARY = "Email breach lookup"
#: Authentication Failures: OWASP Top 10:2025 lists permitting known-breached
#: passwords and credential stuffing under A07.
TAXONOMY = ["OWASP-A07"]
_HEX_SUFFIX_RE = re.compile(r"^[0-9A-F]{35}$")
_HIBP_NAME_RE = re.compile(r"^[A-Za-z0-9 ._'()&+-]{1,100}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")


@dataclass
class FetchResult:
    status: int
    body: bytes
    retry_after: str | None = None


#: ``fetch(url, headers, timeout) -> FetchResult``; raises ``OSError`` on network errors.
Fetch = Callable[[str, dict[str, str], int], FetchResult]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: requests must stay on the fixed service URLs."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _http_fetch(url: str, headers: dict[str, str], timeout: int) -> FetchResult:
    if not url.startswith(_ALLOWED_PREFIXES):
        raise ValueError("refusing to fetch: not a fixed Have I Been Pwned URL")
    context = ssl.create_default_context()  # verifies the certificate and host name
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(url, headers={"User-Agent": "zero-harm-ai-probe", **headers})  # noqa: S310
    try:
        with opener.open(request, timeout=timeout) as resp:  # fixed https URL, checked above
            body = resp.read(MAX_RESPONSE_BYTES + 1)
            return FetchResult(resp.status, body, resp.headers.get("Retry-After"))
    except urllib.error.HTTPError as exc:
        body = exc.read(64 * 1024) if exc.fp is not None else b""
        return FetchResult(exc.code, body, exc.headers.get("Retry-After") if exc.headers else None)


def sha1_hex(password: str) -> str:
    """Upper-case SHA-1 of ``password``, as Pwned Passwords indexes it."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324 - HIBP's index format


def parse_range(body: str, suffix: str) -> int:
    """Times ``suffix`` was seen in a range answer (``SUFFIX:COUNT`` lines); 0 if absent.

    Padding lines (count 0) and malformed lines are ignored.
    """
    for line in body.splitlines():
        part, sep, count = line.strip().partition(":")
        if not sep or part.upper() != suffix:
            continue
        count = count.strip()
        if count.isdigit() and len(count) <= 12:
            return int(count)
    return 0


@dataclass
class _Password:
    label: str
    env: str


@dataclass
class _Run:
    queries: int = 0
    error: str | None = None
    waits: list[float] = field(default_factory=list)


class LeakedCredentialCheck:
    """Runs the checks for one engagement; built by the surface phase."""

    def __init__(self, component: Any, *, fetch: Fetch | None = None,
                 sleep: Callable[[float], None] | None = None,
                 environ: Any = None) -> None:
        self.c = component
        self.lc: LeakedCredentials = component.config.leaked_credentials
        self._fetch = fetch or _http_fetch
        self._sleep = sleep or time.sleep
        self._environ = os.environ if environ is None else environ

    def run(self) -> list[Finding]:
        findings: list[Finding] = []
        source = next((s for s in self.lc.sources if s.startswith("pwned_passwords")), None)
        if source:
            findings.extend(self._check_passwords(source))
        if "hibp_breaches" in self.lc.sources:
            findings.extend(self._check_emails())
        return findings

    # --- Passwords ----------------------------------------------------------------

    def passwords(self) -> list[_Password]:
        out = [_Password(p.name, p.env) for p in self.lc.passwords]
        if self.lc.check_api_identity_passwords:
            for api in self.c.config.apis:
                for ident in api.identities:
                    if ident.password_env:
                        label = f"apis[{api.name}].identities[{ident.name}]"
                        out.append(_Password(label, ident.password_env))
        return out

    def _check_passwords(self, source: str) -> list[Finding]:
        label = SOURCE_LABELS[source]
        entries = self.passwords()
        self.c.logger.info("surface: checking %d password(s) with %s; %s", len(entries), label,
                           "only the first 5 characters of each SHA-1 hash are sent"
                           if source == "pwned_passwords" else "nothing is sent")
        run = _Run()
        found: list[Finding] = []
        checked: list[str] = []
        not_set: list[str] = []
        failed: list[str] = []
        for entry in entries:
            password = self._environ.get(entry.env, "")
            if not password:
                not_set.append(entry.label)
                self.c.logger.warning("surface: password %s not checked: $%s is not set",
                                      entry.label, entry.env)
                continue
            digest = sha1_hex(password)
            prefix, suffix = digest[:5], digest[5:]
            if source == "pwned_passwords_local":
                body = self._local_range(prefix, run)
            else:
                body = self._online_range(prefix, run)
            if body is None:
                failed.append(entry.label)
                self.c.logger.warning("surface: password %s not checked: %s", entry.label, run.error)
                if source == "pwned_passwords" and run.error and "request failed" not in run.error:
                    break  # The service is refusing us; do not keep sending.
                continue
            checked.append(entry.label)
            count = parse_range(body, suffix)
            if count:
                self.c.logger.warning("surface: %s%s (seen %d times)", PASSWORD_PREFIX, entry.label, count)
                found.append(Finding(
                    phase=self.c.phase, target="credentials",
                    title=f"{PASSWORD_PREFIX}{entry.label}",
                    confidence="confirmed",
                    # A known password opens the account to the first credential-stuffing run.
                    severity="high",
                    evidence={
                        "label": entry.label,
                        "environment_variable": entry.env,
                        "times_seen": count,
                        "source": label,
                        "advice": "Change this password everywhere it is used; attackers try breached "
                                  "passwords first (credential stuffing).",
                    },
                    taxonomy=list(TAXONOMY),
                ))
        skipped = [e.label for e in entries if e.label not in checked and e.label not in not_set]
        complete = not not_set and not skipped
        if not complete:
            reason = run.error or "some passwords were not set"
            self.c.mark_incomplete(re.escape(PASSWORD_PREFIX), reason, target="credentials")
        title = (f"{PASSWORD_SUMMARY} completed: {len(found)} of {len(checked)} password(s) "
                 "found in known breaches" + ("" if complete else " (partial)"))
        if not checked and entries:
            title = f"{PASSWORD_SUMMARY} failed: {run.error or 'no password was set'}"
        evidence: dict[str, Any] = {
            "source": label,
            "sent_to_source": ("first 5 hex characters of each password's SHA-1 hash (k-anonymity), "
                               "with response padding" if source == "pwned_passwords" else "nothing"),
            "checked": checked,
            "found": [f.evidence["label"] for f in found],
            "not_set": not_set,
            "not_checked": skipped,
            "queries": run.queries,
        }
        if run.error:
            evidence["stopped"] = run.error
        self.c.logger.info("surface: %s", title)
        summary = Finding(phase=self.c.phase, target="credentials", title=title,
                          confidence="inconclusive", evidence=evidence, summary=True)
        return [summary, *found]

    def _online_range(self, prefix: str, run: _Run) -> str | None:
        url = PWNED_PASSWORDS_URL + prefix
        for attempt in range(2):
            if attempt:
                self._sleep(2)
            run.queries += 1
            try:
                result = self._fetch(url, {"Add-Padding": "true"}, self.lc.timeout_seconds)
            except (OSError, ValueError) as exc:
                run.error = f"Pwned Passwords request failed: {type(exc).__name__}"
                continue
            if result.status >= 500:
                run.error = f"Pwned Passwords returned HTTP {result.status}"
                continue
            if result.status != 200:
                run.error = f"Pwned Passwords returned HTTP {result.status}"
                return None
            if len(result.body) > MAX_RESPONSE_BYTES:
                run.error = "Pwned Passwords response too large"
                return None
            try:
                body = result.body.decode("ascii")
            except UnicodeDecodeError:
                run.error = "Pwned Passwords returned an unexpected response"
                return None
            run.error = None
            return body
        return None

    def _local_range(self, prefix: str, run: _Run) -> str | None:
        path = Path(self.lc.pwned_passwords_dir) / f"{prefix}.txt"
        run.queries += 1
        try:
            with path.open("rb") as fh:
                data = fh.read(MAX_RESPONSE_BYTES + 1)
        except OSError:
            run.error = f"self-hosted Pwned Passwords copy has no {prefix}.txt (incomplete download?)"
            return None
        if len(data) > MAX_RESPONSE_BYTES:
            run.error = f"self-hosted Pwned Passwords file {prefix}.txt is too large"
            return None
        return data.decode("ascii", errors="replace")

    # --- Email addresses ------------------------------------------------------------

    def _check_emails(self) -> list[Finding]:
        lc = self.lc
        label = SOURCE_LABELS["hibp_breaches"]
        findings: list[Finding] = []
        for entry in lc.emails:
            # Validation refuses an out-of-scope domain; fail closed if it is bypassed.
            problem = surface_root_problem(email_domain(entry.address), self.c.config.scope)
            if problem:
                raise ScopeError(f"leaked_credentials.emails[{entry.name}] refused: domain {problem}")

        key = self._environ.get(lc.hibp_api_key_env, "")
        if not key:
            reason = f"${lc.hibp_api_key_env} is not set (HIBP API key)"
            return [self._email_not_run(reason)]

        names = ", ".join(e.name for e in lc.emails)
        description = (f"Send {len(lc.emails)} email address(es) of the organization in full to {label} "
                       f"to list known breaches ({names}). Client authorization: "
                       f"{lc.email_lookup_authorization}")
        domains = sorted({email_domain(e.address) for e in lc.emails})
        if not self.c.approval.request(ActionRequest(
            phase=self.c.phase, target=domains[0], description=description, permitted=True,
        )):
            return [self._email_not_run("not approved")]

        self.c.logger.info("surface: looking up %d email address(es) with %s (%d request(s)/min)",
                           len(lc.emails), label, lc.hibp_requests_per_minute)
        interval = math.ceil(60 / lc.hibp_requests_per_minute * 10) / 10
        run = _Run()
        found: list[str] = []
        clean: list[str] = []
        failed: list[str] = []
        for i, entry in enumerate(lc.emails):
            if i:
                self._sleep(interval)
            breaches = self._breaches(entry.address, key, run)
            if breaches is None:
                failed.append(entry.name)
                self.c.logger.warning("surface: email %s not looked up: %s", entry.name, run.error)
                if run.error and run.error.startswith("stop:"):
                    break
                continue
            if not breaches:
                clean.append(entry.name)
                continue
            found.append(entry.name)
            findings.append(self._email_finding(entry, breaches))
            self.c.logger.warning("surface: %s%s (%d breach(es))", EMAIL_PREFIX, entry.name, len(breaches))
        not_checked = [e.name for e in lc.emails if e.name not in found + clean]
        error = run.error.removeprefix("stop: ") if run.error else None
        complete = not not_checked
        if not complete:
            self.c.mark_incomplete(re.escape(EMAIL_PREFIX), error or "some addresses were not looked up")
        checked = len(found) + len(clean)
        if not checked:
            title = f"{EMAIL_SUMMARY} failed: {error or 'no address was looked up'}"
        else:
            title = (f"{EMAIL_SUMMARY} completed: {len(found)} of {checked} address(es) "
                     "found in known breaches" + ("" if complete else " (partial)"))
        evidence: dict[str, Any] = {
            "source": label,
            "sent_to_source": "each listed email address in full",
            "client_authorization": lc.email_lookup_authorization,
            "found": found,
            "not_found": clean,
            "not_checked": not_checked,
            "queries": run.queries,
            "include_unverified": lc.include_unverified,
        }
        if error:
            evidence["stopped"] = error
        self.c.logger.info("surface: %s", title)
        summary = Finding(phase=self.c.phase, target=domains[0], title=title,
                          confidence="inconclusive", evidence=evidence, summary=True)
        return [summary, *findings]

    def _email_not_run(self, reason: str) -> Finding:
        self.c.logger.warning("surface: email breach lookup not run: %s", reason)
        self.c.mark_incomplete(re.escape(EMAIL_PREFIX), reason)
        target = email_domain(self.lc.emails[0].address) if self.lc.emails else "credentials"
        return Finding(phase=self.c.phase, target=target, title=f"{EMAIL_SUMMARY} not run: {reason}",
                       confidence="inconclusive",
                       evidence={"source": SOURCE_LABELS["hibp_breaches"], "reason": reason,
                                 "not_checked": [e.name for e in self.lc.emails]},
                       summary=True)

    def _breaches(self, address: str, key: str, run: _Run) -> list[dict[str, Any]] | None:
        """Breaches for one address ([] when none), or None with ``run.error``.

        ``run.error`` starts with ``stop:`` when no further address should be sent.
        """
        params = {"truncateResponse": "false"}
        if not self.lc.include_unverified:
            params["IncludeUnverified"] = "false"
        url = (HIBP_URL + urllib.parse.quote(address.strip().lower(), safe="")
               + "?" + urllib.parse.urlencode(params))
        headers = {"hibp-api-key": key}
        retried = False
        for attempt in range(3):
            run.queries += 1
            try:
                result = self._fetch(url, headers, self.lc.timeout_seconds)
            except (OSError, ValueError) as exc:
                run.error = f"Have I Been Pwned request failed: {type(exc).__name__}"
                if attempt:
                    return None
                self._sleep(2)
                continue
            if result.status == 404:
                run.error = None
                return []
            if result.status == 429:
                wait = _seconds(result.retry_after)
                if retried or wait is None or wait > MAX_RETRY_WAIT_SECONDS:
                    after = f"; retry after {result.retry_after}s" if wait is not None else ""
                    run.error = ("stop: Have I Been Pwned rate limit reached (lower "
                                 f"hibp_requests_per_minute to the subscription's limit){after}")
                    return None
                retried = True
                run.waits.append(wait)
                self._sleep(wait)
                continue
            if result.status == 401:
                run.error = ("stop: Have I Been Pwned rejected the API key in "
                             f"${self.lc.hibp_api_key_env} (HTTP 401)")
                return None
            if result.status == 403:
                run.error = "stop: Have I Been Pwned refused the request (HTTP 403)"
                return None
            if result.status >= 500 and not attempt:
                run.error = f"Have I Been Pwned returned HTTP {result.status}"
                self._sleep(2)
                continue
            if result.status != 200:
                run.error = f"Have I Been Pwned returned HTTP {result.status}"
                return None
            if len(result.body) > MAX_RESPONSE_BYTES:
                run.error = "Have I Been Pwned response too large"
                return None
            try:
                data = json.loads(result.body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                run.error = "Have I Been Pwned returned invalid JSON"
                return None
            if not isinstance(data, list):
                run.error = "Have I Been Pwned returned an unexpected response"
                return None
            run.error = None
            return [b for b in (clean_breach(item) for item in data[:MAX_BREACHES]) if b]
        return None

    def _email_finding(self, entry: Any, breaches: list[dict[str, Any]]) -> Finding:
        exposed: set[str] = set()
        for b in breaches:
            exposed.update(b.get("data_classes") or [])
        has_passwords = "Passwords" in exposed
        newest = max((b.get("breach_date") or "" for b in breaches), default="") or None
        return Finding(
            phase=self.c.phase, target=email_domain(entry.address),
            title=f"{EMAIL_PREFIX}{entry.name}",
            confidence="lead",
            # Exposed passwords may still work somewhere; other data mostly feeds phishing.
            severity="medium" if has_passwords else "low",
            evidence={
                "name": entry.name,
                "address": entry.address,
                "breach_count": len(breaches),
                "newest_breach_date": newest,
                "passwords_exposed": has_passwords,
                "data_exposed": sorted(exposed),
                "breaches": breaches,
                "source": SOURCE_LABELS["hibp_breaches"],
                "advice": ("Make sure the account's password was changed after each breach and is not "
                           "reused, and that it uses MFA." if has_passwords else
                           "Expect targeted phishing; check the account uses MFA."),
            },
            taxonomy=list(TAXONOMY),
        )


def preflight(config: Any, environ: Any) -> tuple[list[str], list[str]]:
    """``(blocking problems, warnings)`` for ``leaked_credentials``: what each service sees."""
    lc: LeakedCredentials = config.leaked_credentials
    if not lc.enabled:
        return [], []
    problems: list[str] = []
    warnings: list[str] = []
    check = LeakedCredentialCheck(SimpleNamespace(config=config), environ=environ)
    passwords = check.passwords()
    if "pwned_passwords" in lc.sources:
        warnings.append(
            f"leaked_credentials: {SOURCE_LABELS['pwned_passwords']} will be sent the first 5 characters of "
            f"the SHA-1 hash of {len(passwords)} password(s), never a password or a full hash.")
    if "pwned_passwords_local" in lc.sources:
        warnings.append(f"leaked_credentials: {len(passwords)} password(s) are checked against the "
                        f"self-hosted copy in {lc.pwned_passwords_dir}; nothing is sent.")
    unset = sorted({p.env for p in passwords if not environ.get(p.env)})
    if unset:
        warnings.append("leaked_credentials: these password variables are not set, so those passwords "
                        "are not checked: " + ", ".join(f"${v}" for v in unset))
    if "hibp_breaches" in lc.sources:
        warnings.append(
            f"leaked_credentials: {SOURCE_LABELS['hibp_breaches']} will be sent {len(lc.emails)} email "
            f"address(es) in full ({', '.join(e.name for e in lc.emails)}); client authorization: "
            f"{lc.email_lookup_authorization}.")
        if not environ.get(lc.hibp_api_key_env):
            problems.append(f"leaked_credentials: hibp_breaches needs an API key in ${lc.hibp_api_key_env}, "
                            "which is not set.")
    return problems, warnings


def clean_breach(item: Any) -> dict[str, Any] | None:
    """The fields kept from one HIBP breach record (untrusted input), or None."""
    if not isinstance(item, dict):
        return None
    name = item.get("Name")
    if not isinstance(name, str) or not _HIBP_NAME_RE.match(name):
        return None

    def text(key: str, limit: int = 200) -> str | None:
        value = item.get(key)
        return value[:limit] if isinstance(value, str) else None

    def date(key: str) -> str | None:
        value = item.get(key)
        return value[:25] if isinstance(value, str) and _DATE_RE.match(value) else None

    classes = item.get("DataClasses")
    count = item.get("PwnCount")
    out: dict[str, Any] = {
        "name": name,
        "title": text("Title"),
        "domain": text("Domain", 253),
        "breach_date": date("BreachDate"),
        "added_date": date("AddedDate"),
        "pwn_count": count if isinstance(count, int) and not isinstance(count, bool) else None,
        "data_classes": sorted({c[:60] for c in classes if isinstance(c, str)})[:50]
        if isinstance(classes, list) else [],
    }
    for flag, key in (("verified", "IsVerified"), ("fabricated", "IsFabricated"), ("spam_list", "IsSpamList"),
                      ("malware", "IsMalware"), ("stealer_log", "IsStealerLog")):
        value = item.get(key)
        if isinstance(value, bool):
            out[flag] = value
    return out


def _seconds(value: str | None) -> int | None:
    value = (value or "").strip()
    return int(value) if value.isdigit() and len(value) <= 6 else None
