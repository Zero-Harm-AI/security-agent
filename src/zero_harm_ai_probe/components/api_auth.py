"""API authentication and authorization checks (OWASP API Security Top 10).

Everything here is configured explicitly in the engagement's ``apis`` section:
the base URL, the test identities, the objects and endpoints to try, and the
accounts password guessing may touch. Nothing a target returns adds a target,
an account or a path.

Checks, by the approval they need:

- **Read-only checks** (``active_scanning`` or approval): log the identities
  in; inspect their JWTs offline (``alg: none``, missing or very long expiry,
  an HMAC key from a short list of well-known keys, tested locally); send
  forged tokens (``alg: none``, signature removed or altered) to
  ``check_path``; BOLA reads of each configured object as every other
  identity and anonymously; function-level reads of privileged endpoints as
  identities whose role is not allowed; and whether a token still works after
  logout.
- **State-changing checks** (always a human, ``high_impact``): privileged
  endpoints with a method other than GET/HEAD/OPTIONS (config validation also
  requires ``permissions.destructive_checks``), and mass assignment, which
  writes extra fields and reads them back.
- **Login attacks** (always a human, ``high_impact``, run last): password
  guessing against the accounts listed in ``password_guessing.accounts`` only,
  at most ``lockout_threshold - 1`` passwords each, spaced out, stopping at the
  first sign of throttling; and the lockout probe, which sends wrong passwords
  for one identity on purpose and may lock it.

Every request goes through ``PinnedClient`` to the address ``ScopeGuard.pin``
checked, waits on the phase's ``RateLimiter``, counts against
``max_requests`` and stops when the time window closes. Passwords and tokens
come from environment variables; they never go in findings or the log, and
key-name redaction masks any field that looks like one.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ..approval import ActionRequest
from ..config import (
    DEFAULT_JWT_SECRETS,
    MAX_ATTEMPTS_PER_ACCOUNT,
    SAFE_METHODS,
    ApiIdentity,
    ApiTarget,
    endpoint_host,
)
from ..pinned_http import Endpoint, PinnedClient, RateLimiter, Response
from .base import Finding

if TYPE_CHECKING:
    from ..scope import PinnedTarget
    from .base import Component

USER_AGENT = "zero-harm-ai-probe-api/0.1 (authorized security assessment)"
EXCERPT = 300
THROTTLE_STATUSES = (423, 429)

TAX_AUTHN = ["OWASP-API02", "OWASP-A07"]
TAX_JWT_KEY = ["OWASP-API02", "OWASP-A07", "OWASP-A04"]
TAX_BOLA = ["OWASP-API01", "OWASP-A01"]
TAX_ANON_OBJECT = ["OWASP-API01", "OWASP-API02", "OWASP-A01"]
TAX_BFLA = ["OWASP-API05", "OWASP-A01"]
TAX_MASS_ASSIGNMENT = ["OWASP-API03", "OWASP-A01"]
TAX_NO_LOCKOUT = ["OWASP-API02", "OWASP-API04", "OWASP-A07"]
#: ``(title, confidence, severity, taxonomy, evidence)`` of a problem seen in a token itself.
_JwtProblem = tuple[str, str, str, list[str], dict[str, Any]]


class BudgetExhausted(RuntimeError):
    """The API's request budget is used up or the time window closed."""


# --- Helpers -------------------------------------------------------------------------


def substitute(value: Any, mapping: dict[str, str]) -> Any:
    """Replace placeholders (``$USERNAME``, ``$RUN_ID``) in every string inside ``value``."""
    if isinstance(value, str):
        for key, replacement in mapping.items():
            value = value.replace(key, replacement)
        return value
    if isinstance(value, dict):
        return {substitute(k, mapping): substitute(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, mapping) for v in value]
    return value


def dig(data: Any, path: str) -> Any:
    """Follow a dot path (``authentication.token``, ``items.0.id``) into parsed JSON."""
    for part in path.split("."):
        if isinstance(data, dict):
            data = data.get(part)
        elif isinstance(data, list) and part.isdigit() and int(part) < len(data):
            data = data[int(part)]
        else:
            return None
    return data


def json_body(resp: Response | None) -> Any:
    if resp is None:
        return None
    try:
        return json.loads(resp.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def ok(resp: Response | None) -> bool:
    return resp is not None and 200 <= resp.status < 300


def excerpt(resp: Response | None) -> str:
    if resp is None:
        return ""
    text = resp.body[:EXCERPT * 2].decode("utf-8", "replace")
    return text if len(text) <= EXCERPT else text[:EXCERPT] + "…"


def body_hash(resp: Response) -> str:
    return hashlib.sha256(resp.body).hexdigest()[:16]


def _walk_dicts(data: Any) -> Iterator[dict[str, Any]]:
    if isinstance(data, dict):
        yield data
        for value in data.values():
            yield from _walk_dicts(value)
    elif isinstance(data, list):
        for value in data:
            yield from _walk_dicts(value)


def _same(a: Any, b: Any) -> bool:
    return a == b or (not isinstance(a, (dict, list)) and str(a).lower() == str(b).lower())


def fields_set(data: Any, extra: dict[str, Any], match: dict[str, Any]) -> list[str]:
    """Names of ``extra`` fields whose value shows up in an object of ``data``
    that also has every ``match`` field value."""
    found: set[str] = set()
    for obj in _walk_dicts(data):
        if not all(k in obj and _same(obj[k], v) for k, v in match.items()):
            continue
        found.update(k for k, v in extra.items() if k in obj and _same(obj[k], v))
    return sorted(found)


#: Field names that grant privileges ("admin", "is_admin", "role", "roles", "is_superuser", ...).
_PRIVILEGE_FIELD = re.compile(r"admin|role|super|staff|privilege|permission|owner", re.IGNORECASE)
#: Values that mean "admin" in a role-like field ("admin", "root", "superuser", "owner").
_PRIVILEGE_VALUE = re.compile(r"admin|root|super|owner", re.IGNORECASE)


def grants_admin(stuck: list[str], extra: dict[str, Any]) -> bool:
    """Whether a stored mass-assignment field made the user an admin: a privilege-like
    field set to true (``admin: true``) or to an admin-like value (``role: admin``)."""
    for name in stuck:
        if not _PRIVILEGE_FIELD.search(name):
            continue
        values = extra.get(name)
        values = values if isinstance(values, list) else [values]
        for value in values:
            if value is True or (isinstance(value, str) and _PRIVILEGE_VALUE.search(value)):
                return True
    return False


# --- JWT -----------------------------------------------------------------------------


def b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class JWT:
    header: dict[str, Any]
    payload: dict[str, Any]
    header_b64: str
    payload_b64: str
    signature: bytes

    @property
    def alg(self) -> str:
        return str(self.header.get("alg", ""))

    @property
    def signing_input(self) -> bytes:
        return f"{self.header_b64}.{self.payload_b64}".encode("ascii")


def parse_jwt(token: str) -> JWT | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
        signature = b64url_decode(parts[2]) if parts[2] else b""
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return JWT(header, payload, parts[0], parts[1], signature)


_HMAC = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def guess_hmac_key(jwt: JWT, keys: list[str]) -> int | None:
    """Index of the key in ``keys`` that signed ``jwt`` (HS256/384/512), or None.

    Runs locally; nothing is sent to the target.
    """
    digest = _HMAC.get(jwt.alg.upper())
    if digest is None or not jwt.signature:
        return None
    for i, key in enumerate(keys):
        if hmac.compare_digest(hmac.new(key.encode(), jwt.signing_input, digest).digest(), jwt.signature):
            return i
    return None


def forged_tokens(jwt: JWT) -> list[tuple[str, str]]:
    """Tokens a server that checks signatures must refuse, with a label each."""
    def header(alg: str) -> str:
        return b64url(json.dumps({**jwt.header, "alg": alg}, separators=(",", ":")).encode())

    tokens = [
        ("alg none", f"{header('none')}.{jwt.payload_b64}."),
        ("alg None", f"{header('None')}.{jwt.payload_b64}."),
        ("signature removed", f"{jwt.header_b64}.{jwt.payload_b64}."),
    ]
    if jwt.signature:
        altered = bytes([jwt.signature[0] ^ 0x01]) + jwt.signature[1:]
        tokens.append(("signature altered", f"{jwt.header_b64}.{jwt.payload_b64}.{b64url(altered)}"))
    return tokens


# --- HTTP client for one API -----------------------------------------------------------


class ApiClient:
    """Requests to one API's pinned address, within its budget and time window."""

    def __init__(self, component: Component, api: ApiTarget, addresses: tuple[str, ...],
                 limiter: RateLimiter, timeout: float = 20.0) -> None:
        self.c = component
        self.api = api
        base = Endpoint.parse(api.base_url)
        self.base_path = base.path.rstrip("/")
        self.client = PinnedClient(Endpoint(base.scheme, base.host, base.port, "/"), addresses, limiter,
                                   timeout=timeout)
        self.sent = 0
        self.errors = 0

    def url(self, path: str) -> str:
        return self.api.base_url.rstrip("/") + path

    def auth_value(self, token: str) -> str:
        return f"{self.api.auth_scheme} {token}" if self.api.auth_scheme else token

    def send(self, method: str, path: str, *, token: str | None = None, body: Any = None) -> Response | None:
        """Send one request; None on a network error. Raises ``BudgetExhausted``."""
        if self.sent >= self.api.max_requests:
            raise BudgetExhausted(f"request budget ({self.api.max_requests}) used")
        if not self.c.scope.in_time_window():
            raise BudgetExhausted("time window closed")
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json, */*"}
        data = None
        if body is not None:
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            headers["Content-Type"] = "text/plain" if isinstance(body, str) else "application/json"
        if token is not None:
            headers[self.api.auth_header] = self.auth_value(token)
        self.sent += 1
        try:
            return self.client.request(method.upper(), self.base_path + path, body=data, headers=headers)
        except (OSError, http.client.HTTPException) as exc:
            self.errors += 1
            self.c.logger.warning("webapp: %s %s %s failed: %s", self.api.name, method.upper(), path,
                                  type(exc).__name__)
            return None


# --- The checks -------------------------------------------------------------------------


class ApiAuthCheck:
    """Authentication and authorization checks for one configured API.

    ``run_access`` runs the read-only and state-changing checks,
    ``run_login_attacks`` the password guessing and lockout probe. The webapp
    phase runs Schemathesis and the ZAP API scan in between, using
    ``token()`` for their identity. Methods return findings; the phase records them.
    """

    def __init__(self, component: Component, limiter: RateLimiter, api: ApiTarget) -> None:
        self.c = component
        self.limiter = limiter
        self.api = api
        self.host = endpoint_host(api.base_url)
        self.pinned: PinnedTarget | None = None
        self.client: ApiClient | None = None
        self.identities = {i.name: i for i in api.identities}
        self._tokens: dict[str, str | None] = {}
        self._pending: list[Finding] = []
        #: Set when a run stopped early (budget, time window).
        self.stopped: str | None = None
        self.sleep = time.sleep

    # --- Setup ---------------------------------------------------------------

    def prepare(self) -> list[Finding]:
        """Scope-check and pin the API host once. Returns the pinning findings."""
        if self.pinned is not None:
            return []
        self.c.scope.require(self.host)  # Fail closed: ScopeError aborts the run.
        self.pinned, findings = self.c.pin_target(self.host)
        if self.pinned.addresses:
            self.client = ApiClient(self.c, self.api, self.pinned.addresses, self.limiter)
        else:
            self.mark_incomplete("not run: no address passed the scope check")
        return findings

    def mark_incomplete(self, reason: str) -> None:
        """Earlier API check findings of this API were not looked for again.

        Covers every ``{api}: ...`` finding except the ZAP API scan's and
        Schemathesis', which record their own.
        """
        self.c.mark_incomplete(re.escape(f"{self.api.name}: ") + "(?!ZAP API |Schemathesis)",
                               f"{self.api.name}: API checks {reason}", target=self.host)

    @property
    def addresses(self) -> tuple[str, ...]:
        return self.pinned.addresses if self.pinned else ()

    def _finding(self, title: str, confidence: str = "lead", taxonomy: list[str] | None = None,
                 summary: bool = False, severity: str | None = None, **evidence: Any) -> Finding:
        return Finding(phase=self.c.phase, target=self.host, title=f"{self.api.name}: {title}",
                       confidence=confidence, summary=summary,  # type: ignore[arg-type]
                       evidence={"api": self.api.name, **evidence}, taxonomy=list(taxonomy or []),
                       severity=severity)

    def _approve(self, description: str, *, high_impact: bool, step: str = "") -> bool:
        request = ActionRequest(
            phase=self.c.phase, target=self.host,
            description=f"{description} [{self.api.name} {self.api.base_url} via "
                        f"{', '.join(self.addresses)}, {self.c.config.scope.rate_limit_rps}/s]",
            high_impact=high_impact,
            permitted=self.c.config.permissions.active_scanning,
            step=step,
        )
        if self.c.approval.request(request):
            return True
        self.mark_incomplete(f"step {step or description.split(':')[0]} not approved")
        return False

    # --- Identities -----------------------------------------------------------

    def login(self, username: str, password: str) -> tuple[Response | None, str | None]:
        """Log in once. Returns the response and the token (None if login failed)."""
        assert self.client is not None and self.api.login is not None  # noqa: S101
        login = self.api.login
        body = substitute(login.body, {"$USERNAME": username, "$PASSWORD": password})
        resp = self.client.send(login.method, login.path, body=body)
        if resp is None or resp.status not in login.success_status:
            return resp, None
        token = dig(json_body(resp), login.token_field)
        return resp, token if isinstance(token, str) and token else None

    def _password(self, ident: ApiIdentity) -> str | None:
        return os.environ.get(ident.password_env) if ident.password_env else None

    def token(self, name: str, *, fresh: bool = False) -> str | None:
        """A working token for identity ``name`` (from ``token_env`` or by logging in)."""
        if name in self._tokens and not fresh:
            return self._tokens[name]
        ident = self.identities[name]
        token: str | None = None
        problem = ""
        if ident.token_env and not fresh:
            token = os.environ.get(ident.token_env) or None
            problem = "" if token else f"${ident.token_env} is not set"
        if token is None and ident.username and ident.password_env and self.api.login:
            password = self._password(ident)
            if not password:
                problem = f"${ident.password_env} is not set"
            else:
                resp, token = self.login(ident.username, password)
                if token is None:
                    status = resp.status if resp is not None else "no response"
                    problem = f"login failed ({status})"
                self.c.logger.info("webapp: %s: login as %s: %s", self.api.name, name,
                                   "ok" if token else problem)
        if token is None and not fresh:
            self._pending.append(self._finding(
                f"identity {name} has no token ({problem or 'no way to get one'}); its checks were skipped",
                "inconclusive", identity=name))
        if not fresh:
            self._tokens[name] = token
        return token

    def _drain(self) -> list[Finding]:
        pending, self._pending = self._pending, []
        return pending

    # --- Entry points ------------------------------------------------------------

    def run_access(self) -> list[Finding]:
        findings = self.prepare()
        if self.client is None:
            return findings
        api = self.api
        safe_eps = [e for e in api.privileged_endpoints if e.method.upper() in SAFE_METHODS]
        unsafe_eps = [e for e in api.privileged_endpoints if e.method.upper() not in SAFE_METHODS]
        parts = []
        if api.identities:
            parts.append(f"log in or load tokens for {len(api.identities)} test identit(ies)")
        if api.jwt_checks and api.identities:
            parts.append("inspect their JWTs offline" + (
                " and send forged tokens (alg none, no or altered signature) to " + api.check_path
                if api.check_path else ""))
        if api.objects:
            parts.append(f"read {len(api.objects)} object(s) as every other identity and anonymously (BOLA)")
        if safe_eps:
            parts.append(f"call {len(safe_eps)} privileged read endpoint(s) as lower roles")
        if api.logout and api.check_path:
            parts.append("log one identity out and re-use its token")
        results: list[Finding] = []
        ran = False
        if parts and self._approve(
            "API auth checks (read-only): " + "; ".join(parts) + f". At most {api.max_requests} requests",
            high_impact=False,
        ):
            ran = True
            self._guarded(results, self._jwt_checks, self._bola, lambda: self._function_level(safe_eps),
                          self._logout_check)
        if unsafe_eps and self._approve(
            "API function-level checks that can change data: " + ", ".join(
                f"{e.method.upper()} {e.path}" for e in unsafe_eps) + " as identities whose role is not "
            "allowed, and anonymously", high_impact=True, step="api_function_level_writes",
        ):
            ran = True
            self._guarded(results, lambda: self._function_level(unsafe_eps, baseline=False))
        if api.mass_assignment and self._approve(
            f"API mass assignment: {len(api.mass_assignment)} write(s) with extra fields ("
            + ", ".join(f"{m.method.upper()} {m.path}" for m in api.mass_assignment)
            + "), each followed by a read-back. This changes data on the target.", high_impact=True,
            step="api_mass_assignment",
        ):
            ran = True
            self._guarded(results, self._mass_assignment)
        if not ran:
            self.c.logger.info("webapp: %s: API access checks skipped (not approved or nothing configured)",
                               api.name)
            return findings + self._drain()
        return findings + self._drain() + results + [self._summary("API access checks", results)]

    def run_login_attacks(self) -> list[Finding]:
        findings = self.prepare()
        api = self.api
        if self.client is None or not (api.password_guessing or api.lockout_probe):
            return findings
        results: list[Finding] = []
        ran = False
        pg = api.password_guessing
        if pg is not None:
            per_account = self.attempts_per_account()
            if self._approve(
                f"Password guessing: {len(pg.accounts)} named test account(s) ({', '.join(pg.accounts)}), "
                f"at most {per_account} password(s) each (lockout threshold {pg.lockout_threshold}), "
                f"at least {pg.attempt_interval_seconds}s apart. Only these accounts are tried",
                high_impact=True, step="api_password_guessing",
            ):
                ran = True
                self._guarded(results, self._password_guessing)
        lp = api.lockout_probe
        if lp is not None:
            ident = self.identities.get(lp.identity)
            who = f"{lp.identity} ({ident.username})" if ident else lp.identity
            if self._approve(
                f"Lockout probe: {lp.attempts} wrong passwords for {who}, then one login with the right "
                "password. The account may be locked afterwards", high_impact=True,
                step="api_lockout_probe",
            ):
                ran = True
                self._guarded(results, self._lockout_probe)
        if not ran:
            self.c.logger.info("webapp: %s: login attacks skipped (not approved)", api.name)
            return findings + self._drain()
        return findings + self._drain() + results + [self._summary("API login checks", results)]

    def attempts_per_account(self) -> int:
        pg = self.api.password_guessing
        assert pg is not None  # noqa: S101
        return min(len(pg.wordlist), pg.lockout_threshold - 1, MAX_ATTEMPTS_PER_ACCOUNT)

    def _guarded(self, results: list[Finding], *steps: Any) -> None:
        for step in steps:
            if self.stopped:
                return
            try:
                results.extend(step())
            except BudgetExhausted as exc:
                self.stopped = str(exc)
                self.c.logger.warning("webapp: %s: stopping API checks: %s", self.api.name, exc)

    def _summary(self, label: str, results: list[Finding]) -> Finding:
        assert self.client is not None  # noqa: S101
        issues = [f for f in results if f.confidence != "inconclusive"]
        complete = not self.stopped and not self.client.errors
        if not complete:
            self.mark_incomplete(f"stopped early: {self.stopped}" if self.stopped
                                 else f"{self.client.errors} request(s) failed")
        self.c.logger.info("webapp: %s: %s: %d issue(s), %d request(s)", self.api.name, label,
                           len(issues), self.client.sent)
        return self._finding(
            f"{label} completed: {len(issues)} issue(s)" + ("" if complete else " (partial)"),
            "lead" if complete else "inconclusive", summary=True,
            requests_sent=self.client.sent, request_errors=self.client.errors, stopped=self.stopped,
            pinned_addresses=list(self.addresses),
        )

    # --- Authentication: JWT --------------------------------------------------------

    def _jwt_checks(self) -> list[Finding]:
        if not self.api.jwt_checks:
            return []
        found: dict[str, Finding] = {}
        online_done = False
        keys = list(DEFAULT_JWT_SECRETS) + list(self.api.jwt_secrets)
        for name in self.identities:
            token = self.token(name)
            jwt = parse_jwt(token) if token else None
            if jwt is None:
                continue
            for title, confidence, severity, taxonomy, evidence in self._jwt_offline(jwt, keys):
                found.setdefault(title, self._finding(title, confidence, taxonomy, severity=severity,
                                                      identity=name, jwt_alg=jwt.alg, **evidence))
            if not online_done and self.api.check_path:
                online_done = True
                found.update({f.title: f for f in self._jwt_online(name, token, jwt)})  # type: ignore[arg-type]
        return list(found.values())

    def _jwt_offline(self, jwt: JWT, keys: list[str]) -> list[_JwtProblem]:
        """``(title, confidence, severity, taxonomy, evidence)`` per problem seen in the token itself."""
        out: list[_JwtProblem] = []
        if jwt.alg.lower() == "none":
            out.append(("issues unsigned JWTs (alg none)", "confirmed", "critical", TAX_AUTHN, {}))
        exp, iat = jwt.payload.get("exp"), jwt.payload.get("iat")
        if not isinstance(exp, (int, float)):
            out.append(("JWT has no expiry (exp claim)", "lead", "medium", TAX_AUTHN,
                        {"claims": sorted(jwt.payload)}))
        elif isinstance(iat, (int, float)) and exp - iat > self.api.max_token_lifetime_hours * 3600:
            hours = round((exp - iat) / 3600, 1)
            out.append((f"JWT lifetime is {hours} h (limit {self.api.max_token_lifetime_hours} h)", "lead",
                        "low", TAX_AUTHN, {"lifetime_hours": hours}))
        index = guess_hmac_key(jwt, keys)
        if index is not None:
            source = "default list" if index < len(DEFAULT_JWT_SECRETS) else "jwt_secrets"
            out.append((f"JWT signing key is a well-known value ({jwt.alg})", "confirmed", "critical",
                        TAX_JWT_KEY,
                        {"key_list": source, "key_list_index": index if source == "default list"
                         else index - len(DEFAULT_JWT_SECRETS),
                         "note": "Found offline; anyone with the key can mint tokens for any user."}))
        return out

    def _jwt_online(self, name: str, token: str, jwt: JWT) -> list[Finding]:
        assert self.client is not None and self.api.check_path  # noqa: S101
        path = self.api.check_path
        good = self.client.send("GET", path, token=token)
        anon = self.client.send("GET", path)
        if not ok(good):
            return [self._finding(f"forged-token tests skipped: check_path {path} refused {name}'s own token "
                                  f"({good.status if good else 'no response'})", "inconclusive")]
        if ok(anon):
            return [self._finding(f"forged-token tests skipped: check_path {path} answers without a token "
                                  f"({anon.status})", "inconclusive",  # type: ignore[union-attr]
                                  taxonomy=[], check_path=path)]
        findings = []
        for label, forged in forged_tokens(jwt):
            resp = self.client.send("GET", path, token=forged)
            if ok(resp):
                findings.append(self._finding(
                    f"API accepts a JWT with {label}", "confirmed", TAX_AUTHN, severity="critical",
                    identity=name, check_path=path,
                    status=resp.status, baseline_status=good.status,  # type: ignore[union-attr]
                    anonymous_status=anon.status if anon else None))
        return findings

    # --- Authentication: logout ------------------------------------------------------

    def _logout_check(self) -> list[Finding]:
        api = self.api
        if not (api.logout and api.login and api.check_path and self.client):
            return []
        ident = next((i for i in api.identities if i.username and self._password(i)), None)
        if ident is None:
            return [self._finding("logout check skipped: no identity can log in with a password",
                                  "inconclusive")]
        token = self.token(ident.name, fresh=True)
        if token is None:
            return [self._finding(f"logout check skipped: {ident.name} could not log in", "inconclusive")]
        before = self.client.send("GET", api.check_path, token=token)
        if not ok(before):
            return [self._finding(f"logout check skipped: check_path refused a fresh token "
                                  f"({before.status if before else 'no response'})", "inconclusive")]
        out = self.client.send(api.logout.method, api.logout.path, token=token)
        after = self.client.send("GET", api.check_path, token=token)
        if out is not None and ok(after):
            return [self._finding(
                "token still accepted after logout", "confirmed", TAX_AUTHN, severity="medium",
                identity=ident.name,
                logout_status=out.status, check_status_after=after.status,  # type: ignore[union-attr]
                note="Logout does not revoke the token server-side; a stolen token stays valid "
                     "until it expires.")]
        return []

    # --- Authorization: BOLA ---------------------------------------------------------

    def _bola(self) -> list[Finding]:
        assert self.client is not None  # noqa: S101
        findings = []
        for obj in self.api.objects:
            owner_token = self.token(obj.owner)
            if owner_token is None:
                continue
            owner = self.client.send(obj.method, obj.path, token=owner_token)
            if not ok(owner):
                findings.append(self._finding(
                    f"BOLA check skipped for {obj.path}: the owner {obj.owner} got "
                    f"{owner.status if owner else 'no response'}", "inconclusive", path=obj.path))
                continue
            assert owner is not None  # noqa: S101
            for name in self.identities:
                if name == obj.owner or name in obj.allowed or (token := self.token(name)) is None:
                    continue
                resp = self.client.send(obj.method, obj.path, token=token)
                if ok(resp):
                    assert resp is not None  # noqa: S101
                    same = body_hash(resp) == body_hash(owner)
                    findings.append(self._finding(
                        f"BOLA: {name} can read {obj.path}, owned by {obj.owner}",
                        "confirmed" if same else "lead", TAX_BOLA, severity="high",
                        path=obj.path, method=obj.method.upper(),
                        owner=obj.owner, identity=name, owner_status=owner.status, status=resp.status,
                        same_body_as_owner=same, response_excerpt=excerpt(resp)))
            anon = self.client.send(obj.method, obj.path)
            if ok(anon):
                assert anon is not None  # noqa: S101
                same = body_hash(anon) == body_hash(owner)
                findings.append(self._finding(
                    f"{obj.path} (owned by {obj.owner}) is readable without credentials",
                    "confirmed" if same else "lead", TAX_ANON_OBJECT, severity="high",
                    path=obj.path, owner=obj.owner,
                    status=anon.status, same_body_as_owner=same, response_excerpt=excerpt(anon)))
        return findings

    # --- Authorization: function level ---------------------------------------------------

    def _function_level(self, endpoints: list[Any], baseline: bool = True) -> list[Finding]:
        assert self.client is not None  # noqa: S101
        findings = []
        for ep in endpoints:
            method = ep.method.upper()
            allowed = [i for i in self.api.identities if i.role in ep.allowed_roles]
            denied = [i for i in self.api.identities if i.role not in ep.allowed_roles]
            base: Response | None = None
            if baseline and allowed and (token := self.token(allowed[0].name)) is not None:
                base = self.client.send(method, ep.path, token=token, body=ep.body)
            callers: list[tuple[str, str, str | None]] = []
            for ident in denied:
                token = self.token(ident.name)
                if token is not None:
                    callers.append((ident.name, ident.role, token))
            callers.append(("anonymous", "none", None))
            for who, role, token in callers:
                resp = self.client.send(method, ep.path, token=token, body=ep.body)
                if not ok(resp):
                    continue
                assert resp is not None  # noqa: S101
                same_type = ok(base) and base.content_type == resp.content_type  # type: ignore[union-attr]
                findings.append(self._finding(
                    f"function-level authorization: {who} (role {role}) got {resp.status} from {method} "
                    f"{ep.path}", "confirmed" if same_type else "lead", TAX_BFLA, severity="high",
                    path=ep.path, method=method,
                    identity=who, role=role, allowed_roles=list(ep.allowed_roles), status=resp.status,
                    allowed_role_status=base.status if base else None, response_excerpt=excerpt(resp)))
        return findings

    # --- Authorization: mass assignment -----------------------------------------------------

    def _mass_assignment(self) -> list[Finding]:
        assert self.client is not None  # noqa: S101
        findings = []
        run_id = secrets.token_hex(4)
        for ma in self.api.mass_assignment:
            sub = {"$RUN_ID": run_id}
            token = None
            if ma.identity is not None and (token := self.token(ma.identity)) is None:
                continue
            path, verify = substitute(ma.path, sub), substitute(ma.verify_path, sub)
            extra, match = substitute(ma.extra_fields, sub), substitute(ma.match_fields, sub)
            body = {**substitute(ma.body, sub), **extra}
            who = ma.identity or "anonymous"
            before = self.client.send("GET", verify, token=token)
            if ok(before) and fields_set(json_body(before), extra, match):
                findings.append(self._finding(
                    f"mass assignment check skipped for {path}: {verify} already shows the extra values",
                    "inconclusive", path=path, verify_path=verify))
                continue
            write = self.client.send(ma.method, path, token=token, body=body)
            if write is None:
                continue
            after = self.client.send("GET", verify, token=token)
            stuck = fields_set(json_body(after), extra, match) if ok(write) and ok(after) else []
            self.c.logger.info("webapp: %s: mass assignment %s %s as %s: write %s, fields kept: %s",
                               self.api.name, ma.method.upper(), path, who, write.status,
                               ", ".join(stuck) or "none")
            if stuck:
                findings.append(self._finding(
                    f"mass assignment: {ma.method.upper()} {path} set {', '.join(stuck)}", "confirmed",
                    TAX_MASS_ASSIGNMENT,
                    # Making yourself an admin is critical; other stored fields are high.
                    severity="critical" if grants_admin(stuck, extra) else "high",
                    path=path, method=ma.method.upper(), identity=who,
                    fields_set=stuck, write_status=write.status,
                    verify_path=verify, verify_status=after.status if after else None, run_id=run_id,
                    note="The extra fields' values were stored. Check and undo the change on the target."))
        return findings

    # --- Login attacks -------------------------------------------------------------------

    def _password_guessing(self) -> list[Finding]:
        pg = self.api.password_guessing
        assert pg is not None and self.client is not None  # noqa: S101
        per_account = self.attempts_per_account()
        findings = []
        for account in pg.accounts:
            tried = 0
            throttled_at = None
            for i, password in enumerate(pg.wordlist[:per_account]):
                if i and pg.attempt_interval_seconds:
                    self.sleep(pg.attempt_interval_seconds)
                resp, token = self.login(account, password)
                tried += 1
                if token is not None:
                    self.c.logger.warning("webapp: %s: account %s accepted a password from the list "
                                          "(attempt %d)", self.api.name, account, tried)
                    findings.append(self._finding(
                        f"weak password accepted for test account {account}", "confirmed", TAX_AUTHN,
                        severity="high",
                        account=account, wordlist_index=i, attempts=tried,
                        note="The password is the wordlist entry at wordlist_index; change it."))
                    break
                if resp is not None and (resp.status in THROTTLE_STATUSES or "retry-after" in resp.headers):
                    throttled_at = tried
                    break
            self.c.logger.info("webapp: %s: password guessing on %s: %d attempt(s)%s", self.api.name,
                               account, tried, f", throttled at {throttled_at}" if throttled_at else "")
        return findings

    def _lockout_probe(self) -> list[Finding]:
        lp = self.api.lockout_probe
        assert lp is not None and self.client is not None  # noqa: S101
        ident = self.identities[lp.identity]
        password = self._password(ident)
        if not (ident.username and password):
            return [self._finding(f"lockout probe skipped: {lp.identity} has no password", "inconclusive")]
        _, token = self.login(ident.username, password)
        if token is None:
            return [self._finding(f"lockout probe skipped: {lp.identity} could not log in first",
                                  "inconclusive")]
        statuses: list[int] = []
        signal = None
        for k in range(lp.attempts):
            resp, _ = self.login(ident.username, "sa-wrong-" + secrets.token_hex(8))
            if resp is None:
                continue
            statuses.append(resp.status)
            if resp.status in THROTTLE_STATUSES or "retry-after" in resp.headers:
                signal = f"throttled ({resp.status}) after {k + 1} failed login(s)"
                break
            if len(statuses) > 1 and resp.status != statuses[0]:
                signal = f"response changed ({statuses[0]} -> {resp.status}) after {k + 1} failed login(s)"
                break
        _, after = self.login(ident.username, password)
        if signal or after is None:
            message = signal or f"the right password was refused after {len(statuses)} failed logins"
            self.c.logger.info("webapp: %s: lockout probe: %s", self.api.name, message)
            if after is None:
                self.c.logger.warning("webapp: %s: test account %s may now be locked", self.api.name,
                                      lp.identity)
            return []
        return [self._finding(
            f"no lockout or rate limit after {len(statuses)} failed logins for {lp.identity}", "lead",
            TAX_NO_LOCKOUT, severity="medium", identity=lp.identity, failed_attempts=len(statuses),
            statuses=sorted(set(statuses)), rate_rps=self.c.config.scope.rate_limit_rps,
            note=f"Seen at {self.c.config.scope.rate_limit_rps} requests/s; a limit tuned for faster attacks "
                 "would not show at this rate.")]
