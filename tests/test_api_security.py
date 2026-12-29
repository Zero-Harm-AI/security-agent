"""API authentication and authorization checks (``apis`` in the engagement).

The target is a small JSON API on 127.0.0.1 that fake DNS maps
``staging.example.com`` to, so scope checks, pinning, the rate limiter and the
request budget run for real. Each flaw it has can be switched off, so the
same tests show both what is found and that a fixed API gives no findings.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests._helpers import fake_resolver, make_config, make_deps, report_file
from zero_harm_ai_probe.components import WebAppComponent
from zero_harm_ai_probe.components import api_auth as aa
from zero_harm_ai_probe.components.webapp import surface_scope_problems
from zero_harm_ai_probe.config import (
    DEFAULT_JWT_SECRETS,
    ApiIdentity,
    ApiLockoutProbe,
    ApiLogin,
    ApiLogout,
    ApiMassAssignment,
    ApiObject,
    ApiPasswordGuessing,
    ApiPrivilegedEndpoint,
    ApiTarget,
    ConfigError,
    EngagementConfig,
    Permissions,
    api_problems,
)
from zero_harm_ai_probe.scope import ScopeError

DOMAIN = "staging.example.com"
STRONG_KEY = "k" * 48
PASSWORDS = {"alice": "alice-Long-pw-1", "bob": "bob-Long-pw-2", "root": "root-Long-pw-3", "weakling": "letmein"}
ROLES = {"alice": "user", "bob": "user", "root": "admin", "weakling": "user"}


# --- JWT helpers for the fake API -------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(claims: dict, key: str, alg: str = "HS256") -> str:
    head = _b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    sig = hmac.new(key.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(sig)}"


# --- The target API -----------------------------------------------------------------------


class Api:
    """A JSON API under /api with switchable flaws."""

    def __init__(self, **flaws):
        self.flaws = {"alg_none": True, "unsigned": True, "weak_key": True, "no_exp": True, "bola": True,
                      "bfla": True, "mass": True, "logout_kept": True, "no_lockout": True, **flaws}
        self.key = "random" if self.flaws["weak_key"] else STRONG_KEY
        self.requests: list[dict] = []
        self.logins: list[tuple[str, bool]] = []
        self.failures: dict[str, int] = {}
        self.revoked: set[str] = set()
        self.profiles = {u: {"username": u, "email": f"{u}@lab.test", "role": r} for u, r in ROLES.items()}
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _any(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                api.requests.append({"method": self.command, "path": self.path, "host": self.headers["Host"],
                                     "auth": self.headers.get("Authorization")})
                status, data = api.handle(self.command, self.path, self.headers.get("Authorization"), body)
                raw = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _any  # noqa: N815

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.base = f"http://{DOMAIN}:{self.port}/api"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def paths(self, method=None):
        return [r["path"] for r in self.requests if method is None or r["method"] == method]

    # --- auth ---
    def user_for(self, auth):
        if not auth or not auth.startswith("Bearer "):
            return None
        token = auth[7:]
        if token in self.revoked:
            return None
        parts = token.split(".")
        if len(parts) != 3:
            return None
        try:
            header = json.loads(aa.b64url_decode(parts[0]))
            claims = json.loads(aa.b64url_decode(parts[1]))
        except ValueError:
            return None
        if header.get("alg", "").lower() == "none":
            return claims.get("sub") if self.flaws["alg_none"] else None
        if not parts[2]:
            return claims.get("sub") if self.flaws["unsigned"] else None
        expected = make_jwt(claims, self.key).split(".")[2]
        if not hmac.compare_digest(parts[2], expected):
            return None
        return claims.get("sub")

    def handle(self, method, path, auth, body):
        assert path.startswith("/api/"), path
        path = path[4:]
        data = json.loads(body) if body else {}
        user = self.user_for(auth)
        if method == "POST" and path == "/login":
            name, pw = data.get("username"), data.get("password")
            if not self.flaws["no_lockout"] and self.failures.get(name, 0) >= 3:
                self.logins.append((name, False))
                return 423, {"error": "locked"}
            good = PASSWORDS.get(name) == pw
            self.logins.append((name, good))
            if not good:
                self.failures[name] = self.failures.get(name, 0) + 1
                return 401, {"error": "bad credentials"}
            claims = {"sub": name, "iat": int(time.time())}
            if not self.flaws["no_exp"]:
                claims["exp"] = claims["iat"] + 900
            return 200, {"auth": {"token": make_jwt(claims, self.key)}}
        if user is None:
            return 401, {"error": "unauthorized"}
        if method == "POST" and path == "/logout":
            if not self.flaws["logout_kept"]:
                self.revoked.add(auth[7:])
            return 200, {"ok": True}
        if path == "/me":
            return 200, {"user": user}
        if path.startswith("/orders/"):
            owner = path.split("/")[2]
            if owner != user and not self.flaws["bola"]:
                return 404, {"error": "not found"}
            return 200, {"order": owner, "item": "book"}
        if path == "/admin/users":
            if ROLES[user] != "admin" and not self.flaws["bfla"]:
                return 403, {"error": "forbidden"}
            return 200, {"users": sorted(ROLES)}
        if path == "/profile" and method == "PUT":
            allowed = {"email"} | ({"role"} if self.flaws["mass"] else set())
            self.profiles[user].update({k: v for k, v in data.items() if k in allowed})
            return 200, {"ok": True}
        if path == "/profile":
            return 200, self.profiles[user]
        return 404, {"error": "no route"}


@pytest.fixture
def server():
    s = Api()
    yield s
    s.close()


@pytest.fixture(autouse=True)
def passwords(monkeypatch):
    for name, pw in PASSWORDS.items():
        monkeypatch.setenv(f"T_{name.upper()}_PW", pw)


def api_target(server: Api, **overrides) -> ApiTarget:
    kwargs = dict(
        name="lab-api", base_url=server.base,
        login=ApiLogin(path="/login", token_field="auth.token"),
        logout=ApiLogout(path="/logout"),
        check_path="/me",
        identities=[ApiIdentity(name=n, role=ROLES[n], username=n, password_env=f"T_{n.upper()}_PW")
                    for n in ("alice", "bob", "root")],
        objects=[ApiObject(path="/orders/alice", owner="alice", allowed=["root"])],
        privileged_endpoints=[ApiPrivilegedEndpoint(path="/admin/users", allowed_roles=["admin"])],
        mass_assignment=[ApiMassAssignment(path="/profile", identity="bob", body={"email": "b-$RUN_ID@lab.test"},
                                           extra_fields={"role": "admin"}, verify_path="/profile",
                                           match_fields={"username": "bob"})],
        password_guessing=ApiPasswordGuessing(accounts=["weakling", "alice"], lockout_threshold=10,
                                              attempt_interval_seconds=0),
        lockout_probe=ApiLockoutProbe(identity="bob", attempts=5),
    )
    kwargs.update(overrides)
    return ApiTarget(**kwargs)


def _cfg(tmp_path, server, *, prompt_yes=True, **overrides):
    cfg = make_config(tmp_path, active_scanning=True, require_approval=False)
    cfg.scope.ip_ranges.append("127.0.0.1")
    cfg.scope.rate_limit_rps = 1000
    cfg.apis = [api_target(server, **overrides)]
    return cfg


def _run(tmp_path, server, *, prompt=lambda banner: "y", resolver=None, cfg=None, **overrides):
    cfg = cfg or _cfg(tmp_path, server, **overrides)
    deps = make_deps(cfg, prompt=prompt, resolver=resolver or fake_resolver({DOMAIN: ["127.0.0.1"]}))
    comp = WebAppComponent(*deps)
    return comp, comp.run([DOMAIN])


def titles(findings):
    return [f.title for f in findings]


def by_title(findings, text):
    matches = [f for f in findings if text in f.title]
    assert matches, f"no finding with {text!r} in {titles(findings)}"
    return matches[0]


# --- Helpers ---------------------------------------------------------------------------------


def test_jwt_parse_guess_and_forge():
    token = make_jwt({"sub": "a"}, "random")
    jwt = aa.parse_jwt(token)
    assert jwt.alg == "HS256" and jwt.payload == {"sub": "a"}
    assert aa.guess_hmac_key(jwt, list(DEFAULT_JWT_SECRETS)) == DEFAULT_JWT_SECRETS.index("random")
    assert aa.guess_hmac_key(aa.parse_jwt(make_jwt({"sub": "a"}, STRONG_KEY)), list(DEFAULT_JWT_SECRETS)) is None
    forged = dict(aa.forged_tokens(jwt))
    assert set(forged) == {"alg none", "alg None", "signature removed", "signature altered"}
    assert aa.parse_jwt(forged["alg none"]).alg == "none"
    assert forged["signature removed"].endswith(".") and forged["signature altered"] != token
    for bad in ("x.y", "a.b.c", "", "e30.W10.", "not a token"):
        assert aa.parse_jwt(bad) is None


def test_fields_set_only_counts_matching_objects():
    data = {"users": [{"username": "admin", "admin": True}, {"username": "new", "admin": False}]}
    assert aa.fields_set(data, {"admin": True}, {"username": "new"}) == []
    assert aa.fields_set(data, {"admin": True}, {}) == ["admin"]
    assert aa.fields_set({"u": {"username": "new", "admin": "true"}}, {"admin": True}, {"username": "new"}) == ["admin"]


def test_substitute_and_dig():
    assert aa.substitute({"u": "$USERNAME", "l": ["x-$RUN_ID"]}, {"$USERNAME": "a", "$RUN_ID": "9"}) == \
        {"u": "a", "l": ["x-9"]}
    assert aa.dig({"a": {"b": [{"c": "t"}]}}, "a.b.0.c") == "t"
    assert aa.dig({"a": 1}, "a.b") is None


# --- A vulnerable API --------------------------------------------------------------------------


def test_finds_every_flaw_in_a_vulnerable_api(tmp_path, server):
    comp, findings = _run(tmp_path, server)
    expect = {
        "API accepts a JWT with alg none": ("confirmed", "critical", ["OWASP-API02", "OWASP-A07"]),
        "API accepts a JWT with signature removed": ("confirmed", "critical", ["OWASP-API02", "OWASP-A07"]),
        "JWT signing key is a well-known value (HS256)": (
            "confirmed", "critical", ["OWASP-API02", "OWASP-A07", "OWASP-A04"]),
        "JWT has no expiry": ("lead", "medium", ["OWASP-API02", "OWASP-A07"]),
        "token still accepted after logout": ("confirmed", "medium", ["OWASP-API02", "OWASP-A07"]),
        "BOLA: bob can read /orders/alice, owned by alice": ("confirmed", "high", ["OWASP-API01", "OWASP-A01"]),
        "function-level authorization: alice (role user) got 200 from GET /admin/users": (
            "confirmed", "high", ["OWASP-API05", "OWASP-A01"]),
        # role: admin was stored, so the user made themselves an admin.
        "mass assignment: PUT /profile set role": ("confirmed", "critical", ["OWASP-API03", "OWASP-A01"]),
        "weak password accepted for test account weakling": ("confirmed", "high", ["OWASP-API02", "OWASP-A07"]),
        "no lockout or rate limit after 5 failed logins for bob": (
            "lead", "medium", ["OWASP-API02", "OWASP-API04", "OWASP-A07"]),
    }
    for text, (confidence, severity, taxonomy) in expect.items():
        f = by_title(findings, text)
        assert f.confidence == confidence, text
        assert f.severity == severity, text
        assert f.taxonomy == taxonomy, text
        assert f.title.startswith("lab-api: ") and f.target == DOMAIN
    assert "signature altered" not in " ".join(titles(findings))
    assert "root can read" not in " ".join(titles(findings))  # listed in the object's allowed identities  # the server does check real signatures
    assert server.profiles["bob"]["role"] == "admin"  # the check really wrote it (a human approved that)
    access = by_title(findings, "API access checks completed: ")
    assert access.confidence == "lead" and "(partial)" not in access.title
    assert access.severity is None  # summaries are not rated
    assert access.evidence["pinned_addresses"] == ["127.0.0.1"]
    # Every request went to the pinned address with the real Host header, under the base path.
    assert {r["host"] for r in server.requests} == {f"{DOMAIN}:{server.port}"}
    assert all(r["path"].startswith("/api/") for r in server.requests)


def test_a_fixed_api_gives_no_issues(tmp_path):
    server = Api(alg_none=False, unsigned=False, weak_key=False, no_exp=False, bola=False, bfla=False,
                 mass=False, logout_kept=False, no_lockout=False)
    try:
        _, findings = _run(tmp_path, server)
    finally:
        server.close()
    issues = [f for f in findings if f.confidence != "inconclusive" and "completed" not in f.title]
    assert issues == []
    assert "0 issue(s)" in by_title(findings, "API access checks completed").title
    assert "0 issue(s)" in by_title(findings, "API login checks completed").title
    assert server.profiles["bob"]["role"] == "user"


# --- Password guessing guardrails ---------------------------------------------------------------


def test_password_guessing_stays_below_the_lockout_threshold_and_on_named_accounts(tmp_path, server):
    target = api_target(server, objects=[], privileged_endpoints=[], mass_assignment=[], logout=None,
                        lockout_probe=None, jwt_checks=False,
                        password_guessing=ApiPasswordGuessing(accounts=["alice", "nobody"], lockout_threshold=4,
                                                              wordlist=[f"w{i}" for i in range(10)],
                                                              attempt_interval_seconds=0))
    cfg = _cfg(tmp_path, server)
    cfg.apis = [target]
    _run(tmp_path, server, cfg=cfg)
    guessed = [name for name, good in server.logins if not good]
    assert guessed.count("alice") == 3 and guessed.count("nobody") == 3  # lockout_threshold - 1
    assert set(guessed) == {"alice", "nobody"}  # only the listed accounts


def test_password_guessing_stops_when_throttled(tmp_path):
    server = Api(no_lockout=False)
    try:
        target = api_target(server, objects=[], privileged_endpoints=[], mass_assignment=[], logout=None,
                            lockout_probe=None, jwt_checks=False,
                            password_guessing=ApiPasswordGuessing(accounts=["alice"], lockout_threshold=10,
                                                                  wordlist=[f"w{i}" for i in range(9)],
                                                                  attempt_interval_seconds=0))
        cfg = _cfg(tmp_path, server)
        cfg.apis = [target]
        _run(tmp_path, server, cfg=cfg)
    finally:
        server.close()
    assert [n for n, _ in server.logins if n == "alice"] == ["alice"] * 4  # 3 failures, then 423 -> stop


def test_password_guessing_waits_between_attempts(tmp_path, server):
    slept = []
    target = api_target(server, password_guessing=ApiPasswordGuessing(
        accounts=["alice"], lockout_threshold=4, wordlist=["a", "b", "c"], attempt_interval_seconds=7))
    cfg = _cfg(tmp_path, server)
    deps = make_deps(cfg, prompt=lambda b: "y", resolver=fake_resolver({DOMAIN: ["127.0.0.1"]}))
    comp = WebAppComponent(*deps)
    check = aa.ApiAuthCheck(comp, aa.RateLimiter(1000), target)
    check.sleep = slept.append
    check.prepare()
    check._password_guessing()
    assert slept == [7, 7]


def test_login_attacks_need_a_human_even_with_auto_approve(tmp_path, server):
    cfg = _cfg(tmp_path, server)
    deps = make_deps(cfg, auto_yes=True, resolver=fake_resolver({DOMAIN: ["127.0.0.1"]}))
    findings = WebAppComponent(*deps).run([DOMAIN])
    # Read-only checks ran (active_scanning is permitted); nothing high-impact did.
    assert by_title(findings, "BOLA: bob can read")
    assert not [n for n, good in server.logins if not good]  # no wrong passwords sent
    assert server.profiles["bob"]["role"] == "user"  # no mass-assignment write
    assert "API login checks" not in " ".join(titles(findings))
    log = (tmp_path / "evidence" / "audit.log").read_text()
    assert "DENIED" in log and "high-impact; human required" in log


def test_nothing_is_sent_without_approval(tmp_path, server):
    cfg = _cfg(tmp_path, server)
    cfg.permissions = Permissions(active_scanning=False)
    _, findings = _run(tmp_path, server, cfg=cfg, prompt=lambda b: None)
    assert server.requests == []
    assert findings == []


# --- Budget, scope, secrets ------------------------------------------------------------------------


def test_request_budget_is_a_hard_cap(tmp_path, server):
    comp, findings = _run(tmp_path, server, max_requests=6)
    assert len(server.requests) == 6
    summary = by_title(findings, "API access checks completed")
    assert summary.confidence == "inconclusive" and "(partial)" in summary.title and summary.summary
    assert "budget" in summary.evidence["stopped"]
    entries = [e for e in comp.evidence.incomplete_checks if "API checks stopped early" in e["reason"]]
    assert entries and re.match(entries[0]["titles"], "lab-api: BOLA: bob can read alice's object")
    assert not re.match(entries[0]["titles"], "lab-api: ZAP API [High] SQL Injection: 1 URL(s)")
    assert not re.match(entries[0]["titles"], "lab-api: Schemathesis: GET /x failed 1 check(s)")


def test_out_of_scope_api_aborts(tmp_path, server):
    cfg = _cfg(tmp_path, server, base_url="http://elsewhere.example.net/api")
    with pytest.raises(ScopeError):
        _run(tmp_path, server, cfg=cfg)
    assert server.requests == []
    assert surface_scope_problems(cfg, make_deps(cfg)[0]) == [
        "apis[lab-api]: host 'elsewhere.example.net' is not in the authorized scope."]


def test_dns_answer_outside_scope_sends_nothing(tmp_path, server):
    cfg = _cfg(tmp_path, server)
    cfg.scope.ip_ranges.remove("127.0.0.1")
    _, findings = _run(tmp_path, server, cfg=cfg)
    assert server.requests == []
    assert any("Resolved address refused" in t for t in titles(findings))


def test_passwords_and_tokens_stay_out_of_report_and_log(tmp_path, server):
    comp, _ = _run(tmp_path, server)
    comp.evidence.write_report()
    report = report_file(tmp_path / "evidence").read_text()
    log = (tmp_path / "evidence" / "audit.log").read_text()
    tokens = [r["auth"][7:] for r in server.requests if r["auth"]]
    assert tokens
    for text in (report, log):
        for secret in [*PASSWORDS.values(), "random", *tokens]:
            assert secret not in text


def test_missing_password_env_is_inconclusive(tmp_path, server, monkeypatch):
    monkeypatch.delenv("T_BOB_PW")
    _, findings = _run(tmp_path, server, lockout_probe=None)
    f = by_title(findings, "identity bob has no token")
    assert f.confidence == "inconclusive" and "$T_BOB_PW is not set" in f.title
    assert not [t for t in titles(findings) if "bob can read" in t]


# --- Config ----------------------------------------------------------------------------------------


FULL_YAML = """
engagement: {name: t, authorized_by: o, authorization_ref: r}
scope: {domains: [staging.example.com]}
permissions: {active_scanning: false}
apis:
  - name: shop
    base_url: https://staging.example.com/api
    openapi_spec: SPEC
    login: {path: /login, token_field: auth.token, body: {user: $USERNAME, pass: $PASSWORD}}
    logout: {path: /logout}
    check_path: /me
    identities:
      - {name: a, username: a@lab.test, password_env: A_PW}
      - {name: b, token_env: B_TOKEN}
      - {name: admin, role: admin, username: admin@lab.test, password_env: ADMIN_PW}
    objects: [{path: /orders/1, owner: a}]
    privileged_endpoints: [{path: /admin, allowed_roles: [admin]}]
    mass_assignment:
      - {path: /me, method: patch, identity: a, extra_fields: {role: admin}, verify_path: /me}
    password_guessing: {accounts: [test1@lab.test], lockout_threshold: 5}
    lockout_probe: {identity: a, attempts: 6}
    schemathesis: {enabled: true, identity: a}
    zap_api_scan: {enabled: true, identity: b}
"""


def test_full_api_config_loads_and_validates(tmp_path):
    spec = tmp_path / "openapi.json"
    spec.write_text("{}")
    path = tmp_path / "e.yaml"
    path.write_text(FULL_YAML.replace("SPEC", str(spec)))
    cfg = EngagementConfig.load(path)
    assert cfg.validate() == ["Missing written-authorization reference."] or cfg.validate() == []
    (api,) = cfg.apis
    assert api.login.body == {"user": "$USERNAME", "pass": "$PASSWORD"}
    assert api.identities[1].token_env == "B_TOKEN" and api.identities[2].role == "admin"
    assert api.password_guessing.wordlist[:2] == ["password", "123456"]
    assert api.schemathesis.methods == ["GET"] and api.zap_api_scan.identity == "b"
    assert WebAppComponent.tools_for(cfg) == ("zap.sh", "schemathesis")


@pytest.mark.parametrize(("yaml_text", "message"), [
    ("apis: [{name: x, base_url: http://h/, bogus: 1}]", "Unknown key(s) in 'apis[0]': bogus"),
    ("apis: [{name: x}]", "apis[0].base_url is required"),
    ("apis: [{name: x, base_url: http://h/, jwt_checks: 'no'}]", "apis[0].jwt_checks must be true or false"),
    ("apis: [{name: x, base_url: http://h/, max_requests: '5'}]", "apis[0].max_requests must be an integer"),
    ("apis: [{name: x, base_url: http://h/, identities: [{role: user}]}]", "identities[0].name is required"),
    ("apis: [{name: x, base_url: http://h/, password_guessing: {accounts: [a]}}]",
     "password_guessing.lockout_threshold is required"),
    ("apis: {name: x}", "apis must be a list of mappings"),
])
def test_api_config_is_strict(tmp_path, yaml_text, message):
    path = tmp_path / "e.yaml"
    path.write_text(yaml_text)
    with pytest.raises(ConfigError, match=message.replace("(", r"\(").replace(")", r"\)").replace("[", r"\[")
                       .replace("]", r"\]").replace("'", "'")):
        EngagementConfig.load(path)


def _problems(**overrides):
    base = dict(name="x", base_url="http://h/api", login=ApiLogin(path="/login"), check_path="/me",
                identities=[ApiIdentity(name="a", username="a", password_env="A"),
                            ApiIdentity(name="b", token_env="B")])
    base.update(overrides)
    return api_problems([ApiTarget(**base)], Permissions())


def test_api_problems():
    assert _problems() == []
    assert _problems(objects=[ApiObject(path="/o/1", owner="zed")]) == ["apis[x].objects[0]: no identity named 'zed'."]
    assert _problems(objects=[ApiObject(path="/o/1", owner="a")], identities=[
        ApiIdentity(name="a", token_env="A")]) == ["apis[x].objects: BOLA checks need at least two identities."]
    assert "can change data; it needs permissions.destructive_checks" in " ".join(_problems(
        privileged_endpoints=[ApiPrivilegedEndpoint(path="/admin/x", allowed_roles=["admin"], method="delete")]))
    assert _problems(privileged_endpoints=[ApiPrivilegedEndpoint(path="admin", allowed_roles=[])]) == [
        "apis[x].privileged_endpoints[0]: 'admin' must be a path starting with '/', without spaces or '#'.",
        "apis[x].privileged_endpoints[0]: allowed_roles must name at least one role."]
    assert "needs a login section" in " ".join(_problems(
        login=None, identities=[], password_guessing=ApiPasswordGuessing(accounts=["a"], lockout_threshold=3)))
    assert "lockout_threshold must be at least 2" in " ".join(_problems(
        password_guessing=ApiPasswordGuessing(accounts=["a"], lockout_threshold=1)))
    assert "accounts must list 1 to 10" in " ".join(_problems(
        password_guessing=ApiPasswordGuessing(accounts=[f"u{i}" for i in range(11)], lockout_threshold=3)))
    assert "the identity must log in with username and password_env" in " ".join(_problems(
        lockout_probe=ApiLockoutProbe(identity="b")))
    assert "logout needs check_path" in " ".join(_problems(check_path=None, logout=ApiLogout(path="/logout")))
    assert "give token_env, or username and password_env" in " ".join(_problems(
        identities=[ApiIdentity(name="a", username="a")], login=None))
    assert "$PASSWORD" in " ".join(_problems(login=ApiLogin(path="/login", body={"u": "$USERNAME"})))
    assert "must not have a query string" in " ".join(_problems(base_url="http://h/api?x=1"))
    assert "mass_assignment[0]: method must be post, put or patch" in " ".join(_problems(
        mass_assignment=[ApiMassAssignment(path="/me", method="get", extra_fields={"r": 1}, verify_path="/me")]))


def test_api_problems_for_tools(tmp_path):
    from zero_harm_ai_probe.config import ApiSchemathesis, ApiZapScan
    text = " ".join(_problems(schemathesis=ApiSchemathesis(enabled=True, methods=["POST"]),
                              zap_api_scan=ApiZapScan(enabled=True, identity="nobody")))
    assert "schemathesis: needs openapi_spec" in text
    assert "POST can change data" in text
    assert "zap_api_scan: no identity named 'nobody'" in text
    # A missing spec file does not block the run (the lab config names a file you download).
    assert _problems(openapi_spec=str(tmp_path / "missing.json"), schemathesis=ApiSchemathesis(enabled=True)) == []


# --- Pre-approved high-impact steps (unattended_approvals) -------------------------------------------


def test_pre_approved_steps_run_with_no_human_and_are_reported(tmp_path, server):
    cfg = _cfg(tmp_path, server)
    cfg.unattended_approvals = ["api_mass_assignment", "api_password_guessing"]
    assert cfg.validate() == []
    deps = make_deps(cfg, auto_yes=True, prompt=lambda b: None, resolver=fake_resolver({DOMAIN: ["127.0.0.1"]}))
    comp = WebAppComponent(*deps)
    comp.run([DOMAIN])
    # The two listed steps ran with nobody at the terminal ...
    assert server.profiles["bob"]["role"] == "admin"  # mass-assignment write happened
    guessed = {n for n, good in server.logins if not good}
    assert {"weakling", "alice"} <= guessed
    # ... the unlisted ones did not: no lockout probe, no unsafe function-level calls.
    assert "bob" not in guessed
    log = (tmp_path / "evidence" / "audit.log").read_text()
    assert "pre-approved in unattended_approvals (api_mass_assignment)" in log
    assert "pre-approved in unattended_approvals (api_password_guessing)" in log
    assert "DENIED" in log and "high-impact; human required" in log
    report = json.loads(comp.evidence.write_report(unattended_allowed=cfg.unattended_approvals).read_text())
    section = report["unattended_approvals"]
    assert section["allowed"] == ["api_mass_assignment", "api_password_guessing"]
    assert [u["step"] for u in section["used"]] == ["api_mass_assignment", "api_password_guessing"]
    assert all(u["target"] == DOMAIN and u["approved_at"] for u in section["used"])


def test_pre_approval_is_not_used_outside_the_time_window(tmp_path, server):
    cfg = _cfg(tmp_path, server)
    cfg.unattended_approvals = ["api_password_guessing"]
    cfg.scope.time_windows = ["2000-01-01T00:00:00+00:00/2000-01-02T00:00:00+00:00"]
    deps = make_deps(cfg, auto_yes=True, prompt=lambda b: None, resolver=fake_resolver({DOMAIN: ["127.0.0.1"]}))
    aa_check = aa.ApiAuthCheck(WebAppComponent(*deps), aa.RateLimiter(1000), cfg.apis[0])
    aa_check.prepare()
    assert aa_check._approve("guess", high_impact=True, step="api_password_guessing") is False
    log = (tmp_path / "evidence" / "audit.log").read_text()
    assert "pre-approval of api_password_guessing not used: outside every authorized time window" in log
    assert deps[4].unattended_approvals_used == []


@pytest.mark.parametrize(("stuck", "extra", "expected"), [
    (["role"], {"role": "admin"}, True),
    (["admin"], {"admin": True}, True),
    (["is_superuser"], {"is_superuser": True}, True),
    (["roles"], {"roles": ["user", "Administrator"]}, True),
    (["role"], {"role": "user"}, False),
    (["admin"], {"admin": False}, False),
    (["credit"], {"credit": 1000}, False),
    ([], {"role": "admin"}, False),  # sent but not stored
])
def test_mass_assignment_that_grants_admin_is_critical(stuck, extra, expected):
    assert aa.grants_admin(stuck, extra) is expected
