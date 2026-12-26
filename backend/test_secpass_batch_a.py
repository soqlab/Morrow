"""Security pass, batch A: the sign-in gate, identity headers, request limits and a few smaller refusals.

Every test here builds its own identifiers, so it can share one database with the rest of the suite.
"""

import asyncio
import os
import re
import uuid

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import pytest
from fastapi.testclient import TestClient

from services import route_paths


def _uid(prefix="secpass"):
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


def raw_request(asgi_app, method, path, headers=None, body=b"", client_ip="203.0.113.77"):
    """One request with ``path`` exactly as the server hands it to the application.

    A web server percent-decodes the request target once. The test client decodes it a second time and
    removes dot segments, so a spelling that only exists after one decoding cannot be sent through it.
    """
    out = {"status": 0, "body": b"", "headers": {}}

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        if message["type"] == "http.response.start":
            out["status"] = message["status"]
            out["headers"] = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in message.get("headers") or []}
        elif message["type"] == "http.response.body":
            out["body"] += message.get("body", b"")

    header_list = [(b"host", b"testserver")]
    header_list += [(str(k).lower().encode("latin-1"), str(v).encode("latin-1")) for k, v in (headers or {}).items()]
    if body:
        header_list.append((b"content-length", str(len(body)).encode()))
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
        "path": path, "raw_path": path.encode("utf-8"), "query_string": b"", "root_path": "",
        "headers": header_list, "client": (client_ip, 40000), "server": ("testserver", 80),
    }
    asyncio.run(asgi_app(scope, receive, send))
    return out


@pytest.fixture
def application(monkeypatch):
    import app as module

    monkeypatch.setattr(module.limiter, "enabled", False)
    # The tokens these tests sign are plain HS256 with no issuer or audience, whatever the
    # environment the suite runs in is set up to expect.
    monkeypatch.setattr(module, "AUTH_JWT_ALGORITHMS", ["HS256"])
    monkeypatch.setattr(module, "AUTH_JWT_ISSUER", "")
    monkeypatch.setattr(module, "AUTH_JWT_AUDIENCE", "")
    monkeypatch.setattr(module, "AUTH_ORG_ID_CLAIM", "")
    monkeypatch.setattr(module, "AUTH_USER_ID_CLAIM", "sub")
    monkeypatch.setattr(module, "AUTH_ROLE_CLAIM", "role")
    monkeypatch.setattr(module, "DEFAULT_USER_ROLE", "viewer")
    return module


@pytest.fixture
def jwt_app(application, monkeypatch):
    """The hosted configuration: tokens are the identity and a sign-in is required."""
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    monkeypatch.setattr(application, "AUTH_REQUIRED", True)
    with TestClient(application.app, raise_server_exceptions=False):
        yield application


@pytest.fixture
def jwt_optional_app(application, monkeypatch):
    """Tokens are the identity, and a request without one is still let through to the handler."""
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    monkeypatch.setattr(application, "AUTH_REQUIRED", False)
    with TestClient(application.app, raise_server_exceptions=False) as client:
        yield application, client


@pytest.fixture
def headers_app(application, monkeypatch):
    """The local and trusted-proxy configuration: the identity headers are the identity."""
    monkeypatch.setattr(application, "AUTH_MODE", "headers")
    with TestClient(application.app, raise_server_exceptions=False) as client:
        yield application, client


def _token(application, **claims):
    import time

    import jwt

    payload = {"sub": _uid("user"), "role": "viewer", "exp": int(time.time()) + 600, **claims}
    return jwt.encode(payload, application.AUTH_JWT_SECRET, algorithm="HS256")


# ── 1. The sign-in gate decides on the path the router dispatches ─────────────────────────────

FORGED = {"x-user-role": "admin", "x-user-id": "someone-else"}

#: Ways of writing "/../" and "/" that only look like separators after another round of decoding.
#: Each is the form the application receives, after the web server has decoded the target once.
_SEPARATORS = [
    ("%2f", ".."), ("%2F", ".."), ("%252f", ".."), ("\\", ".."), ("%5c", ".."), ("%5C", ".."),
    ("%2f", "%2e%2e"), ("%2F", "%2E%2e"), ("%2f", "%252e%252e"), ("%2f", ".%2e"),
]
_PUBLIC_TARGETS = ["r/y", "check", "check/y", "api/public/y", "api/public-check/y", "trial-request",
                   "verify/y", "integrations/tickets/inbound/y", "health", "auth/login", "ui/x", "plain"]


def _evasions(depth, target):
    for sep, up in _SEPARATORS:
        yield "x" + (sep + up) * depth + sep + target.replace("/", sep)
        yield "x;" + (sep + up) * depth + sep + target.replace("/", sep)


@pytest.mark.parametrize("path", [
    "/assets/{k}%2f..%2f..%2fr%2fy",
    "/assets/{k}%2F..%2F..%2Fr%2Fy",
    "/assets/{k}%252f..%252f..%252fr%252fy",
    "/assets/{k}\\..\\..\\r\\y",
    "/assets/{k}%5c..%5c..%5cr%5cy",
    "/assets/{k}%2f%2e%2e%2f%2e%2e%2fcheck",
    "/assets/{k}%2f..%2f..%2fapi%2fpublic%2fy",
    "/assets/{k};%2f..%2f..%2fr%2fy",
    "/v1/assets/{k}%2f..%2f..%2fr%2fy",
    "/V1/assets/{k}%2f..%2f..%2fr%2fy",
    "/v1/v1/assets/{k}%2f..%2f..%2fv1%2fcheck",
    "/assets/{k}%2f..%2f..%2fverify%2fy",
    "/assets/{k}%2f..%2f..%2fintegrations%2ftickets%2finbound%2fy",
])
@pytest.mark.parametrize("method", ["GET", "PUT"])
def test_a_protected_route_is_not_reachable_signed_out_by_spelling_its_path_like_a_public_one(jwt_app, path, method):
    org = str(uuid.uuid4())
    key = _uid("asset")
    spelled = path.replace("{k}", key)
    res = raw_request(jwt_app.app, method, spelled, headers={**FORGED, "x-org-id": org, "content-type": "application/json"},
                      body=b"{}" if method == "PUT" else b"")
    assert res["status"] in (401, 404), (spelled, res["status"], res["body"][:200])
    assert key.encode() not in res["body"]


def test_the_public_decision_never_differs_from_the_route_the_router_picks(application):
    """For every protected route with a text parameter, no spelling that reaches it is called public."""
    checked = 0
    wrongly_public = []
    for route in application.app.routes:
        template = str(getattr(route, "path", "") or "")
        regex = getattr(route, "path_regex", None)
        if "{" not in template or regex is None or not hasattr(route, "endpoint"):
            continue
        plain = re.sub(r"\{[^}]+\}", "x", template)
        if application._auth_public_path(plain):
            continue  # a public route: nothing to protect
        depth = template.count("/")
        head, _, _ = template.rpartition("{")
        if "{" in head or not template.endswith("}"):
            continue  # keep to routes whose last segment is the only parameter
        for target in _PUBLIC_TARGETS:
            for value in _evasions(depth, target):
                spelled = head + value
                if not regex.match(spelled):
                    continue
                checked += 1
                if application._auth_public_path(spelled):
                    wrongly_public.append(spelled)
    assert checked > 500, checked
    assert not wrongly_public, wrongly_public[:10]


@pytest.mark.parametrize("path", [
    "/check/../assets/x", "/r/../assets/x", "/r/./../assets/x", "//assets/x", "/r//../assets/x",
    "/api/public/../../assets/x", "/R/y", "/CHECK", "/Api/Public/y", "/r;x/y", "/check;/y", "/r\\y",
    "/r%2fy", "/check%2f..%2fassets", "/r/y%00", "/r/y\x00", "/assets/q?/../../r/y", "/assets/q#/../../r/y",
    "/ui/../assets/x", "/auth/saml/../../assets/x", "/vendor-attestation/../assets/x", "/vendor-admin/../assets/x",
    "/v1/check/../assets/x", "/v1/runtime/../check", "/v1/runtime/passive/ingest/../../../assets/x",
])
def test_a_path_the_router_would_not_dispatch_as_written_is_never_public(application, path):
    assert application._auth_public_path(path) is False


@pytest.mark.parametrize("path", [
    "/", "/health", "/status", "/check", "/check/", "/check/example.com", "/r/example.com", "/r/Example.COM",
    "/api/public/grade", "/api/public-check/x", "/trial-request", "/verify", "/verify/abc", "/api/verify",
    "/auth/login", "/auth/config", "/auth/saml/login", "/auth/oidc/config", "/ui/index.html", "/ui/app.js",
    "/vendor-attestation/tok", "/integrations/github/webhook", "/integrations/tickets/inbound/jira",
    "/v1/runtime/passive/ingest", "/v1/runtime/cbom/ingest", "/plain", "/example.com",
    "/v1/check", "/v1/check/example.com", "/v1/v1/check", "/v1/r/example.com", "/v1/api/public/grade",
])
def test_the_public_pages_stay_public(application, path):
    assert application._auth_public_path(path) is True


@pytest.mark.parametrize("path, status", [
    ("/health", 200), ("/auth/config", 200), ("/check", 200), ("/v1/check", 200), ("/v1/v1/check", 200),
    ("/v1/health", 200), ("/v1/auth/config", 200),
])
def test_public_routes_answer_signed_out_under_every_version_prefix(jwt_app, path, status):
    res = raw_request(jwt_app.app, "GET", path)
    assert res["status"] in (status, 307, 308), (path, res["status"], res["body"][:200])


def test_a_platform_key_only_opens_paths_that_are_platform_paths_as_written(jwt_app, monkeypatch):
    key = "secpass-platform-key-" + uuid.uuid4().hex
    monkeypatch.setattr(jwt_app, "_PLATFORM_ADMIN_KEY", key)
    asset = _uid("asset")
    org = str(uuid.uuid4())
    for spelled in (f"/assets/{asset}%2f..%2f..%2fplatform%2fy", f"/assets/{asset}\\..\\..\\platform\\y",
                    f"/assets/{asset}%2f..%2f..%2fv1%2fplatform"):
        res = raw_request(jwt_app.app, "GET", spelled, headers={"x-platform-key": key, "x-org-id": org, **FORGED})
        assert res["status"] in (401, 404), (spelled, res["status"], res["body"][:200])
        assert asset.encode() not in res["body"]


@pytest.mark.parametrize("path", ["/openapi.json", "/v1/openapi.json", "/V1/openapi.json", "/v1/v1/openapi.json",
                                  "/docs", "/v1/docs", "/v1/redoc"])
def test_the_api_documentation_stays_off_without_an_api_key_under_every_version_prefix(jwt_app, monkeypatch, path):
    monkeypatch.setattr(jwt_app, "API_KEY", "")
    res = raw_request(jwt_app.app, "GET", path)
    assert res["status"] == 404, (path, res["status"], res["body"][:120])
    assert b"openapi" not in res["body"].lower() and b"swagger" not in res["body"].lower()


@pytest.mark.parametrize("path", ["/scans", "/v1/scans", "/V1/scans", "/v1/v1/scans", "/v1/code-scan/x", "/v1/openapi.json"])
def test_the_api_key_is_asked_for_under_every_version_prefix(headers_app, monkeypatch, path):
    application, _ = headers_app
    key = "k-" + uuid.uuid4().hex
    monkeypatch.setattr(application, "API_KEY", key)
    assert raw_request(application.app, "GET", path)["status"] == 401, path
    assert raw_request(application.app, "GET", path, headers={"x-api-key": key})["status"] != 401, path


def test_exact_form_is_what_the_router_matches_literally():
    for path in ("/", "/a", "/a/b", "/a/b/", "/v1/a", "/a.b/c-d_e~f", "/r/Example.COM", "/a b/c"):
        assert route_paths.is_exact(path), path
    for path in ("", "a", "//a", "/a//b", "/a/./b", "/a/../b", "/a/..", "/a%2fb", "/a%2Fb", "/a%252fb", "/a\\b",
                 "/a%5cb", "/a/%2e%2e/b", "/a?b", "/a#b", "/a\x00", "/a\nb", "/a\x7f", "/a//"):
        assert not route_paths.is_exact(path), path
    assert route_paths.under("/r/y", ("/r",)) and route_paths.under("/r", ("/r",))
    for path in ("/R/y", "/repositories", "/r;x/y", "/x/../r/y", "/v1/r/y", "/r%2fy"):
        assert not route_paths.under(path, ("/r",)), path


# ── 1b. With tokens as the identity, the identity headers are never read ─────────────────────

def test_signed_out_headers_do_not_set_role_user_or_organization_when_tokens_are_the_identity(jwt_optional_app):
    application, client = jwt_optional_app
    org = str(uuid.uuid4())
    res = client.get("/auth/context", headers={**FORGED, "x-org-id": org})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["authenticated"] is False
    assert body["actor_role"] == application.DEFAULT_USER_ROLE != "admin"
    assert body["actor_id"] != "someone-else"
    assert body["organization_id"] == application.DEFAULT_ORG_ID


def test_an_unsigned_token_does_not_choose_the_organization(jwt_optional_app):
    import jwt

    application, client = jwt_optional_app
    org = str(uuid.uuid4())
    forged = jwt.encode({"sub": "x", "role": "admin", "org_id": org, "exp": 4102444800}, "not-the-signing-key-" + "k" * 32,
                        algorithm="HS256")
    res = client.get("/auth/context", headers={"Authorization": f"Bearer {forged}"})
    assert res.status_code == 200, res.text
    assert res.json()["authenticated"] is False
    assert res.json()["organization_id"] == application.DEFAULT_ORG_ID


def test_a_signed_in_request_keeps_its_token_identity_whatever_the_headers_say(jwt_app):
    org, other = str(uuid.uuid4()), str(uuid.uuid4())
    user = _uid("user")
    token = _token(jwt_app, sub=user, role="viewer", org_id=org)
    with TestClient(jwt_app.app, raise_server_exceptions=False) as client:
        res = client.get("/auth/context", headers={"Authorization": f"Bearer {token}", **FORGED, "x-org-id": other})
    assert res.status_code == 200, res.text
    body = res.json()
    assert (body["actor_id"], body["actor_role"], body["organization_id"]) == (user, "viewer", org)


def test_a_token_without_an_organization_does_not_take_one_from_a_header(jwt_app):
    other = str(uuid.uuid4())
    token = _token(jwt_app, role="viewer")
    with TestClient(jwt_app.app, raise_server_exceptions=False) as client:
        res = client.get("/auth/context", headers={"Authorization": f"Bearer {token}", "x-org-id": other})
    assert res.status_code == 200, res.text
    assert res.json()["organization_id"] == jwt_app.DEFAULT_ORG_ID


@pytest.mark.parametrize("reader", ["_actor_id", "_get_actor_id"])
def test_user_id_helpers_ignore_the_header_when_tokens_are_the_identity(application, monkeypatch, reader):
    from starlette.requests import Request

    scope = {"type": "http", "method": "GET", "path": "/x", "query_string": b"", "state": {},
             "headers": [(b"x-user-id", b"someone-else"), (b"x-pq-user-id", b"someone-else")]}
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    assert getattr(application, reader)(Request(scope)) != "someone-else"
    monkeypatch.setattr(application, "AUTH_MODE", "headers")
    assert getattr(application, reader)(Request(scope)) == "someone-else"


def test_a_signed_out_request_borrows_no_members_role_when_tokens_are_the_identity(application, monkeypatch):
    from starlette.requests import Request

    looked_up = []

    def member(org_id, user_id):
        looked_up.append(user_id)
        return {"status": "active", "role": "admin"}

    monkeypatch.setattr(application, "get_organization_member", member)
    scope = {"type": "http", "method": "GET", "path": "/x", "query_string": b"", "state": {},
             "headers": [(b"x-user-id", b"someone-else"), (b"x-user-role", b"admin")]}
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    assert application._actor_from_request(Request(scope))["actor_role"] == "viewer"
    assert looked_up == []
    # A verified token is a person, and their membership still decides their role.
    signed_in = dict(scope, state={"auth_claims": {"sub": "u-1", "role": "viewer"}})
    assert application._actor_from_request(Request(signed_in))["actor_role"] == "admin"
    monkeypatch.setattr(application, "AUTH_MODE", "headers")
    assert application._actor_from_request(Request(scope)) == {"actor_id": "someone-else", "actor_role": "admin"}


def test_headers_stay_the_identity_in_headers_mode(headers_app):
    application, client = headers_app
    org = str(uuid.uuid4())
    user = _uid("user")
    res = client.get("/auth/context", headers={"x-user-role": "operator", "x-user-id": user, "x-org-id": org})
    assert res.status_code == 200, res.text
    body = res.json()
    assert (body["actor_id"], body["actor_role"], body["organization_id"]) == (user, "operator", org)


def test_headers_mode_still_reads_the_organization_of_an_unsigned_token(headers_app, monkeypatch):
    """Headers mode trusts its caller by design, and that includes a token with no signature at all.

    The one-spelling rule for tokens belongs to verifying them; it must not change what headers mode
    reads from a token it never verified.
    """
    import base64
    import json

    application, client = headers_app
    monkeypatch.setattr(application, "AUTH_REQUIRED", False)

    def segment(value):
        return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).decode().rstrip("=")

    org = str(uuid.uuid4())
    unsigned = segment({"alg": "none", "typ": "JWT"}) + "." + segment({"org_id": org}) + "."
    res = client.get("/auth/context", headers={"Authorization": f"Bearer {unsigned}", "x-user-role": "operator",
                                               "x-user-id": _uid("user")})
    assert res.status_code == 200, res.text
    assert res.json()["organization_id"] == org and res.json()["actor_role"] == "operator"


# ── 1c. The other path rules in the gate: API keys and support sessions ───────────────────────

@pytest.mark.parametrize("path", [
    "/admin/x%2f..%2f..%2fassets%2fy", "/admin/x\\..\\..\\assets\\y", "/v1/admin/x%2f..%2f..%2fassets",
    "/platform/x%2f..%2f..%2fassets", "/vendor-admin/x%2f..%2f..%2fassets", "/ADMIN/x%2f..%2f..%2fassets",
    "/auth/api-keys/x%2f..%2f..%2f..%2fassets", "/auth/x%2f..%2fcontext", "/auth/tokens/x%2f..%2f..%2fauth%2fcontext",
    "/admin/audit-log", "/v1/v1/admin/audit-log", "/assets/..%2fadmin%2fusers", "/auth/login",
])
def test_no_spelling_takes_an_api_key_onto_a_route_keys_may_not_call(path):
    from services import api_keys

    assert api_keys.blocked_route(path) is True


@pytest.mark.parametrize("path", ["/assets/x", "/v1/assets/x", "/auth/context", "/auth/memberships", "/scans"])
def test_api_keys_still_reach_the_routes_they_always_could(path):
    from services import api_keys

    assert api_keys.blocked_route(path) is False


def test_a_sign_only_key_is_held_to_its_one_route_as_written(monkeypatch):
    from services import api_keys

    record = {"id": _uid("key"), "organization_id": str(uuid.uuid4()), "scopes": ["sign"], "role": "operator"}
    monkeypatch.setattr(api_keys, "verify_token", lambda token: (record, "", 200))
    claims, _, status = api_keys.claims_for_request("pq_test", "POST", "/pq-signing/signatures")
    assert status == 200 and claims["api_key_id"] == record["id"]
    claims, _, status = api_keys.claims_for_request("pq_test", "POST", "/v1/pq-signing/signatures")
    assert status == 200 and claims
    for spelled in ("/assets/x%2f..%2f..%2fpq-signing%2fsignatures", "/scans/x\\..\\..\\pq-signing\\signatures",
                    "/assets/x%2f..%2f..%2fv1%2fpq-signing%2fsignatures", "/pq-signing/signatures%2f..%2f..%2fscans"):
        claims, _, status = api_keys.claims_for_request("pq_test", "POST", spelled)
        assert (claims, status) == (None, 403), spelled


def test_a_support_view_is_only_let_onto_allow_listed_paths_as_written():
    from services import support_sessions

    org = str(uuid.uuid4())
    assert support_sessions.route_decision("GET", "/executive-dashboard", org)[0] is True
    assert support_sessions.route_decision("GET", "/v1/executive-dashboard", org)[0] is True
    assert support_sessions.route_decision("POST", support_sessions.END_PATH, org)[0] is True
    for spelled in ("/assets/x%2f..%2f..%2fexecutive-dashboard", "/assets/x\\..\\..\\heatmap",
                    "/remediations/x%2f..%2f..%2fauth%2fcontext", "/assets/x%2f..%2f..%2fv1%2fsearch"):
        assert support_sessions.route_decision("GET", spelled, org)[0] is False, spelled
    spelled_end = "/assets/x%2f..%2f.." + support_sessions.END_PATH.replace("/", "%2f")
    assert support_sessions.route_decision("POST", spelled_end, org)[0] is False


# ── 2. Request limits: by client address until a credential has been checked ─────────────────

class _FakeRedis:
    """Counts like the limiter's Redis does, in a dict, so the Redis path runs without a server."""

    def __init__(self):
        self.counts = {}

    def pipeline(self, transaction=True):
        outer = self

        class _Pipe:
            def __init__(self):
                self.results = []

            def incr(self, key):
                outer.counts[key] = outer.counts.get(key, 0) + 1
                self.results.append(outer.counts[key])

            def expire(self, key, seconds):
                self.results.append(True)

            def execute(self):
                return self.results

        return _Pipe()

    def scan_iter(self, match="*", count=500):
        return iter(list(self.counts))

    def delete(self, *keys):
        for key in keys:
            self.counts.pop(key, None)


LIMIT = 4


@pytest.fixture(params=["memory", "redis"])
def limited(request, application, monkeypatch):
    """The request limiter with a small allowance, on the in-process path and on the Redis path."""
    monkeypatch.setattr(application, "RATE_LIMIT_MAX_REQUESTS", LIMIT)
    monkeypatch.setattr(application, "_TRUST_PROXY_HEADERS", False)
    application._requests_by_org.clear()
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("CELERY_BROKER_URL", raising=False)
    store = None
    if request.param == "redis":
        store = _FakeRedis()
        monkeypatch.setenv("CELERY_BROKER_URL", "redis://limiter.invalid:6379/0")
        monkeypatch.setattr(application, "_REDIS_RATE_CLIENT", store)
        monkeypatch.setattr(application, "_REDIS_RATE_DOWN_UNTIL", [0.0])
    yield application, store
    application._requests_by_org.clear()


def _ip():
    """A client address no other test uses (documentation range, RFC 3849)."""
    token = uuid.uuid4().hex
    return f"2001:db8::{token[:4]}:{token[4:8]}:{token[8:12]}"


def _statuses(application, n, ip, headers=None, path="/auth/config"):
    return [raw_request(application.app, "GET", path, headers=headers, client_ip=ip)["status"] for _ in range(n)]


def _jwt_mode(application, monkeypatch, required=True):
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    monkeypatch.setattr(application, "AUTH_REQUIRED", required)


def test_one_signed_out_client_cannot_use_up_the_allowance_of_the_others(limited, monkeypatch):
    application, _ = limited
    _jwt_mode(application, monkeypatch)
    noisy, quiet = _ip(), _ip()
    with TestClient(application.app, raise_server_exceptions=False):
        assert _statuses(application, LIMIT + 3, noisy) == [200] * LIMIT + [429] * 3
        assert _statuses(application, 2, quiet) == [200, 200]


def test_a_signed_out_client_cannot_spend_an_organizations_allowance(limited, monkeypatch):
    application, _ = limited
    _jwt_mode(application, monkeypatch)
    org = str(uuid.uuid4())
    member = {"Authorization": "Bearer " + _token(application, org_id=org)}
    with TestClient(application.app, raise_server_exceptions=False):
        # By header, and by a token that names the organization and that nobody signed.
        import jwt
        unsigned = jwt.encode({"sub": "x", "org_id": org, "exp": 4102444800}, "not-the-signing-key-" + "k" * 32, algorithm="HS256")
        _statuses(application, LIMIT + 2, _ip(), headers={"x-org-id": org})
        _statuses(application, LIMIT + 2, _ip(), headers={"Authorization": f"Bearer {unsigned}"})
        assert _statuses(application, 2, _ip(), headers=member, path="/auth/context") == [200, 200]


def test_naming_a_new_organization_each_time_does_not_escape_the_limit(limited, monkeypatch):
    application, store = limited
    _jwt_mode(application, monkeypatch)
    ip = _ip()
    import jwt
    with TestClient(application.app, raise_server_exceptions=False):
        by_header = [raw_request(application.app, "GET", "/auth/config", headers={"x-org-id": str(uuid.uuid4())},
                                 client_ip=ip)["status"] for _ in range(LIMIT + 3)]
        assert by_header == [200] * LIMIT + [429] * 3
        other = _ip()
        by_token = []
        for _ in range(LIMIT + 3):
            forged = jwt.encode({"sub": "x", "org_id": str(uuid.uuid4()), "exp": 4102444800}, "not-the-signing-key-" + "k" * 32,
                                algorithm="HS256")
            by_token.append(raw_request(application.app, "GET", "/auth/config", headers={"Authorization": f"Bearer {forged}"},
                                        client_ip=other)["status"])
        assert by_token == [200] * LIMIT + [429] * 3
    if store is not None:
        assert all(key.startswith("morrow:rate:ip:") for key in store.counts), sorted(store.counts)


def test_a_verified_token_is_counted_against_its_organization_wherever_it_comes_from(limited, monkeypatch):
    application, store = limited
    _jwt_mode(application, monkeypatch)
    org, other_org = str(uuid.uuid4()), str(uuid.uuid4())
    member = {"Authorization": "Bearer " + _token(application, org_id=org)}
    stranger = {"Authorization": "Bearer " + _token(application, org_id=other_org)}
    with TestClient(application.app, raise_server_exceptions=False):
        seen = _statuses(application, LIMIT, _ip(), headers=member, path="/auth/context")
        seen += _statuses(application, 2, _ip(), headers=member, path="/auth/context")
        assert seen == [200] * LIMIT + [429] * 2
        assert _statuses(application, 1, _ip(), headers=stranger, path="/auth/context") == [200]
    if store is not None:
        assert any(key.startswith(f"morrow:rate:org:{org}:") for key in store.counts), sorted(store.counts)


def test_the_limiter_uses_the_resolved_client_address(limited, monkeypatch):
    application, _ = limited
    _jwt_mode(application, monkeypatch)
    proxy = _ip()
    with TestClient(application.app, raise_server_exceptions=False):
        # Forwarded headers are not believed unless the deployment says its proxy sets them.
        spread = [raw_request(application.app, "GET", "/auth/config", headers={"cf-connecting-ip": _ip(), "x-forwarded-for": _ip()},
                              client_ip=proxy)["status"] for _ in range(LIMIT + 2)]
        assert spread == [200] * LIMIT + [429] * 2
        monkeypatch.setattr(application, "_TRUST_PROXY_HEADERS", True)
        behind = _ip()
        one_visitor = {"cf-connecting-ip": _ip()}
        assert _statuses(application, LIMIT + 2, behind, headers=one_visitor) == [200] * LIMIT + [429] * 2
        assert _statuses(application, 2, behind, headers={"cf-connecting-ip": _ip()}) == [200, 200]


def test_a_very_long_organization_id_does_not_become_a_very_long_key(limited, monkeypatch):
    application, store = limited
    _jwt_mode(application, monkeypatch)
    long_org = "o" * 5000
    member = {"Authorization": "Bearer " + _token(application, org_id=long_org)}
    with TestClient(application.app, raise_server_exceptions=False):
        _statuses(application, 1, _ip(), headers=member, path="/auth/context")
    keys = list(store.counts) if store is not None else list(application._requests_by_org)
    assert keys and max(len(str(key)) for key in keys) < 400, [len(str(key)) for key in keys]


def test_headers_mode_keeps_one_allowance_per_organization_and_client(limited, monkeypatch):
    application, _ = limited
    monkeypatch.setattr(application, "AUTH_MODE", "headers")
    org, other_org = str(uuid.uuid4()), str(uuid.uuid4())
    ip = _ip()
    with TestClient(application.app, raise_server_exceptions=False):
        assert _statuses(application, LIMIT + 2, ip, headers={"x-org-id": org}) == [200] * LIMIT + [429] * 2
        assert _statuses(application, 2, ip, headers={"x-org-id": other_org}) == [200, 200]
        assert _statuses(application, 2, _ip(), headers={"x-org-id": org}) == [200, 200]


def test_probe_paths_are_not_counted(limited, monkeypatch):
    application, _ = limited
    _jwt_mode(application, monkeypatch)
    with TestClient(application.app, raise_server_exceptions=False):
        assert _statuses(application, LIMIT + 3, _ip(), path="/health") == [200] * (LIMIT + 3)


# ── 4. Pasted text is scanned in time proportional to its size ────────────────────────────────

def _signal_patterns():
    from services import paste_anything

    return [(stack, rx) for stack, rules in paste_anything._SIGNAL_RE.items() for rx, _ in rules]


def test_no_signal_pattern_can_run_past_the_end_of_a_line():
    for stack, rx in _signal_patterns():
        source = rx.pattern
        assert not rx.flags & re.DOTALL, (stack, source)
        # \s, \W and \D match a newline; so does a negated class that does not name it.
        assert not re.search(r"\\[sWD]", source), (stack, source)
        for body in re.findall(r"\[\^((?:\\.|[^\]\\])*)\]", source):
            assert "\\n" in body, (stack, source)


def test_no_signal_pattern_matches_across_a_newline():
    from services import paste_anything

    words = sorted({w for rules in paste_anything._SIGNALS.values() for src, _ in rules
                    for w in re.findall(r"[A-Za-z][A-Za-z0-9_.-]{2,}", src)})
    corpus = "".join(f"{w}\n {w} \n\t{w} x.y.z:80 a b\n{w} =\n{w}:\n" for w in words)
    for stack, rx in _signal_patterns():
        for match in rx.finditer(corpus):
            assert "\n" not in match.group(0), (stack, rx.pattern, match.group(0))


def _adversarial_pastes(size):
    from services import paste_anything

    line = paste_anything.MAX_LINE_CHARS

    def fill(unit):
        return (unit * (size // len(unit) + 1))[:size]

    yield "listen lines", fill("listen x\n")
    yield "listen and spaces", fill("listen" + " " * (line - 8) + "x\n")
    yield "spaces then listen", fill(" " * (line - 8) + "listen\n")
    yield "dotted names", fill("a." * (line // 2 - 2) + "a\n")
    yield "dotted names with a port", fill("a.b:" + "1" * (line - 8) + "\n")
    yield "bare keys and spaces", fill("routers" + " " * (line - 10) + "x\n")
    yield "spaces then bare keys", fill(" " * (line - 12) + "providers\n")
    yield "keys with no value", fill("minVersion" + " " * (line - 12) + "\n")
    yield "blocks never opened", fill("server " + "a" * (line - 10) + "\n")
    yield "bind lines", fill("bind " + "ssl-" * (line // 4 - 4) + "\n")
    yield "cipher lists", fill("Ciphers " + "a," * (line // 2 - 8) + " x\n")
    yield "property names", fill("jdk.tls." + "a." * (line // 2 - 8) + "\n")
    yield "sections never closed", fill("[" + " " * (line - 4) + "\n")


def test_a_large_hostile_paste_is_scored_quickly():
    import time

    from services import paste_anything

    for name, text in _adversarial_pastes(200 * 1024):
        started = time.perf_counter()
        paste_anything._score_configs(text)
        elapsed = time.perf_counter() - started
        assert elapsed < 2.0, (name, round(elapsed, 2))


def test_scoring_time_grows_with_the_size_not_its_square():
    """The same check without a clock: every pattern, twice the input, about twice the work."""
    import time

    def cost(size):
        best = 0.0
        for _, text in _adversarial_pastes(size):
            sample = "\n".join(line for line in text.splitlines() if line.strip())
            for _, rx in _signal_patterns():
                started = time.perf_counter()
                rx.findall(sample)
                best = max(best, time.perf_counter() - started)
        return best

    small, large = cost(32 * 1024), cost(128 * 1024)
    assert large < max(0.25, small * 10), (round(small, 4), round(large, 4))


@pytest.mark.parametrize("stack, text", [
    ("nginx", "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    server_name example.com;\n}\n"),
    ("apache", "<VirtualHost *:443>\n  ServerName example.com\n  SSLEngine on\n  SSLProtocol all -SSLv3\n</VirtualHost>\n"),
    ("haproxy", "global\n    ssl-default-bind-ciphers ECDHE\nfrontend web\n    bind :443 ssl crt /etc/x.pem\n    default_backend app\n"),
    ("caddy", "example.com:443 {\n    tls {\n        curves x25519\n    }\n    reverse_proxy localhost:8080\n}\n"),
    ("traefik", "entryPoints:\n  web:\n    address: ':443'\ntls:\n  options:\n    default:\n      minVersion: VersionTLS12\n"),
    ("openssl_cnf", "openssl_conf = openssl_init\n[ system_default_sect ]\nMinProtocol = TLSv1.2\nCipherString = DEFAULT\n"),
    ("openssh", "KexAlgorithms curve25519-sha256\nCiphers aes256-gcm@openssh.com\nPermitRootLogin no\nHost *\n"),
    ("java", "jdk.tls.disabledAlgorithms=SSLv3, RC4\nsecurity.provider.1=SUN\nkeystore.type=pkcs12\n"),
])
def test_ordinary_configurations_are_still_recognised(stack, text):
    from services import paste_anything

    scores = paste_anything._score_configs(text)
    assert scores and max(scores, key=scores.get) == stack, scores


# ── 7. The GitHub webhook refuses everything until it has a secret to check signatures with ──

def _signed(secret, body):
    import hashlib
    import hmac

    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _pr_event(pr_url, action="closed", merged=False):
    import json

    return json.dumps({"action": action, "pull_request": {"html_url": pr_url, "merged": merged, "number": 7}}).encode()


@pytest.mark.parametrize("secret_env", [None, "", "   "])
def test_the_github_webhook_refuses_every_event_while_no_secret_is_configured(headers_app, monkeypatch, secret_env):
    application, client = headers_app
    if secret_env is None:
        monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
    else:
        monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", secret_env)
    touched = []
    monkeypatch.setattr(application, "update_remediation_status_by_pr_url", lambda **kw: touched.append(kw) or {})
    pr_url = f"https://github.com/example/{_uid('repo')}/pull/7"
    for event, body in (("ping", b"{}"), ("pull_request", _pr_event(pr_url)), ("pull_request", b"not json"), ("ping", b"")):
        res = client.post("/integrations/github/webhook", content=body,
                          headers={"X-GitHub-Event": event, "X-GitHub-Delivery": _uid("d"), "x-org-id": str(uuid.uuid4()),
                                   "X-Hub-Signature-256": _signed("guess", body), "content-type": "application/json"})
        assert res.status_code == 503, (event, res.status_code, res.text)
        assert pr_url not in res.text
    assert touched == []


def test_the_github_webhook_checks_the_signature_once_a_secret_is_configured(headers_app, monkeypatch):
    application, client = headers_app
    secret = "whsec-" + uuid.uuid4().hex
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", secret)
    touched = []
    monkeypatch.setattr(application, "update_remediation_status_by_pr_url", lambda **kw: touched.append(kw) or {})
    body = _pr_event(f"https://github.com/example/{_uid('repo')}/pull/7")
    common = {"X-GitHub-Event": "pull_request", "X-GitHub-Delivery": _uid("d"), "content-type": "application/json"}
    assert client.post("/integrations/github/webhook", content=body, headers=common).status_code in (401, 403)
    wrong = {**common, "X-Hub-Signature-256": _signed("another-secret", body)}
    assert client.post("/integrations/github/webhook", content=body, headers=wrong).status_code in (401, 403)
    assert touched == []
    ping = client.post("/integrations/github/webhook", content=b"{}",
                       headers={**common, "X-GitHub-Event": "ping", "X-Hub-Signature-256": _signed(secret, b"{}")})
    assert ping.status_code == 200 and ping.json()["event"] == "ping"
    good = client.post("/integrations/github/webhook", content=body,
                       headers={**common, "X-Hub-Signature-256": _signed(secret, body)})
    assert good.status_code == 200, good.text
    assert len(touched) == 1


def test_the_hosted_blueprint_declares_the_webhook_secret_without_a_value():
    import pathlib

    text = (pathlib.Path(__file__).resolve().parent.parent / "render.yaml").read_text(encoding="utf-8")
    block = re.search(r"- key: GITHUB_WEBHOOK_SECRET\s*\n\s*sync: false", text)
    assert block, "render.yaml must declare GITHUB_WEBHOOK_SECRET with sync: false"


# ── 9. A support-view token is never accepted as an ordinary token ───────────────────────────

def _support_like_token(application, org):
    import time

    import jwt

    from services import auth_issuer, support_sessions

    claims = {"typ": support_sessions.TOKEN_TYPE, "sid": "sup_" + uuid.uuid4().hex, "sub": "support:" + _uid("s"),
              "role": "viewer", "org_id": org, "iss": auth_issuer._ISSUER, "aud": auth_issuer._AUDIENCE,
              "iat": int(time.time()), "exp": int(time.time()) + 600}
    return jwt.encode(claims, application.AUTH_JWT_SECRET, algorithm="HS256")


def _padded(token, filler="!", size=5000):
    return token + filler * size


@pytest.mark.parametrize("filler", ["!", "*", "~", "$", "=", "%"])
def test_a_support_token_made_too_long_to_recognise_is_refused(jwt_app, filler):
    from services import support_sessions

    org = str(uuid.uuid4())
    padded = _padded(_support_like_token(jwt_app, org), filler)
    assert len(padded) > 4096 and not support_sessions.looks_like_support_token(padded)
    claims, error = jwt_app._verified_jwt_payload_from_auth_header(f"Bearer {padded}")
    assert claims == {} and error
    with TestClient(jwt_app.app, raise_server_exceptions=False) as client:
        res = client.get("/auth/context", headers={"Authorization": f"Bearer {padded}"})
        assert res.status_code == 401, res.text
        res = client.put(f"/assets/{_uid('asset')}", json={}, headers={"Authorization": f"Bearer {padded}"})
        assert res.status_code == 401, res.text


def test_a_support_typed_token_is_refused_by_the_ordinary_check_at_any_length(jwt_app):
    token = _support_like_token(jwt_app, str(uuid.uuid4()))
    claims, error = jwt_app._verified_jwt_payload_from_auth_header(f"Bearer {token}")
    assert claims == {} and "support" in error.lower()


@pytest.mark.parametrize("where", [0, 1, 2])
@pytest.mark.parametrize("junk", ["!", " ", "\t", "*", "==", "A===", "%41", "+", "/"])
def test_a_token_with_anything_but_base64url_in_a_segment_is_refused(jwt_app, where, junk):
    token = _token(jwt_app, org_id=str(uuid.uuid4()))
    assert jwt_app._verified_jwt_payload_from_auth_header(f"Bearer {token}")[0]
    parts = token.split(".")
    for spoiled in (parts[where] + junk, junk + parts[where], parts[where][:5] + junk + parts[where][5:]):
        changed = ".".join(parts[:where] + [spoiled] + parts[where + 1:])
        if changed.strip() == token:
            continue  # white space around the whole token is the header's, not the token's
        claims, error = jwt_app._verified_jwt_payload_from_auth_header(f"Bearer {changed}")
        assert claims == {} and error, (where, junk)


def test_a_signature_respelled_with_spare_bits_is_refused(jwt_app):
    token = _token(jwt_app, org_id=str(uuid.uuid4()))
    head, payload, signature = token.split(".")
    assert len(signature) % 4 == 3  # 32 bytes: the last character carries two unused bits
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    twin = alphabet[alphabet.index(signature[-1]) ^ 1]
    claims, error = jwt_app._verified_jwt_payload_from_auth_header(f"Bearer {head}.{payload}.{signature[:-1]}{twin}")
    assert claims == {} and error


def test_ordinary_tokens_still_verify_short_or_long(jwt_app):
    org = str(uuid.uuid4())
    short = _token(jwt_app, org_id=org)
    long = _token(jwt_app, org_id=org, groups=["g" * 40 + str(i) for i in range(200)])
    assert len(long) > 6000
    for token in (short, long):
        claims, error = jwt_app._verified_jwt_payload_from_auth_header(f"Bearer {token}")
        assert error == "" and claims["org_id"] == org
    with TestClient(jwt_app.app, raise_server_exceptions=False) as client:
        res = client.get("/auth/context", headers={"Authorization": f"Bearer {long}"})
        assert res.status_code == 200 and res.json()["organization_id"] == org


# ── 16. An unexpected failure in the Done flow says nothing about the request ─────────────────

@pytest.mark.parametrize("action, service_call", [("preview", "preview"), ("apply", "apply"), ("undo", "undo")])
def test_an_unexpected_done_failure_is_a_plain_500_and_is_not_reported_with_its_request(headers_app, monkeypatch,
                                                                                         action, service_call):
    from services import make_safe_done, org_rate_limits

    application, client = headers_app
    secret = "cf-token-" + uuid.uuid4().hex
    marker = "marker-" + uuid.uuid4().hex
    domain = f"{_uid('done')}.example"
    reported = []

    def boom(*args, **kwargs):
        raise RuntimeError(f"unexpected failure holding {secret}")

    monkeypatch.setenv("MORROW_MAKE_SAFE_DONE_ENABLED", "1")
    monkeypatch.setattr(make_safe_done, service_call, boom)
    monkeypatch.setattr(org_rate_limits, "hit", lambda *a, **k: {"allowed": True})
    monkeypatch.setattr(application, "capture_exception", lambda exc, context=None: reported.append(exc))
    res = client.post(f"/api/public/make-safe/{domain}/done/{action}",
                      json={"token": secret, "preview_id": marker, "change_id": marker, "provider": "cloudflare"})
    assert res.status_code == 500, res.text
    body = res.json()
    assert body.get("error") == "internal_error"
    for piece in (secret, marker, domain, "RuntimeError", "unexpected failure"):
        assert piece not in res.text, piece
    assert res.headers.get("cache-control") == "no-store"
    assert reported == []


def test_done_refusals_keep_their_own_answers(headers_app, monkeypatch):
    from services import make_safe_done, org_rate_limits

    application, client = headers_app
    monkeypatch.setenv("MORROW_MAKE_SAFE_DONE_ENABLED", "1")
    monkeypatch.setattr(org_rate_limits, "hit", lambda *a, **k: {"allowed": True})

    def refuse(*args, **kwargs):
        raise make_safe_done.DoneError(403, "token_refused", "Cloudflare did not accept that token.", "Create a new one.")

    monkeypatch.setattr(make_safe_done, "preview", refuse)
    res = client.post(f"/api/public/make-safe/{_uid('done')}.example/done/preview", json={"token": "x" * 40})
    assert res.status_code == 403 and res.json()["error"] == "token_refused"


def test_error_reports_carry_no_local_variables_and_no_request_body(monkeypatch):
    import sys
    import types

    import observability

    seen = {}
    fake = types.ModuleType("sentry_sdk")
    fake.init = lambda **kwargs: seen.update(kwargs)
    monkeypatch.setitem(sys.modules, "sentry_sdk", fake)
    monkeypatch.setenv("SENTRY_DSN", "https://key@reports.invalid/1")
    monkeypatch.setattr(observability, "_SENTRY_READY", False)
    assert observability._ensure_sentry() is True
    assert seen.get("include_local_variables") is False
    assert seen.get("max_request_body_size") == "never"
    assert seen.get("send_default_pii") is False


# ── 17. Smaller items ────────────────────────────────────────────────────────────────────────

def test_the_api_key_header_is_compared_in_constant_time(application, monkeypatch):
    import inspect

    source = inspect.getsource(application.require_api_key)
    assert "!= API_KEY" not in source and "== API_KEY" not in source
    key = "k-" + uuid.uuid4().hex
    monkeypatch.setattr(application, "API_KEY", key)
    monkeypatch.setattr(application, "AUTH_MODE", "headers")
    with TestClient(application.app, raise_server_exceptions=False) as client:
        assert client.get("/scans").status_code == 401
        assert client.get("/scans", headers={"x-api-key": key[:-1]}).status_code == 401
        assert client.get("/scans", headers={"x-api-key": key + "x"}).status_code == 401
        # A header value outside ASCII is compared like any other, not turned into a server error.
        assert raw_request(application.app, "GET", "/scans", headers={"x-api-key": "cl\u00e9"})["status"] == 401
        assert client.get("/scans", headers={"x-api-key": key}).status_code != 401
        assert client.get("/openapi.json", headers={"x-api-key": "wrong"}).status_code == 401
        assert client.get("/openapi.json", headers={"x-api-key": key}).status_code == 200


INTERNAL = "10.11.12.13"


def test_a_refused_grade_target_does_not_name_the_address_it_resolved_to(monkeypatch):
    from services import alert_routing, public_grade

    monkeypatch.setattr(alert_routing, "resolve_host", lambda host, port: [INTERNAL])
    with pytest.raises(public_grade.GradeError) as caught:
        public_grade.resolve_pinned("intranet.example")
    assert caught.value.status_code == 403
    assert INTERNAL not in str(caught.value) and INTERNAL not in str(caught.value.as_dict())
    assert "intranet.example" in str(caught.value.as_dict())


def test_a_refused_check_target_does_not_name_the_address_it_resolved_to(monkeypatch):
    from services import alert_routing, public_check

    monkeypatch.setattr(alert_routing, "resolve_host", lambda host, port: [INTERNAL])
    with pytest.raises(public_check.PublicCheckError) as caught:
        public_check.resolve_public_address("intranet.example")
    assert INTERNAL not in str(caught.value) and INTERNAL not in str(vars(caught.value))


def test_a_refused_mail_host_does_not_name_the_address_it_resolved_to(monkeypatch):
    from services import alert_routing, domain_check

    monkeypatch.setattr(alert_routing, "resolve_host", lambda host, port: [INTERNAL])
    address, why = domain_check.mx_address("mail.intranet.example")
    assert address == "" and why and INTERNAL not in why
