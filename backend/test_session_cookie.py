"""The browser's refresh token in an HttpOnly cookie (services/session_cookie.py).

Runs the real ASGI stack (the fixture from test_invite_landing). A browser page marks its requests
with X-Morrow-Session: cookie; everything else is an API client and must see no change at all.
"""

import hashlib
import pathlib
import re
import time

import jwt
import pytest
from fastapi.testclient import TestClient

from services import auth_issuer, security_journal, session_cookie
from test_invite_landing import PASSWORD, api_fixture, invite, make_org  # noqa: F401  (api_fixture registers the "api" fixture)
from test_passkeys import SoftAuthenticator, bearer, mail_fixture, passkey_login, password_account, register  # noqa: F401  (mail_fixture registers "mail")

EMAIL = "user@acme.example"
MARK = {"X-Morrow-Session": "cookie"}
# What a browser adds to a fetch() from a page of this server: over plain http only Origin, over
# https (and on localhost) Sec-Fetch-Site as well.
PAGE = {**MARK, "Origin": "http://testserver"}
SECURE_PAGE = {**MARK, "Origin": "https://testserver", "Sec-Fetch-Site": "same-origin"}


@pytest.fixture(autouse=True)
def _no_cookie_setting(monkeypatch):
    monkeypatch.delenv("MORROW_SESSION_COOKIE_SECURE", raising=False)


def account(app, email=EMAIL):
    return password_account(app, email)


def login(client, headers=None, email=EMAIL):
    res = client.post("/auth/login", json={"email": email, "password": PASSWORD}, headers=headers or {})
    assert res.status_code == 200, res.text
    return res


def set_cookies(res):
    return res.headers.get_list("set-cookie")


def attributes(header):
    """{"name": ..., "value": ..., "attributes": {lower-case attribute: value or True}}"""
    first, *rest = [part.strip() for part in header.split(";")]
    name, _, value = first.partition("=")
    found = {}
    for part in rest:
        key, eq, val = part.partition("=")
        found[key.strip().lower()] = val.strip() if eq else True
    return {"name": name, "value": value, "attributes": found}


def sessions(app, token=None):
    with app._db() as db:
        if token is None:
            return db.execute("SELECT COUNT(*) FROM morrow_refresh_tokens").fetchone()[0]
        digest = hashlib.sha256(token.encode()).hexdigest()
        return db.execute("SELECT COUNT(*) FROM morrow_refresh_tokens WHERE token_hash=?", (digest,)).fetchone()[0]


def claims(token):
    return jwt.decode(token, options={"verify_signature": False})


def events(event_type):
    return security_journal.auth_events(event_type=event_type)


# ── an API client sees no change ────────────────────────────────────────────────────────────────

def test_without_the_marker_every_answer_is_what_it_was(api):
    client, app = api
    account(app)
    res = login(client)
    body = res.json()
    assert set(body) == {"access_token", "refresh_token", "token_type", "expires_in", "user", "passkey_enrollment_required"}
    assert set_cookies(res) == [] and "set-cookie" not in res.headers
    assert not client.cookies

    renewed = client.post("/auth/refresh", json={"refresh_token": body["refresh_token"]})
    assert renewed.status_code == 200 and set(renewed.json()) == {"access_token", "token_type"}
    assert set_cookies(renewed) == []
    assert client.get("/auth/me", headers=bearer(renewed.json()["access_token"])).json()["email"] == EMAIL

    assert client.post("/auth/refresh", json={}).status_code == 400
    assert client.post("/auth/refresh", json={}).json() == {"detail": "refresh_token required"}
    wrong = client.post("/auth/refresh", json={"refresh_token": "x" * 40})
    assert wrong.status_code == 401 and wrong.json() == {"detail": "Invalid or expired refresh token"}
    assert set_cookies(wrong) == []
    assert client.post("/auth/logout", json={}).status_code == 400

    out = client.post("/auth/logout", json={"refresh_token": body["refresh_token"]})
    assert out.status_code == 200 and out.json()["refresh_token_revoked"] is True
    assert set_cookies(out) == []
    assert client.post("/auth/refresh", json={"refresh_token": body["refresh_token"]}).status_code == 401


def test_a_cookie_without_the_marker_is_never_read(api):
    """An API client that happens to carry the cookie (or a form on another site) gets nothing from it."""
    client, app = api
    account(app)
    token = login(client).json()["refresh_token"]
    carried = {"Cookie": f"{session_cookie.PLAIN_NAME}={token}"}
    assert client.post("/auth/refresh", json={}, headers=carried).status_code == 400
    assert client.post("/auth/logout", json={}, headers=carried).status_code == 400
    assert sessions(app, token) == 1


# ── the cookie itself ───────────────────────────────────────────────────────────────────────────

def test_plain_http_sign_in_sets_a_host_only_httponly_cookie_and_keeps_the_token_out_of_the_body(api):
    client, app = api
    account(app)
    res = login(client, PAGE)
    body = res.json()
    assert "refresh_token" not in body and body["access_token"] and body["user"]["email"] == EMAIL
    assert res.headers["cache-control"] == "no-store"
    (header,) = set_cookies(res)
    cookie = attributes(header)
    assert cookie["name"] == "morrow_refresh" and len(cookie["value"]) >= 40
    assert cookie["value"] not in res.text
    found = cookie["attributes"]
    assert found["httponly"] is True and found["samesite"].lower() == "strict" and found["path"] == "/"
    assert int(found["max-age"]) == auth_issuer._REFRESH_TTL
    assert "secure" not in found and "domain" not in found
    assert sessions(app, cookie["value"]) == 1


def test_https_sign_in_uses_the_host_prefix_and_secure(api):
    _, app = api
    account(app)
    with TestClient(app.app, base_url="https://testserver", client=("192.0.2.41", 40001)) as client:
        res = login(client, SECURE_PAGE)
        assert "refresh_token" not in res.json()
        (header,) = set_cookies(res)
        cookie = attributes(header)
        assert cookie["name"] == "__Host-morrow_refresh"
        found = cookie["attributes"]
        assert found["secure"] is True and found["httponly"] is True and found["samesite"].lower() == "strict"
        assert found["path"] == "/" and "domain" not in found
        assert int(found["max-age"]) == auth_issuer._REFRESH_TTL
        # The browser returns it, and only this name is read.
        renewed = client.post("/auth/refresh", json={}, headers=SECURE_PAGE)
        assert renewed.status_code == 200 and renewed.json()["access_token"]
        client.cookies.clear()
        planted = {**SECURE_PAGE, "Cookie": f"morrow_refresh={cookie['value']}"}
        assert client.post("/auth/refresh", json={}, headers=planted).status_code == 401


def test_behind_a_tls_proxy_the_forwarded_scheme_decides(api):
    """The hosted site: the proxy ends TLS and the server itself is spoken to over plain http."""
    client, app = api
    account(app)
    proxied = {**MARK, "X-Forwarded-Proto": "https", "Host": "morrow.example", "Origin": "https://morrow.example",
               "Sec-Fetch-Site": "same-origin"}
    res = login(client, proxied)
    cookie = attributes(set_cookies(res)[0])
    assert cookie["name"] == "__Host-morrow_refresh" and cookie["attributes"]["secure"] is True
    returned = {**proxied, "Cookie": f"__Host-morrow_refresh={cookie['value']}"}
    assert client.post("/auth/refresh", json={}, headers=returned).status_code == 200


class _Request:
    def __init__(self, url="http://testserver/auth/login", headers=None, cookies=None):
        from starlette.datastructures import URL, Headers
        self.url = URL(url)
        self.headers = Headers({"host": URL(url).netloc, **(headers or {})})
        self.cookies = cookies or {}


@pytest.mark.parametrize("url,headers,env,expected", [
    ("https://morrow.example/x", {}, {}, True),
    ("http://morrow.example/x", {"x-forwarded-proto": "https"}, {}, True),
    ("http://morrow.example/x", {"x-forwarded-proto": "https, http"}, {}, True),
    ("http://morrow.example/x", {"x-forwarded-proto": "http"}, {}, False),
    ("http://morrow.example/x", {}, {}, False),
    ("http://localhost:8001/x", {}, {}, False),
    ("http://127.0.0.1:8142/x", {}, {"MORROW_PUBLIC_BASE_URL": "https://morrow.example"}, False),
    ("http://[::1]:8000/x", {}, {"MORROW_PUBLIC_BASE_URL": "https://morrow.example"}, False),
    ("http://localhost:8001/x", {"x-forwarded-proto": "https"}, {}, True),
    # A proxy that forwards no scheme: the configured https address still decides.
    ("http://morrow.example/x", {}, {"MORROW_PUBLIC_BASE_URL": "https://morrow.example"}, True),
    ("http://10.0.0.5:8000/x", {}, {"MORROW_PUBLIC_BASE_URL": "http://10.0.0.5:8000"}, False),
    ("http://localhost:8001/x", {}, {"MORROW_SESSION_COOKIE_SECURE": "1"}, True),
    ("https://morrow.example/x", {"x-forwarded-proto": "https"}, {"MORROW_SESSION_COOKIE_SECURE": "0"}, False),
])
def test_which_case_a_request_is_in(monkeypatch, url, headers, env, expected):
    monkeypatch.delenv("MORROW_PUBLIC_BASE_URL", raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    request = _Request(url, headers)
    assert session_cookie.secure(request) is expected
    assert session_cookie.name(request) == ("__Host-morrow_refresh" if expected else "morrow_refresh")


@pytest.mark.parametrize("url,headers,env,expected", [
    # Sec-Fetch-Site, when the browser sends it, is the answer.
    ("https://morrow.example/x", {"sec-fetch-site": "same-origin"}, {}, True),
    ("https://morrow.example/x", {"sec-fetch-site": "same-origin", "origin": "https://morrow.example"}, {}, True),
    ("https://morrow.example/x", {"sec-fetch-site": "same-site", "origin": "https://morrow.example"}, {}, False),
    ("https://morrow.example/x", {"sec-fetch-site": "cross-site"}, {}, False),
    ("https://morrow.example/x", {"sec-fetch-site": "none"}, {}, False),
    # Without it, Origin must be this server's own.
    ("https://morrow.example/x", {"origin": "https://morrow.example"}, {}, True),
    ("https://morrow.example/x", {"origin": "https://MORROW.example:443"}, {}, True),
    ("https://morrow.example/x", {"origin": "http://morrow.example"}, {}, False),
    ("https://morrow.example/x", {"origin": "https://id.morrow.example"}, {}, False),
    ("https://morrow.example/x", {"origin": "https://morrow.example.evil.test"}, {}, False),
    ("https://morrow.example/x", {"origin": "https://morrow.example:8443"}, {}, False),
    ("https://morrow.example/x", {"origin": "null"}, {}, False),
    ("https://morrow.example/x", {"origin": ""}, {}, False),
    ("https://morrow.example/x", {}, {}, False),
    ("http://localhost:8001/x", {"origin": "http://localhost:8001"}, {}, True),
    ("http://localhost:8001/x", {"origin": "http://localhost:8000"}, {}, False),
    ("http://localhost:8001/x", {"origin": "http://127.0.0.1:8001"}, {}, False),
    # Behind a proxy that rewrites Host, the configured public address is this server's origin.
    ("http://app:8000/x", {"origin": "https://morrow.example"}, {"MORROW_PUBLIC_BASE_URL": "https://morrow.example/"}, True),
    ("http://app:8000/x", {"origin": "https://other.example"}, {"MORROW_PUBLIC_BASE_URL": "https://morrow.example/"}, False),
])
def test_which_requests_come_from_this_servers_own_pages(monkeypatch, url, headers, env, expected):
    monkeypatch.delenv("MORROW_PUBLIC_BASE_URL", raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert session_cookie.same_origin(_Request(url, headers)) is expected


# ── refresh and sign-out by cookie ──────────────────────────────────────────────────────────────

def test_a_page_load_renews_from_the_cookie_and_keeps_the_time_of_the_sign_in(api, monkeypatch):
    client, app = api
    account(app)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() - 900)   # signed in fifteen minutes ago
    signed_in = login(client, PAGE).json()
    monkeypatch.setattr(time, "time", real)
    assert client.cookies.get("morrow_refresh")

    res = client.post("/auth/refresh", json={}, headers=PAGE)
    assert res.status_code == 200 and set(res.json()) == {"access_token", "token_type"}
    assert res.headers["cache-control"] == "no-store"
    assert set_cookies(res) == []   # the cookie it came from is left as it is
    access = res.json()["access_token"]
    assert client.get("/auth/me", headers=bearer(access)).json()["email"] == EMAIL
    assert [e["user_id"] for e in events("refresh.success")] == [signed_in["user"]["id"]]

    # Renewing is not signing in: the new token says when the person signed in, not when it was minted.
    old, new = claims(signed_in["access_token"]), claims(access)
    assert new["iat"] > old["iat"] and new["auth_time"] == old["auth_time"] == old["iat"]
    monkeypatch.setenv("MORROW_PASSKEY_REAUTH_SECONDS", "600")
    assert app._recent_sign_in(new) is False
    monkeypatch.setenv("MORROW_PASSKEY_REAUTH_SECONDS", "1800")
    assert app._recent_sign_in(new) is True
    # A token from before auth_time existed is judged by its issue time, as it was.
    assert app._recent_sign_in({"iat": int(real()) - 30}) is True and app._recent_sign_in({"iat": 1}) is False


def test_the_body_flow_also_keeps_the_time_of_the_sign_in(api, monkeypatch):
    client, app = api
    account(app)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() - 900)
    signed_in = login(client).json()
    monkeypatch.setattr(time, "time", real)
    renewed = client.post("/auth/refresh", json={"refresh_token": signed_in["refresh_token"]}).json()["access_token"]
    assert claims(renewed)["auth_time"] == claims(signed_in["access_token"])["iat"]


def test_sign_out_by_cookie_revokes_the_session_and_removes_the_cookie(api):
    client, app = api
    account(app)
    signed_in = login(client, PAGE).json()
    token = client.cookies.get("morrow_refresh")
    assert sessions(app, token) == 1

    out = client.post("/auth/logout", json={}, headers=PAGE)
    assert out.status_code == 200
    assert out.json()["refresh_token_revoked"] is True and out.json()["access_tokens_revoked"] is True
    cleared = [attributes(h) for h in set_cookies(out)]
    assert [c["name"] for c in cleared] == ["morrow_refresh"]
    assert cleared[0]["value"] in ("", '""') and int(cleared[0]["attributes"]["max-age"]) == 0
    assert cleared[0]["attributes"]["path"] == "/" and cleared[0]["attributes"]["httponly"] is True
    assert sessions(app, token) == 0 and not client.cookies.get("morrow_refresh")
    assert events("logout.revoked")[0]["user_id"] == signed_in["user"]["id"]

    # The session is over: the cookie value no longer renews, and the access token is cut off.
    again = client.post("/auth/refresh", json={}, headers={**PAGE, "Cookie": f"morrow_refresh={token}"})
    assert again.status_code == 401 and again.json() == {"detail": "Invalid or expired refresh token"}
    assert attributes(set_cookies(again)[0])["attributes"]["max-age"] == "0"
    assert client.get("/auth/me", headers=bearer(signed_in["access_token"])).status_code in (200, 401)
    assert client.get("/auth/passkeys", headers=bearer(signed_in["access_token"])).status_code == 401

    # Signing out twice is not an error: there is nothing left to revoke.
    twice = client.post("/auth/logout", json={}, headers=PAGE)
    assert twice.status_code == 200 and twice.json()["refresh_token_revoked"] is False
    assert twice.json()["access_tokens_revoked"] is False


def test_https_sign_out_removes_both_names(api):
    _, app = api
    account(app)
    with TestClient(app.app, base_url="https://testserver", client=("192.0.2.42", 40002)) as client:
        login(client, SECURE_PAGE)
        out = client.post("/auth/logout", json={}, headers=SECURE_PAGE)
        cleared = {c["name"]: c["attributes"] for c in map(attributes, set_cookies(out))}
        assert set(cleared) == {"__Host-morrow_refresh", "morrow_refresh"}
        assert cleared["__Host-morrow_refresh"]["secure"] is True and cleared["__Host-morrow_refresh"]["max-age"] == "0"
        assert client.post("/auth/refresh", json={}, headers=SECURE_PAGE).status_code == 401


def test_a_page_without_a_cookie_is_told_401_not_400(api):
    client, app = api
    res = client.post("/auth/refresh", json={}, headers=PAGE)
    assert res.status_code == 401 and res.json() == {"detail": "Invalid or expired refresh token"}
    assert events("refresh.failure")[0]["status_code"] == 401


def test_a_session_from_before_the_cookie_moves_into_it(api, monkeypatch):
    """The upgrade: a page finds a refresh token in localStorage and sends it once, marked."""
    client, app = api
    account(app)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() - 86400)   # signed in yesterday, before the upgrade
    old = login(client).json()
    monkeypatch.setattr(time, "time", real)

    res = client.post("/auth/refresh", json={"refresh_token": old["refresh_token"]}, headers=PAGE)
    assert res.status_code == 200 and set(res.json()) == {"access_token", "token_type"}
    cookie = attributes(set_cookies(res)[0])
    assert cookie["name"] == "morrow_refresh" and cookie["value"] == old["refresh_token"]
    # The cookie ends when the refresh token does: six days from now, not a new week.
    left = int(cookie["attributes"]["max-age"])
    assert auth_issuer._REFRESH_TTL - 86400 - 60 <= left <= auth_issuer._REFRESH_TTL - 86400
    assert cookie["attributes"]["httponly"] is True and cookie["attributes"]["samesite"].lower() == "strict"
    assert sessions(app) == 1   # the same session, not a second one
    assert client.post("/auth/refresh", json={}, headers=PAGE).status_code == 200

    # A stale token found in storage does not take a working cookie away.
    stale = client.post("/auth/refresh", json={"refresh_token": "y" * 64}, headers=PAGE)
    assert stale.status_code == 401 and set_cookies(stale) == []
    assert client.post("/auth/refresh", json={}, headers=PAGE).status_code == 200


# ── other origins ───────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("headers", [
    {"Origin": "https://evil.example"},
    {"Origin": "http://other.testserver"},            # a sibling subdomain: same site, not same origin
    {"Origin": "https://testserver"},                 # the right host over the wrong scheme
    {"Origin": "http://testserver:8443"},
    {"Origin": "null"},
    {},                                               # no Origin and no Sec-Fetch-Site: not a page of ours
    {"Origin": "http://testserver", "Sec-Fetch-Site": "same-site"},
    {"Origin": "http://testserver", "Sec-Fetch-Site": "cross-site"},
])
def test_a_marked_request_from_anywhere_else_is_refused(api, headers):
    client, app = api
    account(app)
    login(client, PAGE)
    token = client.cookies.get("morrow_refresh")
    foreign = {**MARK, **headers}

    renew = client.post("/auth/refresh", json={}, headers=foreign)
    assert renew.status_code == 403 and "access_token" not in renew.text
    out = client.post("/auth/logout", json={}, headers=foreign)
    assert out.status_code == 403 and set_cookies(out) == []
    assert sessions(app, token) == 1   # nobody was signed out
    # Nor can another origin make this browser sign in (and so swap the cookie for its own account).
    before = sessions(app)
    planted = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD}, headers=foreign)
    assert planted.status_code == 403 and set_cookies(planted) == [] and sessions(app) == before
    assert {e["status_code"] for e in events("refresh.failure")} == {403}
    # The page itself still works.
    assert client.post("/auth/refresh", json={}, headers=PAGE).status_code == 200


def test_cors_does_not_let_another_origin_send_the_marker_or_use_the_cookie(api):
    client, app = api
    if app.CORS_ORIGINS == ["*"]:
        pytest.skip("this run allows every origin (MORROW_CORS_ALLOW_ALL)")
    allowed = app.CORS_ORIGINS[0]   # an origin the deployment lets call the API, such as an older host name
    account(app)
    login(client, PAGE)
    token = client.cookies.get("morrow_refresh")

    def preflight(requested_headers):
        return client.options("/auth/refresh", headers={"Origin": allowed, "Access-Control-Request-Method": "POST",
                                                        "Access-Control-Request-Headers": requested_headers})
    assert preflight("content-type").status_code == 200
    refused = preflight("content-type, x-morrow-session")
    assert refused.status_code == 400 and "x-morrow-session" not in refused.headers.get("access-control-allow-headers", "").lower()

    # A request that needs no preflight (no marker) carries the cookie, and gets nothing for it.
    simple = client.post("/auth/refresh", content="{}", headers={"Origin": allowed, "Content-Type": "text/plain"})
    assert simple.status_code == 400 and "access_token" not in simple.text
    # Even an allowed origin that somehow sent the marker is refused by the server itself.
    marked = client.post("/auth/refresh", json={}, headers={**MARK, "Origin": allowed})
    assert marked.status_code == 403 and "access_token" not in marked.text
    assert sessions(app, token) == 1


# ── the cookie authenticates nothing else ───────────────────────────────────────────────────────

@pytest.mark.parametrize("method,path", [
    ("GET", "/auth/me"), ("GET", "/auth/passkeys"), ("GET", "/auth/recovery-codes"), ("GET", "/auth/users"),
    ("GET", "/auth/context"), ("GET", "/assets"), ("GET", "/v1/assets"), ("GET", "/scans"),
    ("POST", "/auth/switch-organization"), ("POST", "/auth/recovery-codes"), ("POST", "/auth/register"),
    ("POST", "/auth/passkey/register/begin"), ("PUT", "/auth/email-recovery"), ("DELETE", "/auth/soqlab/link"),
])
def test_a_cookie_alone_authenticates_nothing_but_refresh_and_sign_out(api, method, path):
    client, app = api
    account(app)
    login(client, PAGE)
    assert client.cookies.get("morrow_refresh")
    body = {"organization_id": "org-acme", "kind": "account", "enabled": False, "email": "x@acme.example",
            "password": PASSWORD}
    for headers in ({}, PAGE):
        res = client.request(method, path, headers=headers, json=None if method in ("GET", "DELETE") else body)
        assert res.status_code in (401, 404), (headers, res.status_code, res.text)
        assert res.status_code == 401 or path == "/auth/soqlab/link"   # 404 only where the feature is off
        assert "access_token" not in res.text and EMAIL not in res.text


# ── every other way in ──────────────────────────────────────────────────────────────────────────

def test_passkey_sign_in_and_registration_answer_with_the_cookie(api, mail):
    client, app = api
    page = {**MARK, "Origin": "https://app.example", "Sec-Fetch-Site": "same-origin"}   # mail sets the public address
    make_org(client, "org-acme", "Acme")
    token = invite(client, email="new@acme.example")["invitation"]["token"]
    authn = SoftAuthenticator()

    # An invitation accepted with a new passkey: the account is created and signed in.
    created = register(client, authn, "invite", token=token, headers=page)
    assert created.status_code == 200, created.text
    assert "refresh_token" not in created.json() and created.json()["access_token"] and created.json()["passkey"]
    cookie = attributes(set_cookies(created)[0])
    assert cookie["name"] == "__Host-morrow_refresh" and cookie["attributes"]["secure"] is True
    assert sessions(app, cookie["value"]) == 1

    # Signing in with it.
    begin = client.post("/auth/passkey/login/begin", json={"email": ""}).json()
    credential = authn.get(begin["options"])
    signed_in = client.post("/auth/passkey/login/finish", headers=page,
                            json={"challenge_id": begin["challenge_id"], "credential": credential})
    assert signed_in.status_code == 200, signed_in.text
    assert "refresh_token" not in signed_in.json() and signed_in.json()["user"]["email"] == "new@acme.example"
    second = attributes(set_cookies(signed_in)[0])
    assert second["name"] == "__Host-morrow_refresh" and second["value"] != cookie["value"]

    # Adding a passkey to the signed-in account starts no session, so it sets no cookie.
    added = register(client, SoftAuthenticator(), "account", headers={**page, **bearer(signed_in.json()["access_token"])})
    assert added.status_code == 200 and set_cookies(added) == [] and "access_token" not in added.json()

    # The same routes without the marker: the token is in the body and there is no cookie.
    plain = passkey_login(client, authn)[0]
    assert plain.status_code == 200 and plain.json()["refresh_token"] and set_cookies(plain) == []

    # And a marked request from another origin is refused before the passkey is even looked at.
    begin = client.post("/auth/passkey/login/begin", json={"email": ""}).json()
    foreign = client.post("/auth/passkey/login/finish", headers={**MARK, "Origin": "https://id.app.example"},
                          json={"challenge_id": begin["challenge_id"], "credential": authn.get(begin["options"])})
    assert foreign.status_code == 403 and set_cookies(foreign) == []


def test_an_invitation_accepted_with_a_password_answers_with_the_cookie(api):
    client, app = api
    make_org(client, "org-acme", "Acme")
    token = invite(client, email="pw@acme.example")["invitation"]["token"]
    res = client.post("/auth/invite/register", headers=PAGE, json={"token": token, "password": PASSWORD, "full_name": "P W"})
    assert res.status_code == 200, res.text
    assert "refresh_token" not in res.json() and res.json()["access_token"]
    assert attributes(set_cookies(res)[0])["name"] == "morrow_refresh"

    other = invite(client, email="pw2@acme.example")["invitation"]["token"]
    plain = client.post("/auth/invite/register", json={"token": other, "password": PASSWORD, "full_name": "P W"})
    assert plain.status_code == 200 and plain.json()["refresh_token"] and set_cookies(plain) == []


def test_a_password_that_only_buys_passkey_enrollment_sets_no_cookie(api, mail, monkeypatch):
    client, app = api
    account(app)
    monkeypatch.setenv("MORROW_PASSKEYS_ONLY", "1")
    res = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD},
                      headers={**MARK, "Origin": "https://app.example"})
    assert res.status_code == 200 and res.json()["passkey_enrollment_required"] is True
    assert "access_token" not in res.json() and set_cookies(res) == []


def test_sign_in_with_soqlab_answers_through_the_same_door():
    """The SOQLAB round trip needs the identity service, so it is not run here: what is checked is
    that every route which can return a session sends its answer through _session_answer, and that
    each of them looks at the marker before it does any work."""
    import inspect

    import app

    for route in (app.auth_login, app.auth_invite_register, app.auth_passkey_login_finish,
                  app.auth_passkey_register_finish, app.auth_soqlab_callback):
        source = inspect.getsource(route)
        assert "cookie = _browser_session(request)" in source, route.__name__
        assert "return _session_answer(request, " in source, route.__name__
        assert "JSONResponse(" not in source.split("cookie = _browser_session(request)")[1], route.__name__
    for route in (app.auth_refresh, app.auth_logout):
        assert "_refresh_token_input(request, " in inspect.getsource(route), route.__name__


def test_session_answer_moves_the_token_only_for_a_page(api):
    _, app = api
    result = {"access_token": "a", "refresh_token": "r" * 64, "purpose": "login"}
    request = _Request("https://morrow.example/auth/soqlab/callback")
    kept = app._session_answer(request, dict(result), False, {"Cache-Control": "no-store"})
    assert b'"refresh_token"' in kept.body and "set-cookie" not in kept.headers
    moved = app._session_answer(request, dict(result), True, {"Cache-Control": "no-store"})
    assert b"refresh_token" not in moved.body and b'"purpose":"login"' in moved.body
    assert moved.headers["set-cookie"].startswith("__Host-morrow_refresh=" + "r" * 64)
    assert moved.headers["cache-control"] == "no-store"
    # An answer that starts no session (linking, an enrollment ticket) is passed through.
    linked = app._session_answer(request, {"purpose": "link", "linked": True}, True, {})
    assert "set-cookie" not in linked.headers


# ── the refresh limit ───────────────────────────────────────────────────────────────────────────

def test_refresh_has_its_own_limit_counted_per_client_address(api, monkeypatch):
    client, app = api
    account(app)
    login(client, PAGE)
    monkeypatch.setattr(app.limiter, "enabled", True)
    app.limiter.reset()
    try:
        # More page loads in a minute than the sign-in limit (10/minute) would allow.
        for _ in range(15):
            assert client.post("/auth/refresh", json={}, headers=PAGE).status_code == 200
    finally:
        app.limiter.reset()
    assert app._RATE_REFRESH != app._RATE_AUTH
    request = _Request("http://testserver/auth/refresh")
    request.client = type("Peer", (), {"host": "192.0.2.77"})()
    assert app._refresh_rate_key(request) == "192.0.2.77"


# ── the public demo ─────────────────────────────────────────────────────────────────────────────

def test_a_demo_workspace_is_handed_to_a_page_as_a_cookie_and_to_a_script_as_before(monkeypatch):
    from fastapi import FastAPI

    from services import demo_mode as dm

    asked = []

    def create(with_refresh_token=False):
        asked.append(with_refresh_token)
        out = {"access_token": "a.b.c", "token_type": "bearer", "org_id": "demo-1791550000-0123456789ab", "expires_at": 1}
        return {**out, "refresh_token": "d" * 64} if with_refresh_token else out

    monkeypatch.setattr(dm, "ENABLED", True)
    monkeypatch.setattr(dm, "create_workspace", create)
    monkeypatch.setattr(dm, "purge_expired", lambda: None)
    monkeypatch.setattr(dm, "active_workspaces", lambda: [])
    monkeypatch.setattr(dm, "_rate_limited", lambda ip: False)
    monkeypatch.setattr(dm, "_cleanup_loop", lambda: None)
    demo = FastAPI()
    dm.attach(demo)
    with TestClient(demo) as client:
        plain = client.post("/demo/start")
        assert plain.status_code == 200 and set(plain.json()) == {"access_token", "token_type", "org_id", "expires_at"}
        assert set_cookies(plain) == []

        page = client.post("/demo/start", headers=PAGE)
        assert page.status_code == 200 and "refresh_token" not in page.json() and page.json()["access_token"] == "a.b.c"
        cookie = attributes(set_cookies(page)[0])
        assert cookie["name"] == "morrow_refresh" and cookie["value"] == "d" * 64
        assert cookie["attributes"]["httponly"] is True and int(cookie["attributes"]["max-age"]) == dm.TTL_SECONDS

        foreign = client.post("/demo/start", headers={**MARK, "Origin": "https://evil.example"})
        assert foreign.status_code == 403 and set_cookies(foreign) == []
    assert asked == [False, True]


def test_a_demo_workspace_renews_from_its_cookie_until_it_is_deleted(api, monkeypatch):
    from services import demo_mode as dm

    client, app = api
    monkeypatch.setattr(dm, "_seed", lambda org_id, token: None)   # the sample estate is not what is tested
    made = dm.create_workspace(with_refresh_token=True)
    try:
        carried = {**PAGE, "Cookie": f"morrow_refresh={made['refresh_token']}"}
        renewed = client.post("/auth/refresh", json={}, headers=carried)
        assert renewed.status_code == 200
        assert claims(renewed.json()["access_token"])["org_id"] == made["org_id"]
    finally:
        dm.purge_workspace(made["org_id"])
    assert client.post("/auth/refresh", json={}, headers=carried).status_code == 401


# ── the pages ───────────────────────────────────────────────────────────────────────────────────

STATIC = pathlib.Path(__file__).parent / "static"
# Each page that signs somebody in or acts as the signed-in account, and the script that does it.
PAGES = {"invite.html": "invite.js", "join.html": "join.js", "signup.html": "signup.js",
         "reset-password.html": "reset-password.js", "domains.html": "domains.js", "code-hosts.html": "code-hosts.js",
         "cert-sources.html": "cert-sources.js", "crypto-switch.html": "crypto-switch.js", "instrument.html": "instrument.js"}


def test_no_page_script_keeps_a_sign_in_token_in_the_browsers_storage():
    """Every script in static/, the console's included. session.js reads the two old keys once, to
    move a session into the cookie, and removes them."""
    for path in sorted(STATIC.glob("*.js")):
        body = path.read_text(encoding="utf-8")
        if path.name != "session.js":
            assert "morrow_token" not in body and "morrow_refresh" not in body, path.name
    for name in PAGES.values():
        body = (STATIC / name).read_text(encoding="utf-8")
        assert "MorrowSession" in body, name
        assert not re.search(r"(local|session)Storage[^;\n]*(access_token|refresh_token)", body), name
    code = (STATIC / "session.js").read_text(encoding="utf-8").split("*/", 1)[1]
    assert "sessionStorage" not in code and "document.cookie" not in code
    assert code.count("localStorage.setItem") == 1 and "local.set(MARK" in code
    assert "local.set(OLD" not in code and code.count("local.set(") == 1
    assert "local.del(OLD_ACCESS)" in code and "local.del(OLD_REFRESH)" in code
    assert not re.search(r"https?://", code), "session.js must not call another origin"


def test_the_console_takes_its_session_from_the_session_file():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert html.count('<script src="/ui/session.js?v=') == 1
    head = html[:html.index("</head>")]
    # Deferred, in the head: all three have run by the time console-boot.js starts the console.
    assert head.index("/ui/session.js") < head.index("/ui/passkey.js") < head.index("/ui/soqlab-id.js")
    code = (STATIC / "console.js").read_text(encoding="utf-8")
    views = (STATIC / "console-views.js").read_text(encoding="utf-8")
    # The access token starts empty and comes from session.js; a pasted one is marked and never renewed.
    assert re.search(r'\n  token:   "",', code) and "S.token = await MorrowSession.token();" in code
    assert "S.pasted = !!tok" in code and "S.pasted = !!typed" in code and "if (S.pasted ||" in code
    # Nothing that signs anybody in is written to storage. The one line left is the support view's
    # read-only token, which stays in its own tab.
    writes = re.findall(r"[^\n]*(?:LS\.set|localStorage\.setItem|sessionStorage\.setItem)\([^\n]*", code + views)
    kept = [line for line in writes if re.search(r"S\.token|S\.refresh|access_token|refresh_token", line)]
    assert len(kept) == 1 and "SUPPORT_KEY" in kept[0], kept
    # Sign-in, renewal and sign-out go through the session file, marked as this server's own page.
    assert 'if (cookieSession()) h["X-Morrow-Session"] = "cookie";' in code
    assert "!SUPPORT.active && !crossOrigin()" in code   # never in a support view, never to another origin
    assert "MorrowSession.renew()" in code and "MorrowSession.signOut()" in code
    assert code.count("await MorrowSession.adopt(") == 2 and code.count("await applyLoginResult(") == 6
    assert "MorrowSession.onChange(" in code
    assert "Refresh token" not in code and "Refresh token" not in views and "S.refresh ?" not in code + views
    # The organization API key: this tab only, and an old one is moved out of localStorage once.
    assert 'LS.get("pq_api_key"' not in code and 'LS.set("pq_api_key"' not in code
    assert 'localStorage.setItem("pq_api_key"' not in code + views
    assert code.count('sessionStorage.setItem("pq_api_key"') == 2 and code.count('localStorage.removeItem("pq_api_key")') == 2


def test_every_page_loads_the_session_file_before_the_script_that_uses_it(api):
    client, _ = api
    for page, script in PAGES.items():
        html = (STATIC / page).read_text(encoding="utf-8")
        assert html.count('<script src="/ui/session.js?v=') == 1, page
        assert html.index("/ui/session.js") < html.index(f"/ui/{script}"), page
        assert "<script>" not in html, page   # these pages run under script-src 'self'
    for page in ("reset-password.html", "signup.html"):
        html = (STATIC / page).read_text(encoding="utf-8")
        assert html.index("/ui/session.js") < html.index("/ui/soqlab-id.js"), page
    served = client.get("/ui/session.js")
    assert served.status_code == 200 and "javascript" in served.headers["content-type"]
    assert "window.MorrowSession" in served.text
