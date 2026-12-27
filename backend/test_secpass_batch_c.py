"""Security pass, batch C: the rest of the review.

  1. A token that names no organization.
  2. Defaults that are easy to leave as they are: the server says so at start-up.
  3. The client address behind a proxy comes from one named place.
  4. The smaller items: what /health tells a stranger, the address written inside signed documents,
     which tokens the vault key may sign, signing out, the CI token, the local compose file, and a
     SAML assertion presented twice.
  5. Roles: every role a route names is one that exists, every list and record needs a role in the
     organization, a stored destination is read in full only by an administrator, and a browser
     registered for notifications stays with the organization that registered it.

No test here opens a connection to another machine (the ``no_network`` fixture fails the test if one
tries), and every test builds its own identifiers, so the file can share a database with the suite.
"""

import ast
import json
import os
import pathlib
import re
import sys
import time
import types
import uuid

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import jwt as pyjwt
import pytest
from starlette.datastructures import Headers

import test_secpass_batch_b_access as batch_b

# The same application, token and request-building helpers as the batch B file.
application = batch_b.application
jwt_client = batch_b.jwt_client
no_network = batch_b.no_network
_bearer = batch_b._bearer
_uid = batch_b._uid

BACKEND = pathlib.Path(__file__).resolve().parent
REPO = BACKEND.parent


def _signed(application, claims, key=None):
    """An HS256 token carrying exactly ``claims`` (plus an expiry), signed with the server's secret."""
    body = {"exp": int(time.time()) + 600, "iat": int(time.time()), **claims}
    return {"Authorization": "Bearer " + pyjwt.encode(body, key or application.AUTH_JWT_SECRET, algorithm="HS256")}


def _disabled_everywhere(application, monkeypatch):
    """Every membership lookup answers: this person's membership here was switched off."""
    monkeypatch.setattr(application, "get_organization_member",
                        lambda org, user: {"organization_id": org, "user_id": user, "role": "admin", "status": "disabled"})


# ── 5b. Reading needs a role in the organization ──────────────────────────────────────────────

#: GET routes that answer someone whose membership was switched off, each with the reason. Keys are
#: the route as registered, without the /v1 alias. Everything else that is not public answers 403.
NO_ROLE_NEEDED = {
    # -- The caller's own account and sign-in. None of these reads the organization's data.
    "/auth/context": "who the caller is, including that the membership is off",
    "/auth/me": "the caller's own account",
    "/auth/memberships": "the organizations the caller belongs to, to switch to another",
    "/auth/passkeys": "the caller's own passkeys",
    "/auth/recovery-codes": "the caller's own recovery codes (asks for a recent sign-in)",
    "/auth/soqlab/link": "the caller's own SOQLAB sign-in",
    "/auth/github/connect": "starts the caller's own GitHub sign-in",
    "/auth/github/callback": "finishes the caller's own GitHub sign-in",
    "/support-session/current": "the support session this request is part of, if any",
    # -- A link that carries its own token: it answers whoever holds the token, and nothing without.
    "/api/vendor-attestation/{token}": "a vendor's invitation link",
    "/badge/{token}": "a published badge",
    "/trust-passport/public/{token}": "a published trust passport",
    "/auth/token/{beacon_token}": "the decoy credential endpoint, anonymous by design",
    "/{domain}": "the public page of a domain",
    # -- The same text for everyone: catalogues and reference pages that hold no organization's data.
    "/cert-sources/providers": "the list of supported certificate sources",
    "/code-hosts/providers": "the list of supported code hosts",
    "/dep-scan/signatures": "the built-in package signatures",
    "/evidence/frameworks": "the list of frameworks",
    "/kb/articles": "the knowledge base",
    "/kb/articles/{slug}": "the knowledge base",
    "/kb/search": "the knowledge base",
    "/maturity/domains": "the maturity model's own domains",
    "/qday/countdown": "published estimates",
    "/zk-compliance/standards": "the list of standards",
    "/docs/oauth2-redirect": "a static page of the API browser",
    # -- Never reaches a handler. Each has a role check of its own should it ever be reached.
    "/security-intents/stored": "shadowed by /security-intents/{intent_id}: refused as malformed (422)",
    "/security-intents/bundle": "shadowed by /security-intents/{intent_id}: refused as malformed (422)",
    "/integrations/github/status": "registered only under /v1, which the version alias never dispatches to (404)",
}

#: Query values for the routes whose validation the generated request does not get past.
SAMPLE_QUERIES = {
    "/api/v1/compliance/gate": {"repo": "example/repository"},
}


def _read_routes(application):
    found = set()
    for ctx in batch_b._contexts(application):
        path = getattr(ctx, "path", None)
        methods = getattr(ctx, "methods", None) or set()
        if isinstance(path, str) and getattr(ctx, "endpoint", None) is not None and "GET" in methods:
            found.add(path)
    return sorted(found)


def test_a_switched_off_membership_reads_nothing(jwt_client, no_network, monkeypatch):
    application, client = jwt_client
    _disabled_everywhere(application, monkeypatch)
    bodies = batch_b._Bodies(application)
    former = _bearer("admin")
    routes = _read_routes(application)
    assert len(routes) > 300, "the route table was not read"

    wrong = []
    for path in routes:
        bare = batch_b._strip_v1(path)
        if bare in NO_ROLE_NEEDED or batch_b._public(application, path):
            continue
        filled, query, headers, _send = bodies.request("GET", path)
        query = {**query, **SAMPLE_QUERIES.get(bare, {})}
        response = client.get(filled, headers={**former, **headers}, params=query)
        allowed = (401, 403) if bare.startswith(batch_b.OPERATOR_PREFIXES) else (403,)
        if response.status_code not in allowed:
            wrong.append(f"{response.status_code} GET {path}  {response.text[:100]!r}")

    assert not wrong, (
        "Someone whose membership is switched off got an answer other than 403. Give the route a role "
        "check (_require_reader, or _require_role) that runs before anything else; or, if it really "
        "needs no role, add it to NO_ROLE_NEEDED with the reason:\n  " + "\n  ".join(wrong))
    assert not no_network, f"a refused request still tried to connect: {no_network[:5]}"


def test_the_list_of_routes_that_need_no_role_names_only_routes_that_exist(application):
    known = {batch_b._strip_v1(path) for path in _read_routes(application)}
    assert not sorted(path for path in NO_ROLE_NEEDED if path not in known)
    assert not sorted(path for path in SAMPLE_QUERIES if path not in known)


def test_a_switched_off_member_is_told_so_and_the_unreachable_routes_stay_unreachable(jwt_client, no_network, monkeypatch):
    application, client = jwt_client
    _disabled_everywhere(application, monkeypatch)
    former = _bearer("admin")
    context = client.get("/auth/context", headers=former)
    assert context.status_code == 200 and context.json()["actor_role"] == "disabled"
    # The three that never reach a handler: no answer with anyone's data in it.
    for path, status in (("/security-intents/stored", 422), ("/security-intents/bundle", 422),
                         ("/v1/integrations/github/status", 404)):
        assert client.get(path, headers=former).status_code == status, path


READS_FOR_ANY_ROLE = [
    "/scans", "/assets", "/tags", "/repositories", "/collections", "/schedules", "/baselines",
    "/metrics/trends", "/integrations/webhooks", "/integrations/webhook-events", "/integrations/webhooks/failures",
    "/integrations/rules", "/push/webhooks", "/push/subscriptions", "/push/log", "/dev/stats", "/dev/teams",
    "/mobile-iot/scans", "/drift/status", "/webhooks",
]


@pytest.mark.parametrize("role", ["viewer", "operator", "admin"])
def test_each_of_the_three_roles_still_reads(jwt_client, no_network, role):
    application, client = jwt_client
    headers = _bearer(role)
    wrong = []
    for path in READS_FOR_ANY_ROLE:
        status = client.get(path, headers=headers).status_code
        if status != 200:
            wrong.append((status, path))
    assert not wrong, wrong
    assert not no_network


def test_a_refusal_to_read_is_audited_and_an_allowed_read_is_not(jwt_client, no_network, monkeypatch):
    application, client = jwt_client
    recorded = []
    monkeypatch.setattr(application, "_audit_event", lambda request, **kw: recorded.append(kw))
    assert client.get("/schedules", headers=_bearer("viewer")).status_code == 200
    assert recorded == [], "a page that polls this route would grow the audit log"
    _disabled_everywhere(application, monkeypatch)
    assert client.get("/schedules", headers=_bearer("admin")).status_code == 403
    assert [(e["action"], e["decision"]) for e in recorded] == [("schedule.list", "deny")]


# ── 5b. A stored destination is read in full only by an administrator ─────────────────────────

SECRET_PATH = "/services/T0000/B0000/"


def _destination(tag):
    return f"https://hooks.example.test{SECRET_PATH}{tag}"


@pytest.fixture
def destinations(jwt_client, monkeypatch):
    """One organization with a destination saved in each of the places that keep one."""
    application, client = jwt_client
    # Saving runs the destination guard, which looks the name up. That guard has its own tests
    # (batch B); what is under test here is reading the address back.
    monkeypatch.setattr(application, "_refuse_unreachable_destination", lambda *a, **k: None)
    org = str(uuid.uuid4())
    admin = _bearer("admin", org)
    tag = uuid.uuid4().hex
    saved = [
        client.post("/integrations/webhooks", headers=admin,
                    json={"name": _uid("hook"), "url": _destination("i" + tag), "enabled": False}),
        client.post("/push/webhooks", headers=admin, json={"channel": "slack", "url": _destination("p" + tag)}),
        client.post("/webhooks", headers=admin, json={"name": _uid("hook"), "url": _destination("w" + tag)}),
        client.post("/integrations/slack/settings", headers=admin, json={"webhook_url": _destination("s" + tag)}),
    ]
    assert [r.status_code for r in saved] == [200, 200, 200, 200], [r.text[:200] for r in saved]
    return application, client, org, tag


LISTS_WITH_DESTINATIONS = ["/integrations/webhooks", "/push/webhooks", "/webhooks", "/integrations/slack/settings"]


@pytest.mark.parametrize("role", ["viewer", "operator"])
def test_only_the_host_of_a_stored_destination_is_shown_to_a_viewer_or_an_operator(destinations, no_network, role):
    application, client, org, tag = destinations
    for path in LISTS_WITH_DESTINATIONS:
        response = client.get(path, headers=_bearer(role, org))
        if path == "/integrations/slack/settings" and role == "viewer":
            assert response.status_code == 403  # the Slack settings are an operator's page
            continue
        assert response.status_code == 200, (path, response.text[:200])
        assert tag not in response.text and SECRET_PATH not in response.text, path
        assert "https://hooks.example.test/..." in response.text, path
    assert not no_network


def test_an_administrator_reads_a_stored_destination_back_in_full(destinations, no_network):
    application, client, org, tag = destinations
    for path in LISTS_WITH_DESTINATIONS:
        response = client.get(path, headers=_bearer("admin", org))
        assert response.status_code == 200 and SECRET_PATH in response.text and tag in response.text, path
        assert "url_masked" not in response.text


def test_masking_keeps_the_scheme_and_the_host_and_nothing_else(application):
    mask = application._masked_destination
    assert mask("https://hooks.example.test/services/T/B/secret?token=abc#x") == "https://hooks.example.test/..."
    assert mask("https://user:password@hooks.example.test:8443/x") == "https://hooks.example.test/..."
    assert mask("") == "" and mask(None) == "" and mask("not an address") == ""
    viewer, admin = {"actor_role": "viewer"}, {"actor_role": "admin"}
    rows = [{"id": 1, "url": "https://hooks.example.test/a/b"}, {"id": 2}]
    assert application._destinations_for(admin, rows) is rows
    shown = application._destinations_for(viewer, rows)
    assert shown == [{"id": 1, "url": "https://hooks.example.test/...", "url_masked": True}, {"id": 2}]
    assert rows[0]["url"].endswith("/a/b"), "the stored rows were changed"


@pytest.mark.parametrize("path", ["/integrations/secret-backend", "/integrations/cloudflare/zones",
                                  "/integrations/cloudflare/summary"])
def test_where_secrets_are_kept_and_the_cloudflare_account_are_not_a_viewers_to_read(jwt_client, no_network, path):
    application, client = jwt_client
    response = client.get(path, headers=_bearer("viewer"))
    assert response.status_code == 403, (path, response.text[:200])
    assert not no_network


def test_the_secret_backend_page_still_answers_an_operator(jwt_client, no_network):
    application, client = jwt_client
    assert client.get("/integrations/secret-backend", headers=_bearer("operator")).status_code == 200


# ── 5b/5c. Browsers registered for notifications ──────────────────────────────────────────────

def _browser(tag=None):
    return {"endpoint": "https://push.example.test/" + (tag or uuid.uuid4().hex),
            "keys": {"p256dh": "x", "auth": "y"}}


def test_a_member_sees_their_own_registered_browsers_and_an_administrator_sees_all(jwt_client, no_network):
    application, client = jwt_client
    org = str(uuid.uuid4())
    one, two = _uid("user"), _uid("user")
    assert client.post("/push/subscribe", headers=_bearer("viewer", org, one), json=_browser()).status_code == 200
    assert client.post("/push/subscribe", headers=_bearer("operator", org, two), json=_browser()).status_code == 200

    def seen(role, user):
        body = client.get("/push/subscriptions", headers=_bearer(role, org, user)).json()
        return sorted(str(item["user_id"]) for item in body["subscriptions"])

    assert seen("viewer", one) == [one]
    assert seen("operator", two) == [two]
    assert seen("admin", _uid("user")) == sorted([one, two])


def test_a_browser_stays_with_the_organization_that_registered_it(jwt_client, no_network):
    application, client = jwt_client
    theirs, mine = str(uuid.uuid4()), str(uuid.uuid4())
    owner, other = _uid("user"), _uid("user")
    browser = _browser()
    assert client.post("/push/subscribe", headers=_bearer("viewer", theirs, owner), json=browser).status_code == 200

    taken = client.post("/push/subscribe", headers=_bearer("admin", mine, other), json=browser)
    assert taken.status_code == 409, taken.text[:200]
    assert theirs not in taken.text and owner not in taken.text

    def endpoints(org, user):
        body = client.get("/push/subscriptions", headers=_bearer("admin", org, user)).json()
        return [item["endpoint"] for item in body["subscriptions"]]

    assert len(endpoints(theirs, _uid("user"))) == 1, "the registration left its organization"
    assert endpoints(mine, other) == []

    # The same person, in another organization of theirs, takes their own browser along.
    moved = client.post("/push/subscribe", headers=_bearer("viewer", mine, owner), json=browser)
    assert moved.status_code == 200, moved.text[:200]
    assert endpoints(theirs, _uid("user")) == [] and len(endpoints(mine, other)) == 1
    assert not no_network


def test_the_storage_itself_refuses_to_move_a_browser_between_organizations(application):
    from services import push_notify

    browser = _browser()
    with application._db() as db:
        application._push_init(db)
        push_notify.store_subscription(db, "org-one-" + uuid.uuid4().hex, "person-a", browser)
        for user in ("person-b", "", None):
            with pytest.raises(push_notify.SubscriptionTaken):
                push_notify.store_subscription(db, "org-two-" + uuid.uuid4().hex, user, browser)


@pytest.mark.parametrize("body", [[], "text", 7, {}, {"endpoint": ""}, {"endpoint": "   "}, {"keys": {}}])
def test_registering_a_browser_needs_a_subscription_with_an_endpoint(jwt_client, no_network, body):
    application, client = jwt_client
    response = client.post("/push/subscribe", headers=_bearer("viewer"), json=body)
    assert response.status_code == 400, response.text[:200]


def test_registering_a_browser_with_a_body_that_is_not_json_is_refused(jwt_client, no_network):
    application, client = jwt_client
    response = client.post("/push/subscribe", headers={**_bearer("viewer"), "content-type": "application/json"},
                           content=b"{not json")
    assert response.status_code == 400, response.text[:200]


# ── 5a. Every role a route names is a role that exists ────────────────────────────────────────

ROLE_CHECKS = {"_require_role", "require_role"}


def _role_lists(path):
    """(line, [roles]) for every role check in a source file whose roles are written out there."""
    tree = ast.parse(path.read_text(encoding="utf-8-sig"))
    constants = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            constants[node.targets[0].id] = node.value
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
        if name not in ROLE_CHECKS:
            continue
        value = next((kw.value for kw in node.keywords if kw.arg == "allowed_roles"), None)
        if value is None and len(node.args) > 1:
            value = node.args[1]
        if isinstance(value, ast.Name):
            value = constants.get(value.id)
        if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            roles = [e.value for e in value.elts if isinstance(e, ast.Constant)]
            if len(roles) == len(value.elts):
                found.append((node.lineno, roles))
    return found


def test_every_role_a_route_names_exists_and_no_list_skips_a_higher_role(application):
    valid = set(application.VALID_USER_ROLES)
    assert valid == {"viewer", "operator", "admin"}
    rank = ["viewer", "operator", "admin"]
    sources = [BACKEND / "app.py"] + sorted((BACKEND / "routers").glob("*.py"))
    checked, wrong = 0, []
    for source in sources:
        for line, roles in _role_lists(source):
            checked += 1
            unknown = sorted(set(roles) - valid)
            if unknown:
                wrong.append(f"{source.name}:{line} names {unknown}, which no account can have")
                continue
            lowest = min(rank.index(role) for role in roles)
            if set(roles) != set(rank[lowest:]):
                wrong.append(f"{source.name}:{line} allows {roles} and leaves out a higher role")
    assert checked > 500, f"only {checked} role checks were found"
    assert not wrong, "\n  " + "\n  ".join(wrong)


OPERATOR_NOW_READS = [
    "/policies", "/vendor-assessments/template", "/sla/status", "/sbom/imports", "/binary/scans", "/tickets",
    "/kms/history", "/scan-schedules", "/webhooks",
]


def test_an_operator_reads_what_a_viewer_reads(jwt_client, no_network):
    """These named viewer and a role that does not exist, so the operator in between was refused."""
    application, client = jwt_client
    org = str(uuid.uuid4())
    wrong = []
    for path in OPERATOR_NOW_READS:
        for role in ("viewer", "operator", "admin"):
            status = client.get(path, headers=_bearer(role, org)).status_code
            if status != 200:
                wrong.append((status, role, path))
    assert not wrong, wrong
    assert not no_network


#: Routes that named only a role that does not exist next to the administrator. Correcting the name
#: must not have widened them: an administrator, as before, and nobody else.
STILL_ADMIN_ONLY = [
    ("POST", "/emergency-response/plan"),
    ("POST", "/scan-schedules"),
    ("PUT", "/scan-schedules/{schedule_id}"),
    ("DELETE", "/scan-schedules/{schedule_id}"),
    ("POST", "/scan-schedules/{schedule_id}/run"),
    ("POST", "/tickets/create"),
    ("POST", "/policies/{policy_id}/evaluate"),
    ("POST", "/sbom/import"),
    ("POST", "/binary/scan"),
    ("POST", "/vendor-assessments"),
    ("POST", "/cbom/import"),
    ("GET", "/instrument/preflight/{host}"),
]


@pytest.mark.parametrize("method,path", STILL_ADMIN_ONLY)
@pytest.mark.parametrize("role", ["viewer", "operator"])
def test_correcting_a_role_name_did_not_widen_a_route(jwt_client, no_network, method, path, role):
    application, client = jwt_client
    filled, query, headers, send = batch_b._Bodies(application).request(method, path)
    if method == "GET":
        send = {}
    response = client.request(method, filled, headers={**_bearer(role), **headers}, params=query, **send)
    assert response.status_code == 403, (method, path, role, response.status_code, response.text[:200])
    assert not no_network


# ── 1. A token that names no organization ─────────────────────────────────────────────────────

def test_a_token_that_names_no_organization_is_refused_where_that_is_asked_for(jwt_client, no_network, monkeypatch):
    application, client = jwt_client
    nameless = _signed(application, {"sub": _uid("user"), "role": "admin"})
    named = _signed(application, {"sub": _uid("user"), "role": "admin", "org_id": str(uuid.uuid4())})

    monkeypatch.setattr(application, "AUTH_REQUIRE_ORG_CLAIM", True)
    for path in ("/auth/context", "/assets", "/status"):
        refused = client.get(path, headers=nameless)
        assert refused.status_code == 403, (path, refused.text[:200])
        assert refused.json() == {"detail": "This token names no organization."}
    # A header does not supply what the token left out.
    assert client.get("/assets", headers={**nameless, "x-org-id": str(uuid.uuid4())}).status_code == 403
    assert client.get("/auth/context", headers=named).status_code == 200

    # Left off (one organization per installation), the same token works in the default organization.
    monkeypatch.setattr(application, "AUTH_REQUIRE_ORG_CLAIM", False)
    context = client.get("/auth/context", headers=nameless)
    assert context.status_code == 200 and context.json()["organization_id"] == application.DEFAULT_ORG_ID
    assert not no_network


def _request(headers=None, peer="198.51.100.7", raw=None):
    """Enough of a request for the functions that only read its headers and its peer address."""
    held = Headers(raw=raw) if raw is not None else Headers(headers or {})
    return types.SimpleNamespace(headers=held, client=types.SimpleNamespace(host=peer),
                                 state=types.SimpleNamespace(), method="GET", scope={"path": "/assets"})


def test_a_token_that_names_no_organization_spends_no_organizations_allowance(application, monkeypatch):
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    monkeypatch.setattr(application, "_TRUST_PROXY_HEADERS", False)
    nameless = _signed(application, {"sub": _uid("user"), "role": "admin"})
    lower = {"authorization": nameless["Authorization"]}

    monkeypatch.setattr(application, "AUTH_REQUIRE_ORG_CLAIM", True)
    assert application._rate_limit_bucket(_request(lower)) == ("ip:198.51.100.7", "")
    monkeypatch.setattr(application, "AUTH_REQUIRE_ORG_CLAIM", False)
    assert application._rate_limit_bucket(_request(lower)) == (
        "org:" + application.DEFAULT_ORG_ID, application.DEFAULT_ORG_ID)


# ── 2. Defaults: the server says so at start-up ───────────────────────────────────────────────

def _warnings(application):
    return "\n".join(application._security_warnings())


def test_the_server_says_when_asking_for_a_sign_in_has_no_effect(application, monkeypatch):
    monkeypatch.setattr(application, "AUTH_MODE", "headers")
    monkeypatch.setattr(application, "AUTH_REQUIRED", True)
    monkeypatch.setenv("MORROW_AUTH_REQUIRED", "1")
    assert "MORROW_AUTH_REQUIRED=1 has no effect while MORROW_AUTH_MODE=headers" in _warnings(application)
    # Not set by anyone: its built-in value is 1 as well, and a fresh clone is not told off for it.
    monkeypatch.delenv("MORROW_AUTH_REQUIRED")
    assert "has no effect" not in _warnings(application)
    monkeypatch.setenv("MORROW_AUTH_REQUIRED", "1")
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    assert "has no effect" not in _warnings(application)


def test_the_server_says_when_identity_headers_are_trusted_off_a_developers_machine(application, monkeypatch):
    monkeypatch.setattr(application, "AUTH_MODE", "headers")
    monkeypatch.setattr(application, "PRODUCTION_ENVIRONMENT", False)
    monkeypatch.setattr(application, "MORROW_ENVIRONMENT", "staging")
    assert "MORROW_ENVIRONMENT=staging is not a local environment" in _warnings(application)
    monkeypatch.setattr(application, "MORROW_ENVIRONMENT", "local")
    assert "is not a local environment" not in _warnings(application)
    monkeypatch.setattr(application, "MORROW_ENVIRONMENT", "staging")
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    assert "is not a local environment" not in _warnings(application)


def test_the_server_says_when_tokens_are_not_tied_to_an_issuer_and_an_audience(application, monkeypatch):
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    text = "MORROW_AUTH_JWT_ISSUER and MORROW_AUTH_JWT_AUDIENCE are not both set"
    for issuer, audience in (("", ""), ("morrow", ""), ("", "morrow")):
        monkeypatch.setattr(application, "AUTH_JWT_ISSUER", issuer)
        monkeypatch.setattr(application, "AUTH_JWT_AUDIENCE", audience)
        assert text in _warnings(application), (issuer, audience)
    monkeypatch.setattr(application, "AUTH_JWT_ISSUER", "morrow")
    monkeypatch.setattr(application, "AUTH_JWT_AUDIENCE", "morrow")
    assert text not in _warnings(application)
    monkeypatch.setattr(application, "AUTH_MODE", "headers")
    monkeypatch.setattr(application, "AUTH_JWT_ISSUER", "")
    assert text not in _warnings(application)


def test_the_server_asks_for_a_decision_about_tokens_without_an_organization(application, monkeypatch):
    text = "MORROW_AUTH_REQUIRE_ORG_CLAIM is not set"
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    monkeypatch.setattr(application, "_AUTH_REQUIRE_ORG_CLAIM_RAW", "")
    # Tokens come from somewhere else: an identity provider's keys, or no built-in sign-in.
    monkeypatch.setattr(application, "AUTH_JWT_JWKS_URL", "https://login.example.test/keys")
    assert text in _warnings(application)
    monkeypatch.setattr(application, "AUTH_JWT_JWKS_URL", "")
    monkeypatch.setattr(application, "AUTH_ISSUER_ACTIVE", False)
    assert text in _warnings(application)
    # Either answer is an answer.
    for answer in ("0", "1"):
        monkeypatch.setattr(application, "_AUTH_REQUIRE_ORG_CLAIM_RAW", answer)
        assert text not in _warnings(application)
    # The built-in sign-in always writes the organization, so nobody is asked.
    monkeypatch.setattr(application, "_AUTH_REQUIRE_ORG_CLAIM_RAW", "")
    monkeypatch.setattr(application, "AUTH_ISSUER_ACTIVE", True)
    assert text not in _warnings(application)


def test_the_settings_the_examples_recommend_are_in_the_examples():
    for name in (".env.prod.example", "backend/.env.production.example"):
        text = (REPO / name).read_text(encoding="utf-8")
        assert re.search(r"^MORROW_AUTH_REQUIRE_ORG_CLAIM=1\s*$", text, re.M), name
    internal = (REPO / "deploy" / "internal" / "morrow.env.example").read_text(encoding="utf-8")
    assert re.search(r"^MORROW_AUTH_JWT_ISSUER=morrow\s*$", internal, re.M)
    assert re.search(r"^MORROW_AUTH_JWT_AUDIENCE=morrow\s*$", internal, re.M)
    compose = (REPO / "docker-compose.prod.yml").read_text(encoding="utf-8")
    for name in ("MORROW_AUTH_REQUIRE_ORG_CLAIM", "MORROW_CLIENT_IP_HEADER", "MORROW_TRUSTED_PROXY_HOPS"):
        assert name in compose, f"{name} set in .env never reaches the container"


# ── 3. The client address behind a proxy ──────────────────────────────────────────────────────

PEER = "10.0.0.5"          # the proxy, as the server sees it
CLIENT = "203.0.113.50"    # the real client, as the proxy saw it
FORGED = "192.0.2.99"      # what the client would like to be taken for


def test_without_a_proxy_no_header_is_read():
    from services import client_address

    headers = Headers({"cf-connecting-ip": FORGED, "x-real-ip": FORGED, "x-forwarded-for": FORGED})
    assert client_address.resolve(headers, PEER, trust=False) == PEER
    assert client_address.resolve(headers, PEER, trust=False, header="x-real-ip", hops=1) == PEER
    assert client_address.resolve(headers, "", trust=False) == "unknown"


def test_a_named_header_is_the_only_one_read():
    from services import client_address

    def resolve(raw):
        return client_address.resolve(Headers(raw=raw), PEER, trust=True, header="x-real-ip")

    # The proxy overwrites its own header; the others arrive as the client sent them.
    assert resolve([(b"cf-connecting-ip", FORGED.encode()), (b"x-forwarded-for", FORGED.encode()),
                    (b"x-real-ip", CLIENT.encode())]) == CLIENT
    # The header is missing, repeated, or not an address: the proxy's own address, never a guess.
    assert resolve([(b"cf-connecting-ip", FORGED.encode()), (b"x-forwarded-for", FORGED.encode())]) == PEER
    assert resolve([(b"x-real-ip", FORGED.encode()), (b"x-real-ip", CLIENT.encode())]) == PEER
    assert resolve([(b"x-real-ip", b"<script>")]) == PEER
    assert resolve([(b"x-real-ip", b"203.0.113.50, 192.0.2.99")]) == PEER
    assert resolve([(b"x-real-ip", b"[2001:db8::1]:443")]) == "2001:db8::1"
    assert resolve([(b"x-real-ip", b"203.0.113.50:5123")]) == CLIENT


def test_counting_proxies_reads_from_the_right_of_the_forwarded_chain():
    from services import client_address

    def resolve(hops, *lines):
        raw = [(b"x-forwarded-for", line.encode()) for line in lines]
        raw.append((b"x-real-ip", FORGED.encode()))
        return client_address.resolve(Headers(raw=raw), PEER, trust=True, hops=hops)

    # One proxy: it appended the address it saw. Whatever the client wrote sits to the left of it.
    assert resolve(1, f"{FORGED}, {CLIENT}") == CLIENT
    assert resolve(1, FORGED, CLIENT) == CLIENT          # the same chain over two header lines
    # Two proxies: the outer one's entry is second from the right.
    assert resolve(2, f"{FORGED}, {CLIENT}, 10.0.0.9") == CLIENT
    # Fewer entries than proxies, or an entry that is not an address: the peer.
    assert resolve(2, CLIENT) == PEER
    assert resolve(1, "unknown") == PEER
    assert resolve(1) == PEER


def test_the_settings_are_read_strictly():
    from services import client_address

    assert client_address.header_name(" X-Real-IP ") == "x-real-ip"
    for bad in ("", "x real ip", "x-real-ip: 1", "x" * 65, None):
        assert client_address.header_name(bad) == ""
    assert [client_address.hop_count(v) for v in ("1", " 2 ", "16", "0", "-1", "17", "two", "", None)] == [
        1, 2, 16, 0, 0, 0, 0, 0, 0]


def test_the_older_order_still_applies_until_one_is_chosen_and_the_server_says_so(application, monkeypatch):
    from services import client_address

    headers = Headers({"x-real-ip": CLIENT, "x-forwarded-for": f"{FORGED}, 10.0.0.9"})
    # An installation that upgrades and changes nothing keeps the addresses it had.
    assert client_address.resolve(headers, PEER, trust=True) == CLIENT
    assert client_address.resolve(Headers({"x-forwarded-for": f"{CLIENT}, 10.0.0.9"}), PEER, trust=True) == CLIENT
    assert "MORROW_CLIENT_IP_HEADER" in client_address.warning(True, "", 0)
    assert client_address.warning(True, "x-real-ip", 0) == ""
    assert client_address.warning(True, "", 1) == ""
    assert client_address.warning(False, "", 0) == ""

    monkeypatch.setattr(application, "_TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(application, "_CLIENT_IP_HEADER", "")
    monkeypatch.setattr(application, "_TRUSTED_PROXY_HOPS", 0)
    assert "without MORROW_CLIENT_IP_HEADER or MORROW_TRUSTED_PROXY_HOPS" in _warnings(application)
    monkeypatch.setattr(application, "_CLIENT_IP_HEADER", "x-real-ip")
    assert "without MORROW_CLIENT_IP_HEADER" not in _warnings(application)


def test_every_limit_and_journal_row_uses_the_named_header(application, monkeypatch):
    forged = [(b"cf-connecting-ip", FORGED.encode()), (b"x-forwarded-for", FORGED.encode()),
              (b"x-real-ip", CLIENT.encode())]
    monkeypatch.setattr(application, "_TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(application, "_CLIENT_IP_HEADER", "x-real-ip")
    monkeypatch.setattr(application, "_TRUSTED_PROXY_HOPS", 0)
    assert application._client_ip_for_monitoring(_request(raw=forged, peer=PEER)) == CLIENT
    # The signed-out request limit is counted against the same address.
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    assert application._rate_limit_bucket(_request(raw=forged, peer=PEER)) == (f"ip:{CLIENT}", "")
    monkeypatch.setattr(application, "_CLIENT_IP_HEADER", "")
    monkeypatch.setattr(application, "_TRUSTED_PROXY_HOPS", 1)
    chain = [(b"x-forwarded-for", f"{FORGED}, {CLIENT}".encode()), (b"cf-connecting-ip", FORGED.encode())]
    assert application._client_ip_for_monitoring(_request(raw=chain, peer=PEER)) == CLIENT
    monkeypatch.setattr(application, "_TRUST_PROXY_HEADERS", False)
    assert application._client_ip_for_monitoring(_request(raw=chain, peer=PEER)) == PEER


def test_the_bundle_that_ships_its_own_proxy_names_the_header_that_proxy_sets():
    internal = REPO / "deploy" / "internal"
    assert re.search(r"header_up\s+X-Real-IP\s+\{remote_host\}", (internal / "Caddyfile").read_text(encoding="utf-8"))
    assert re.search(r"^MORROW_CLIENT_IP_HEADER=x-real-ip\s*$",
                     (internal / "morrow.env.example").read_text(encoding="utf-8"), re.M)


# ── 4. The smaller items ──────────────────────────────────────────────────────────────────────

def _staging(application, monkeypatch, signup):
    monkeypatch.setattr(application, "PRODUCTION_ENVIRONMENT", False)
    monkeypatch.setattr(application, "MORROW_ENVIRONMENT", "staging")
    monkeypatch.setenv("MORROW_PASSKEY_SIGNUP", "1" if signup else "0")
    monkeypatch.delenv("MORROW_HEALTH_DEEP", raising=False)


def test_health_tells_a_stranger_that_the_server_is_up_and_nothing_else(jwt_client, no_network, monkeypatch):
    application, client = jwt_client
    assert application._security_warnings(), "this test needs a configuration with something to report"
    _staging(application, monkeypatch, signup=False)
    for headers in ({}, _bearer("admin")):       # /health reads no credential, so nobody is an admin there
        for path in ("/health", "/health?deep=1", "/health?deep=true"):
            response = client.get(path, headers=headers)
            assert response.status_code == 200
            assert response.json() == {"status": "ok", "checks": {"api": "ok"}}, path

    # A local environment that asks for a sign-in keeps them for whoever signs in as well.
    monkeypatch.setattr(application, "MORROW_ENVIRONMENT", "local")
    assert client.get("/health").json() == {"status": "ok", "checks": {"api": "ok"}}
    assert client.get("/health/deep", headers=_bearer("admin")).json()["checks"]["security_warnings"]
    assert "security_warnings" not in client.get("/health/deep", headers=_bearer("viewer")).json()["checks"]
    # The quick start (a fresh clone: identity headers, a local environment) still says what is missing.
    monkeypatch.setattr(application, "AUTH_MODE", "headers")
    assert client.get("/health").json()["checks"]["security_warnings"]
    assert client.get("/health/deep").json()["checks"]["security_warnings"]


def test_deep_health_needs_a_role_and_the_configuration_is_for_an_administrator(jwt_client, no_network, monkeypatch):
    application, client = jwt_client
    _staging(application, monkeypatch, signup=False)
    assert client.get("/health/deep").status_code == 401

    admin = client.get("/health/deep", headers=_bearer("admin"))
    assert admin.status_code in (200, 503) and admin.json()["checks"]["security_warnings"]
    for role in ("viewer", "operator"):
        seen = client.get("/health/deep", headers=_bearer(role))
        assert seen.status_code in (200, 503)
        assert "security_warnings" not in seen.json()["checks"] and "postgres" in seen.json()["checks"]

    # Where anyone can sign up, anyone is the administrator of an organization of their own.
    _staging(application, monkeypatch, signup=True)
    assert "security_warnings" not in client.get("/health/deep", headers=_bearer("admin")).json()["checks"]

    _disabled_everywhere(application, monkeypatch)
    assert client.get("/health/deep", headers=_bearer("admin")).status_code == 403
    assert client.get("/health/full", headers=_bearer("admin")).status_code == 403


def test_a_dependency_that_is_down_is_named_and_its_error_is_kept_for_an_administrator(application, monkeypatch):
    def refuse(*args, **kwargs):
        raise RuntimeError("could not reach cache-7.internal.example.test:6379")

    monkeypatch.setenv("REDIS_URL", "redis://cache-7.internal.example.test:6379/0")
    monkeypatch.delenv("CELERY_BROKER_URL", raising=False)
    monkeypatch.setattr(application.redis.Redis, "from_url", refuse)
    monkeypatch.setitem(sys.modules, "tasks", None)

    plain = application._health_report(True, False)
    assert plain.status_code == 503
    checks = json.loads(plain.body)["checks"]
    assert checks["redis"] == "error" and "internal.example.test" not in plain.body.decode()
    assert "security_warnings" not in checks

    detailed = json.loads(application._health_report(True, True).body)["checks"]
    assert detailed["redis"].startswith("error: ") and "cache-7.internal.example.test" in detailed["redis"]


def test_full_health_keeps_the_servers_own_details_for_an_administrator(jwt_client, no_network, monkeypatch):
    application, client = jwt_client
    _staging(application, monkeypatch, signup=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "batch-c-not-a-key")

    def details(role):
        response = client.get("/health/full", headers=_bearer(role))
        assert response.status_code == 200, response.text[:200]
        return {c["name"]: c.get("detail", "") for c in response.json()["checks"]}

    assert details("viewer")["database"] == "" and details("viewer")["ai_api_key"] == ""
    assert "scan rows" in details("admin")["database"] and "ANTHROPIC_API_KEY" in details("admin")["ai_api_key"]
    _staging(application, monkeypatch, signup=True)
    assert details("admin")["database"] == ""


def test_the_settings_page_lists_what_is_wrong_with_the_server_for_an_administrator_only(jwt_client, no_network, monkeypatch):
    application, client = jwt_client
    _staging(application, monkeypatch, signup=False)
    org = str(uuid.uuid4())
    assert client.get("/integrations/settings", headers=_bearer("admin", org)).json().get("security_warnings")
    for role in ("viewer", "operator"):
        seen = client.get("/integrations/settings", headers=_bearer(role, org))
        assert seen.status_code == 200 and seen.json()["security_warnings"] == []
        assert "cert_expiring_soon_days" in seen.json()
    _disabled_everywhere(application, monkeypatch)
    assert client.get("/integrations/settings", headers=_bearer("admin", org)).status_code == 403


def test_the_address_inside_a_signed_document_is_never_one_the_caller_chose(monkeypatch):
    from services import public_config

    request = types.SimpleNamespace(base_url="https://chosen-by-the-caller.example.test/")
    monkeypatch.delenv("MORROW_PUBLIC_BASE_URL", raising=False)
    for unpinned in (None, "", "*", "morrow.example.test, *"):
        if unpinned is None:
            monkeypatch.delenv("MORROW_ALLOWED_HOSTS", raising=False)
        else:
            monkeypatch.setenv("MORROW_ALLOWED_HOSTS", unpinned)
        assert public_config.signed_origin(request) == "", unpinned
    # The host was checked against the operator's list before any route ran.
    monkeypatch.setenv("MORROW_ALLOWED_HOSTS", "morrow.example.test,chosen-by-the-caller.example.test")
    assert public_config.signed_origin(request) == "https://chosen-by-the-caller.example.test"
    assert public_config.signed_origin(None) == ""
    # The configured address wins over anything on the request.
    monkeypatch.setenv("MORROW_PUBLIC_BASE_URL", "https://morrow.example.test/")
    assert public_config.signed_origin(request) == "https://morrow.example.test"
    assert public_config.signed_origin(None) == "https://morrow.example.test"


@pytest.mark.parametrize("router", ["make_safe.py", "migration_proof.py"])
def test_the_routes_that_sign_a_proof_take_its_address_from_that_one_place(router):
    source = (BACKEND / "routers" / router).read_text(encoding="utf-8-sig")
    assert "signed_origin(request)" in source
    assert "request.base_url" not in source and "request.url" not in source


VAULT_KEY = "batch-c-vault-key-for-tests-only-" + "v" * 24
SP_NAME = "https://morrow.example.test/saml/metadata"


def _saml_token(monkeypatch, **claims):
    """A token as SAML sign-in issues it: signed with the vault key, naming the service provider."""
    monkeypatch.setenv("MORROW_VAULT_MASTER_KEY", VAULT_KEY)
    body = {"sub": "person@example.test", "role": "viewer", "org_id": "org-" + uuid.uuid4().hex,
            "exp": int(time.time()) + 600, "iss": SP_NAME, **claims}
    return "Bearer " + pyjwt.encode(body, VAULT_KEY, algorithm="HS256")


def test_the_vault_key_signs_a_token_only_where_saml_sign_in_is_on(application, monkeypatch):
    import saml_auth

    verify = application._verified_jwt_payload_from_auth_header
    monkeypatch.setattr(saml_auth, "SP_ENTITY_ID", SP_NAME)
    monkeypatch.setattr(saml_auth, "SAML_ENABLED", False)
    claims, error = verify(_saml_token(monkeypatch, role="admin"))
    assert claims == {} and "signature verification failed" in error

    monkeypatch.setattr(saml_auth, "SAML_ENABLED", True)
    claims, error = verify(_saml_token(monkeypatch, role="admin"))
    assert error == "" and claims["role"] == "admin"
    # What SAML sign-in itself issues is accepted.
    issued = saml_auth._issue_jwt("person@example.test", "viewer", "org-" + uuid.uuid4().hex)
    assert verify("Bearer " + issued)[1] == ""
    # It has to say it came from this service provider.
    for issuer in ("", "morrow", SP_NAME + "/other"):
        claims, error = verify(_saml_token(monkeypatch, iss=issuer))
        assert claims == {} and "signature verification failed" in error, issuer
    # A name for this service provider that is empty matches nothing.
    monkeypatch.setattr(saml_auth, "SP_ENTITY_ID", "")
    assert verify(_saml_token(monkeypatch, iss=""))[0] == {}


def test_setting_an_issuer_and_an_audience_leaves_saml_sign_in_working(application, monkeypatch):
    import saml_auth

    verify = application._verified_jwt_payload_from_auth_header
    monkeypatch.setattr(saml_auth, "SP_ENTITY_ID", SP_NAME)
    monkeypatch.setattr(saml_auth, "SAML_ENABLED", True)
    monkeypatch.setattr(application, "AUTH_JWT_ISSUER", "morrow")
    monkeypatch.setattr(application, "AUTH_JWT_AUDIENCE", "morrow")
    assert verify(_saml_token(monkeypatch))[1] == ""
    # The ordinary secret gets no such pass: its tokens carry the configured issuer and audience.
    stranger = _signed(application, {"sub": "x", "role": "admin", "org_id": "o", "iss": SP_NAME})["Authorization"]
    assert verify(stranger) == ({}, "jwt issuer does not match")
    wrong_audience = _signed(application, {"sub": "x", "role": "admin", "org_id": "o", "iss": "morrow",
                                           "aud": "another-service"})["Authorization"]
    assert verify(wrong_audience) == ({}, "jwt audience does not match")


def test_the_built_in_sign_in_writes_the_issuer_and_audience_the_hosted_service_checks(application, monkeypatch):
    from services import auth_issuer

    hosted = (REPO / "render.yaml").read_text(encoding="utf-8")
    for name in ("MORROW_AUTH_JWT_ISSUER", "MORROW_AUTH_JWT_AUDIENCE"):
        found = re.search(r"- key: %s\r?\n\s+value: (\S+)" % name, hosted)
        assert found and found.group(1) == "morrow", name
    # What the issuer writes when those variables are unset is the same two values.
    monkeypatch.setattr(auth_issuer, "_ISSUER", "morrow")
    monkeypatch.setattr(auth_issuer, "_AUDIENCE", "morrow")
    monkeypatch.setattr(application, "AUTH_JWT_ISSUER", "morrow")
    monkeypatch.setattr(application, "AUTH_JWT_AUDIENCE", "morrow")
    claims, error = application._verified_jwt_payload_from_auth_header(_bearer("viewer")["Authorization"])
    assert error == "" and claims["iss"] == "morrow" and claims["aud"] == "morrow"


def test_signing_out_ends_the_access_token_too(jwt_client, no_network, monkeypatch):
    from services import auth_issuer

    application, client = jwt_client
    monkeypatch.setattr(application, "AUTH_ISSUER_ENABLED", True)
    with application._db() as db:
        auth_issuer.init_tables(db)
        user = auth_issuer.create_user(db, _uid("out") + "@example.test", "Batch-c-tests-only-197!",
                                       role="viewer", org_id=str(uuid.uuid4()))
        this_browser = auth_issuer.start_session(db, user)
        other_device = auth_issuer.start_session(db, user)
    held = {"Authorization": "Bearer " + this_browser["access_token"]}
    assert client.get("/auth/context", headers=held).json()["authenticated"] is True

    out = client.post("/auth/logout", json={"refresh_token": this_browser["refresh_token"]})
    assert out.status_code == 200, out.text[:200]
    assert out.json()["refresh_token_revoked"] is True and out.json()["access_tokens_revoked"] is True

    # The token that was in the browser (or a copy of it) is refused from now on.
    assert client.get("/auth/context", headers=held).status_code == 401
    assert client.get("/assets", headers=held).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": this_browser["refresh_token"]}).status_code == 401

    # The other device was not signed out: it fetches a new access token and carries on.
    time.sleep(0.05)
    again = client.post("/auth/refresh", json={"refresh_token": other_device["refresh_token"]})
    assert again.status_code == 200, again.text[:200]
    fresh = {"Authorization": "Bearer " + again.json()["access_token"]}
    assert client.get("/auth/context", headers=fresh).json()["authenticated"] is True

    # A refresh token nobody holds signs nobody out.
    nobody = client.post("/auth/logout", json={"refresh_token": "x" * 40})
    assert nobody.json()["refresh_token_revoked"] is False and nobody.json()["access_tokens_revoked"] is False
    assert client.get("/auth/context", headers=fresh).json()["authenticated"] is True
    assert not no_network


def _states_permissions(text):
    """A workflow says what its token may do: once for all its jobs, or in every job."""
    if re.search(r"^permissions:", text, re.M):
        return True
    jobs = text.split("\njobs:", 1)[1] if "\njobs:" in text else ""
    blocks = re.split(r"^  (?=[A-Za-z0-9_-]+:[ \t]*$)", jobs, flags=re.M)[1:]
    return bool(blocks) and all(re.search(r"^    permissions:", block, re.M) for block in blocks)


def test_every_workflow_states_what_its_token_may_do():
    workflows = sorted((REPO / ".github" / "workflows").glob("*.yml"))
    assert len(workflows) >= 10
    missing = [w.name for w in workflows if not _states_permissions(w.read_text(encoding="utf-8"))]
    assert not missing, f"no permissions block (the token then gets the repository default): {missing}"
    assert not _states_permissions("on: push\njobs:\n  one:\n    permissions: {}\n  two:\n    runs-on: x\n")
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert re.search(r"^permissions:\r?\n  contents: read\r?\n", ci, re.M)


def test_the_local_compose_file_names_the_hosts_the_server_answers_to():
    compose = (REPO / "docker-compose.yml").read_text(encoding="utf-8")
    found = re.search(r'^\s+MORROW_ALLOWED_HOSTS:\s*"([^"]+)"', compose, re.M)
    assert found, "docker-compose.yml no longer sets MORROW_ALLOWED_HOSTS"
    hosts = [h.strip() for h in found.group(1).split(",")]
    assert "*" not in hosts and not [h for h in hosts if h.startswith(("*", "."))]
    # The browser's two names for this machine, and the name the seed service calls the server by.
    assert {"localhost", "127.0.0.1", "app"} <= set(hosts)


class _Assertion:
    """What the SAML toolkit hands back for a response it accepted."""

    def __init__(self, assertion_id, person="person@example.test"):
        self.assertion_id, self.person = assertion_id, person

    def process_response(self):
        return None

    def get_errors(self):
        return []

    def get_last_error_reason(self):
        return ""

    def is_authenticated(self):
        return True

    def get_last_assertion_id(self):
        return self.assertion_id

    def get_last_message_id(self):
        return ""

    def get_last_assertion_not_on_or_after(self):
        return int(time.time()) + 300

    def get_nameid(self):
        return self.person

    def get_attributes(self):
        return {}


def test_a_saml_assertion_is_recorded_once():
    import saml_auth

    first = "_" + uuid.uuid4().hex
    assert saml_auth._assertion_is_new(first, int(time.time()) + 300) is True
    assert saml_auth._assertion_is_new(first, int(time.time()) + 300) is False
    assert saml_auth._assertion_is_new("_" + uuid.uuid4().hex) is True      # no validity window given
    # Nothing to tell two responses apart by: refused, not waved through.
    assert saml_auth._assertion_is_new("") is False
    assert saml_auth._assertion_is_new(None) is False


def test_a_migration_run_creates_the_table_of_used_assertions(application):
    """Where the runtime role may not create tables, the migration role has to know about this one."""
    import db_postgres

    assert "saml_assertions_seen" in [name for name, _hook in db_postgres._DEFERRED_SCHEMA_HOOKS]


def test_a_saml_response_presented_a_second_time_signs_nobody_in(monkeypatch):
    import saml_auth

    monkeypatch.setenv("MORROW_VAULT_MASTER_KEY", VAULT_KEY)
    monkeypatch.setattr(saml_auth, "SAML_ENABLED", True)
    monkeypatch.setattr(saml_auth, "SP_ENTITY_ID", SP_NAME)
    monkeypatch.setattr(saml_auth, "_prepare_request", lambda request: {})
    response = _Assertion("_" + uuid.uuid4().hex)
    monkeypatch.setattr(saml_auth, "_auth_with_metadata", lambda data: response)

    ok, result = saml_auth.process_saml_acs(object(), b"SAMLResponse=x")
    assert ok is True and result["jwt"] and result["actor_id"] == "person@example.test", result
    ok, result = saml_auth.process_saml_acs(object(), b"SAMLResponse=x")
    assert ok is False and result == {"error": "SAML assertion was already used"}

    # The next sign-in carries a new assertion and works.
    response.assertion_id = "_" + uuid.uuid4().hex
    assert saml_auth.process_saml_acs(object(), b"SAMLResponse=x")[0] is True
    # A response with no assertion id at all is refused.
    response.assertion_id = ""
    assert saml_auth.process_saml_acs(object(), b"SAMLResponse=x")[0] is False
