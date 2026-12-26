"""Security pass, batch B: who may change what.

This file walks the whole route table as a viewer and expects a refusal on every route that changes
something, except the ones listed here with the reason a viewer may call them. A new route that
changes state fails this file until it either refuses a viewer or is added to that list on purpose.

No test here opens a connection to another machine: name lookups and connections are replaced, and a
fixture fails the test if anything tries to leave the loopback interface. Every test builds its own
identifiers, so the file can share one database with the rest of the suite.
"""

import os
import re
import socket
import uuid

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import pytest
from fastapi.testclient import TestClient

try:  # FastAPI 0.14x keeps included routers behind one wrapper; this walks into them.
    from fastapi.routing import iter_route_contexts as _iter_route_contexts
except ImportError:  # pragma: no cover - older FastAPI copies routes into app.routes directly
    _iter_route_contexts = None


def _uid(prefix="secb"):
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


_LOOPBACK_NAMES = {"localhost", "testserver", "127.0.0.1", "::1"}


def _is_loopback(host):
    text = str(host or "").strip().lower()
    # This machine's own name is asked for once, to learn which addresses are the server's own.
    return text in _LOOPBACK_NAMES or text.startswith("127.") or text == socket.gethostname().lower()


@pytest.fixture
def no_network(monkeypatch):
    """Nothing in a test leaves this machine. Each attempt is refused and recorded.

    The loopback interface stays open: the database and the cache the suite runs against live there,
    and so do the event loop's own socket pairs.
    """
    attempts = []
    real_getaddrinfo = socket.getaddrinfo
    real_connect = socket.socket.connect

    def getaddrinfo(host, *args, **kwargs):
        if _is_loopback(host):
            return real_getaddrinfo(host, *args, **kwargs)
        attempts.append(("lookup", str(host)))
        raise socket.gaierror("name lookups are off in this test")

    def connect(self, address):
        if not isinstance(address, tuple) or _is_loopback(address[0]):
            return real_connect(self, address)
        attempts.append(("connect", address[0], address[1]))
        raise OSError("connections are off in this test")

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", connect)
    return attempts


@pytest.fixture
def application(monkeypatch):
    import app as module

    monkeypatch.setattr(module.limiter, "enabled", False)
    monkeypatch.setattr(module, "RATE_LIMIT_MAX_REQUESTS", 10_000_000)
    # The tokens these tests sign are plain HS256, whatever issuer or audience the environment the
    # suite runs in is set up to expect.
    monkeypatch.setattr(module, "AUTH_JWT_ALGORITHMS", ["HS256"])
    monkeypatch.setattr(module, "AUTH_JWT_ISSUER", "")
    monkeypatch.setattr(module, "AUTH_JWT_AUDIENCE", "")
    monkeypatch.setattr(module, "AUTH_ORG_ID_CLAIM", "")
    monkeypatch.setattr(module, "AUTH_USER_ID_CLAIM", "sub")
    monkeypatch.setattr(module, "AUTH_ROLE_CLAIM", "role")
    monkeypatch.setattr(module, "DEFAULT_USER_ROLE", "viewer")
    return module


@pytest.fixture
def jwt_client(application, monkeypatch):
    """The hosted configuration: tokens are the identity and a sign-in is required."""
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    monkeypatch.setattr(application, "AUTH_REQUIRED", True)
    # An operator key exists, so a platform route answers "not you" and not "not configured".
    monkeypatch.setattr(application, "_PLATFORM_ADMIN_KEY", "secb-" + uuid.uuid4().hex + uuid.uuid4().hex)
    with TestClient(application.app, raise_server_exceptions=False) as client:
        yield application, client


def _bearer(role, org=None, user=None):
    """A sign-in token as the built-in issuer mints it, for a member with ``role``."""
    from services import auth_issuer

    uid = user or _uid("user")
    token = auth_issuer.issue_access_token({"id": uid, "email": f"{uid}@example.test", "role": role,
                                            "org_id": org or str(uuid.uuid4()), "full_name": ""})
    return {"Authorization": f"Bearer {token}"}


# ── 1. A viewer changes nothing ───────────────────────────────────────────────────────────────

WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")

#: Platform-operator routes. They take the operator key (or an operator session), never a customer
#: token, so a customer of any role is turned away: 401 when no operator credential came with the
#: request, 403 when one did and it was not enough.
OPERATOR_PREFIXES = ("/platform/",)

#: The state-changing routes a viewer may call, each with the reason. Keys are (method, route as
#: registered, without the /v1 alias). Nothing else that changes state may answer a viewer with
#: anything but 403.
VIEWER_MAY = {
    # -- The caller's own account. Each acts only on the account the token belongs to, and checks
    #    that token itself (a recent sign-in where it matters).
    ("PATCH", "/auth/passkeys/{credential_id}"): "rename one of your own passkeys",
    ("DELETE", "/auth/passkeys/{credential_id}"): "remove one of your own passkeys",
    ("DELETE", "/auth/soqlab/link"): "unlink your own SOQLAB sign-in",
    ("POST", "/auth/recovery-codes"): "make your own recovery codes",
    ("PUT", "/auth/email-recovery"): "switch emailed recovery for your own account",
    ("POST", "/auth/switch-organization"): "move your session to another organization you belong to",
    ("POST", "/auth/change-password"): "change your own password",
    ("POST", "/admin/accept-invite"): "accept an invitation addressed to you",
    ("POST", "/support-session/end"): "end the support session this request is part of",
    ("POST", "/push/subscribe"): "register your own browser for notifications",
    ("DELETE", "/integrations/github"): "disconnect your own GitHub sign-in",
    # -- Watching domains is per account: any signed-in person keeps their own watch list, the
    #    places it notifies and its feed (services/watch.py).
    ("PUT", "/instrument/watch/{domain}"): "your own watch list",
    ("DELETE", "/instrument/watch/{domain}"): "your own watch list",
    ("POST", "/instrument/watch-push"): "your own browser, for your watch list",
    ("DELETE", "/instrument/watch-push"): "your own browser, for your watch list",
    ("POST", "/instrument/watch-channels"): "where your own watch list notifies",
    ("DELETE", "/instrument/watch-channels/{channel_id}"): "where your own watch list notifies",
    ("POST", "/instrument/watch-test"): "a test message to your own watch destinations",
    ("POST", "/instrument/watch-feed"): "the private feed of your own watch list",
    ("DELETE", "/instrument/watch-feed"): "the private feed of your own watch list",
    # -- Asking, not changing. A request or a remark that someone with more access acts on.
    ("POST", "/feedback"): "send product feedback",
    ("POST", "/dev/requests"): "ask for a fix; an operator or admin decides (PUT .../status)",
    # -- The assistant. Read-only for every role: it can call one read tool and no other.
    ("POST", "/assistant/chat"): "read-only assistant",
    ("POST", "/agent/chat"): "read-only assistant",
    ("POST", "/agent/chat/stream"): "read-only assistant",
    # -- A decoy being tripped is reported by whoever sees it; the token in the body is what counts.
    ("POST", "/hndl-canaries/hit"): "report a decoy token being used",
    ("POST", "/auth/token/{beacon_token}"): "the decoy credential endpoint itself, anonymous by design",
    # -- Questions that carry their input in a body. Each computes an answer from what was sent and
    #    what the viewer may already read, stores nothing and changes nothing.
    ("POST", "/blast-radius/simulate"): "computes from stored scans",
    ("POST", "/quantum-sim/detonate"): "computes from stored scans",
    ("POST", "/contagion/simulate"): "computes from stored scans",
    ("POST", "/autonomous-mesh/contagion/multi-hop"): "computes from the graph in the body",
    ("POST", "/q-intel/dynamic-countdown"): "computes from the body",
    ("POST", "/hardware/hsm-virtualization"): "computes from the body",
    ("POST", "/insurance/proof-of-agility/verify"): "checks a signature",
    ("POST", "/attribution/analyze"): "looks one public address up",
    ("POST", "/actuarial/individual"): "computes from stored assets",
    ("POST", "/regulatory/gap-analysis"): "computes from the body",
    ("POST", "/vendor-scorecard/compare"): "reads the vendor catalogue",
    ("POST", "/security-intents/evaluate"): "evaluates; saving the result needs an operator (tested below)",
    ("POST", "/security-truth/validate"): "evaluates",
    ("POST", "/vendor-attestations/score"): "computes from the body",
    ("POST", "/vendor-private-proofs/verify"): "checks a proof",
    ("POST", "/enforcement/evaluate"): "evaluates stored policy",
    ("POST", "/github-pr-review/preview"): "reads a pull request with the caller's own token",
    ("POST", "/red-team/qday-event"): "computes from stored scans",
    ("POST", "/crypto-mesh/middleware-plan"): "generates a plan document",
    ("POST", "/fips-pq/classify"): "classifies an algorithm name",
    ("POST", "/roi-calculator"): "computes from the body",
    ("POST", "/airlock/agent-package"): "generates a package document",
    ("POST", "/airlock/evidence"): "generates a document, stores nothing",
    ("POST", "/airlock/change-simulator"): "simulates, applies nothing",
    ("POST", "/airlock/remediation-pr-factory"): "generates a bundle, pushes nothing",
    ("POST", "/privacy-cbom/fingerprint"): "computes from the body",
    ("POST", "/remediation/proof-package"): "generates a document",
    ("POST", "/firmware/proof"): "generates a document",
    ("POST", "/crypto-kill-switch/policy"): "generates policy files, applies nothing",
    ("POST", "/runtime-handshake/proof"): "generates a document",
    ("POST", "/vendor-trust/passport"): "generates a document",
    ("POST", "/sovereign-copilot/redact"): "redacts the text in the body",
    ("POST", "/pq-codegen/generate"): "generates configuration text",
    ("POST", "/dep-scan"): "scans the file text in the body",
    ("POST", "/integrations/rules/test"): "dry run of the routing rules against a stored scan",
    ("POST", "/ai-control/preview"): "shows what would be sent, sends nothing",
}

#: Bodies for the routes whose generated body (below) does not get past validation. The request has
#: to reach the handler for its answer to mean anything.
SAMPLE_BODIES = {
    ("POST", "/q-intel/ingest"): {"json": {"date": "2030-01-01", "system": "x", "org": "x", "qubit_count": 1,
                                           "error_rate": 0.001, "logical_qubits_eq": 1, "headline": "x"}},
    ("POST", "/gateway/sites/{site_id}/journeys"): {"json": {"checks": [
        {"kind": kind, "result": "passed", "evidence": "checked by hand"}
        for kind in ("login", "forms", "uploads", "websocket")]}},
    ("POST", "/tickets/sync/secret"): {"json": {"provider": "jira"}},
    ("POST", "/tickets/sync/settings"): {"json": {"provider": "jira", "poll_enabled": False}},
    ("POST", "/code-hosts/change-requests"): {"json": {"repository": "a/b", "title": "x", "files": {"a.txt": "x"}}},
    ("PUT", "/instrument/pq-ready/{domain}"): {"json": {"listed": True}},
    ("POST", "/platform/customers"): {"json": {"organization_id": "secb-org", "name": "x", "reason": "test"}},
    ("PATCH", "/platform/customers/{organization_id}/members/{user_id}"): {"json": {"role": "viewer", "reason": "test"}},
    ("POST", "/platform/alert-channels"): {"json": {"kind": "email", "name": "x", "target": "a@example.test",
                                                    "reason": "test"}},
}


def _strip_v1(path):
    return re.sub(r"^/v1(?=/)", "", path) or "/"


def _contexts(application):
    routes = list(application.app.routes)
    return list(_iter_route_contexts(routes)) if _iter_route_contexts is not None else routes


def _write_routes(application):
    found = set()
    for ctx in _contexts(application):
        path = getattr(ctx, "path", None)
        methods = getattr(ctx, "methods", None) or set()
        if not isinstance(path, str) or getattr(ctx, "endpoint", None) is None:
            continue
        for method in WRITE_METHODS:
            if method in methods:
                found.add((method, path))
    return sorted(found)


class _Bodies:
    """A request that gets past validation for each route, made from the route's own schema."""

    def __init__(self, application):
        self.spec = application.app.openapi()
        self.schemas = (self.spec.get("components") or {}).get("schemas") or {}

    def _ref(self, schema):
        while isinstance(schema, dict) and "$ref" in schema:
            schema = self.schemas.get(schema["$ref"].rsplit("/", 1)[1]) or {}
        return schema if isinstance(schema, dict) else {}

    def value(self, schema, depth=0):
        schema = self._ref(schema)
        if depth > 8:
            return None
        if "const" in schema:
            return schema["const"]
        if schema.get("enum"):
            return schema["enum"][0]
        for key in ("anyOf", "oneOf"):
            if key in schema:
                options = [o for o in schema[key] if self._ref(o).get("type") != "null"]
                return self.value(options[0], depth + 1) if options else None
        if "allOf" in schema:
            merged = {}
            for part in schema["allOf"]:
                got = self.value(part, depth + 1)
                if not isinstance(got, dict):
                    return got
                merged.update(got)
            return merged
        kind = schema.get("type")
        if kind == "object" or "properties" in schema:
            props = schema.get("properties") or {}
            return {name: self.value(props.get(name) or {}, depth + 1) for name in schema.get("required") or []}
        if kind == "array":
            return [self.value(schema.get("items") or {}, depth + 1) for _ in range(int(schema.get("minItems") or 0))]
        if kind == "integer":
            return int(schema.get("minimum", schema.get("exclusiveMinimum", 0) + 1 if "exclusiveMinimum" in schema else 1))
        if kind == "number":
            return float(schema.get("minimum", 1))
        if kind == "boolean":
            return True
        if kind == "string":
            fmt = schema.get("format")
            fixed = {"date-time": "2030-01-01T00:00:00Z", "date": "2030-01-01", "email": "secb@example.test",
                     "uri": "https://example.test/x", "uuid": str(uuid.uuid4()), "binary": "x"}
            return fixed.get(fmt) or "x" * max(1, int(schema.get("minLength") or 1))
        return {}

    def request(self, method, path):
        """(url path, query, extra headers, keyword arguments for the client)."""
        key = (method, _strip_v1(path))
        operation = (self.spec.get("paths", {}).get(path) or {}).get(method.lower()) or {}
        filled, query, headers, send = path, {}, {}, {"json": {}}
        for param in operation.get("parameters") or []:
            sample = self.value(param.get("schema") or {})
            if param.get("in") == "path":
                filled = filled.replace("{" + param["name"] + "}", str(sample if sample not in (None, {}, []) else 1))
            elif param.get("in") == "query" and param.get("required"):
                query[param["name"]] = sample
            elif param.get("in") == "header" and param.get("required"):
                headers[param["name"]] = str(sample)
        content = (operation.get("requestBody") or {}).get("content") or {}
        if "application/json" in content:
            send = {"json": self.value(content["application/json"].get("schema") or {})}
        elif "multipart/form-data" in content:
            schema = self._ref(content["multipart/form-data"].get("schema") or {})
            files, data = {}, {}
            for name in schema.get("required") or []:
                prop = self._ref((schema.get("properties") or {}).get(name) or {})
                if prop.get("format") == "binary" or prop.get("contentMediaType"):
                    files[name] = ("x.txt", b"x", "text/plain")
                else:
                    data[name] = str(self.value(prop))
            send = {"files": files or None, "data": data or None}
        elif "application/x-www-form-urlencoded" in content:
            schema = self._ref(content["application/x-www-form-urlencoded"].get("schema") or {})
            send = {"data": {name: str(self.value((schema.get("properties") or {}).get(name) or {}))
                             for name in schema.get("required") or []}}
        if key in SAMPLE_BODIES:
            send = dict(SAMPLE_BODIES[key])
            query.update(send.pop("params", {}))
        filled = re.sub(r"\{([a-zA-Z_]+)(?::[^}]+)?\}", "1", filled)
        return filled, query, headers, send


def _public(application, path):
    return bool(application._auth_public_path(re.sub(r"\{[^}]+\}", "x", path)))


def test_a_viewer_is_refused_on_every_route_that_changes_something(jwt_client, no_network):
    application, client = jwt_client
    bodies = _Bodies(application)
    viewer = _bearer("viewer")
    routes = _write_routes(application)
    assert len(routes) > 400, "the route table was not read"

    wrong = []
    for method, path in routes:
        key = (method, _strip_v1(path))
        if key in VIEWER_MAY or _public(application, path):
            continue
        filled, query, headers, send = bodies.request(method, path)
        response = client.request(method, filled, headers={**viewer, **headers}, params=query, **send)
        allowed = (401, 403) if _strip_v1(path).startswith(OPERATOR_PREFIXES) else (403,)
        if response.status_code not in allowed:
            wrong.append(f"{response.status_code} {method} {path}  {response.text[:120]!r}")

    assert not wrong, (
        "A viewer got an answer other than 403 from a route that changes state. Give the route a role "
        "check that runs before anything else; or, if a viewer really may call it, add it to VIEWER_MAY "
        "with the reason; or, if the request never reached the handler (422), add a body to SAMPLE_BODIES:"
        "\n  " + "\n  ".join(wrong))
    assert not no_network, f"a refused request still tried to connect: {no_network[:5]}"


def test_the_list_of_routes_a_viewer_may_call_names_only_routes_that_exist(application):
    known = {(method, _strip_v1(path)) for method, path in _write_routes(application)}
    stale = sorted(key for key in VIEWER_MAY if key not in known)
    assert not stale, f"VIEWER_MAY lists routes that are no longer registered: {stale}"
    assert not sorted(key for key in SAMPLE_BODIES if key not in known)


#: What an operator runs day to day stops short of the organization's configuration: credentials,
#: where events are sent, schedules, settings. Each of these needs an admin.
ADMIN_ONLY = [
    ("POST", "/integrations/cloudflare/connect"),
    ("POST", "/integrations/cloudflare/rotate"),
    ("POST", "/integrations/webhooks"),
    ("POST", "/integrations/webhooks/{webhook_id}/rotate-secret"),
    ("POST", "/integrations/webhooks/{webhook_id}/test"),
    ("DELETE", "/integrations/webhooks/{webhook_id}"),
    ("PUT", "/integrations/settings"),
    ("POST", "/integrations/rules"),
    ("DELETE", "/integrations/rules/{rule_id}"),
    ("POST", "/push/webhooks"),
    ("DELETE", "/push/webhooks/{wh_id}"),
    ("POST", "/push/webhooks/{wh_id}/test"),
    ("POST", "/schedules"),
    ("PUT", "/schedules/{schedule_id}"),
    ("DELETE", "/schedules/{schedule_id}"),
    ("POST", "/webhooks"),
    ("DELETE", "/webhooks/{wh_id}"),
    ("POST", "/vault/credentials"),
    ("POST", "/vault/credentials/{cred_id}/rotate"),
    ("POST", "/integrations/slack/settings"),
    ("POST", "/tickets/config"),
    ("POST", "/notifications/config"),
    ("POST", "/code-hosts"),
    ("POST", "/cbom/ingest-tokens"),
]


@pytest.mark.parametrize("method,path", ADMIN_ONLY)
def test_an_operator_does_not_change_credentials_destinations_schedules_or_settings(jwt_client, no_network, method, path):
    application, client = jwt_client
    filled, query, headers, send = _Bodies(application).request(method, path)
    response = client.request(method, filled, headers={**_bearer("operator"), **headers}, params=query, **send)
    assert response.status_code == 403, (method, path, response.status_code, response.text[:200])
    assert not no_network


def test_an_operator_still_does_an_operators_work_and_a_viewer_still_reads(jwt_client, no_network):
    application, client = jwt_client
    org = str(uuid.uuid4())
    name = _uid("col")
    made = client.post("/collections", headers=_bearer("operator", org), json={"name": name, "targets_text": "example.test"})
    assert made.status_code == 200, made.text[:200]
    listed = client.get("/collections", headers=_bearer("viewer", org))
    assert listed.status_code == 200
    assert name in [item["name"] for item in listed.json()["items"]]
    refused = client.delete(f"/collections/{made.json()['id']}", headers=_bearer("viewer", org))
    assert refused.status_code == 403
    assert client.delete(f"/collections/{made.json()['id']}", headers=_bearer("operator", org)).status_code == 200


def test_a_viewer_evaluates_an_intent_and_does_not_keep_it(jwt_client, no_network):
    application, client = jwt_client
    org = str(uuid.uuid4())
    body = {"intent": "Only post-quantum key exchange on public endpoints", "name": _uid("intent")}
    assert client.post("/security-intents/evaluate", headers=_bearer("viewer", org), json=body).status_code == 200
    kept = client.post("/security-intents/evaluate", headers=_bearer("viewer", org), json={**body, "save": True})
    assert kept.status_code == 403, kept.text[:200]
    names = [item.get("name") for item in client.get("/security-intents", headers=_bearer("viewer", org)).json()["items"]]
    assert body["name"] not in names
    assert client.post("/security-intents/evaluate", headers=_bearer("operator", org), json={**body, "save": True}).status_code == 200


def test_reading_an_asset_that_is_not_there_stores_nothing_for_a_viewer(jwt_client, no_network):
    application, client = jwt_client
    org = str(uuid.uuid4())
    key = _uid("asset") + ".example.test:443"
    first = client.get(f"/assets/{key}", headers=_bearer("viewer", org))
    assert first.status_code == 200 and first.json()["asset_key"] == key
    listed = client.get("/assets", headers=_bearer("viewer", org)).json()
    assert key not in [item.get("asset_key") for item in listed.get("items") or []]
    # Someone who may edit assets still gets the record the editor opens on.
    assert client.get(f"/assets/{key}", headers=_bearer("operator", org)).json().get("updated_at")
    listed = client.get("/assets", headers=_bearer("viewer", org)).json()
    assert key in [item.get("asset_key") for item in listed.get("items") or []]


def test_the_q_day_figure_is_only_for_the_callers_own_organization(jwt_client, no_network):
    application, client = jwt_client
    mine, theirs = str(uuid.uuid4()), str(uuid.uuid4())
    own = client.post("/red-team/qday-event", headers=_bearer("viewer", mine), json={"qday_year": 2031})
    assert own.status_code == 200, own.text[:200]
    other = client.post("/red-team/qday-event", headers=_bearer("viewer", mine), json={"qday_year": 2031, "org_id": theirs})
    assert other.status_code == 403, other.text[:200]
