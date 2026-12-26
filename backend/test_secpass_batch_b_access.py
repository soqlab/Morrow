"""Security pass, batch B: who may change what, and where the server will open a connection.

Part 1 walks the whole route table as a viewer and expects a refusal on every route that changes
something, except the ones listed here with the reason a viewer may call them. A new route that
changes state fails this file until it either refuses a viewer or is added to that list on purpose.

Part 2 covers every place the server connects to an address a customer supplies: an address inside
the server's own network is refused before any connection, a redirect is not followed, nothing the
destination answered is handed back or stored, and the one documented switch for an installation
inside a company network turns internal destinations back on.

No test here opens a connection to another machine: name lookups and connections are replaced, and a
fixture fails the test if anything tries to leave the loopback interface. Every test builds its own
identifiers, so the file can share one database with the rest of the suite.
"""

import email.message
import io
import os
import re
import socket
import types
import urllib.error
import urllib.request
import urllib.response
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


# ── 2. Where the server will open a connection ────────────────────────────────────────────────
#
# Every address below is one a customer writes: a webhook, a chat or ticket system, a vault, a code
# host, a model endpoint, a mail server, the name of a host to scan, or (for the revocation probes)
# an address inside a certificate a scanned server presents. They all go through one guard,
# services/alert_routing.py, and these tests replace its three seams: the name lookup
# (resolve_host), the connection (open_socket) and the HTTP exchange (_opener).

INSIDE = "inside.example.test"        # a name that resolves into the server's own network
OUTSIDE = "hooks.example.test"        # a name that resolves to a public address
INSIDE_ADDRESS = "10.0.0.5"
OUTSIDE_ADDRESS = "93.184.216.34"
METADATA = "http://169.254.169.254/latest/meta-data/"
SWITCH = "MORROW_ALLOW_PRIVATE_DESTINATIONS"
OLDER_SWITCHES = ("MORROW_CODE_HOSTS_ALLOW_PRIVATE", "MORROW_CERT_SOURCES_ALLOW_PRIVATE",
                  "MORROW_TICKET_SYNC_ALLOW_PRIVATE_HOSTS")


def _answer(status, body=b"", location=""):
    """What the far end says: a response for 2xx, the HTTPError urllib raises for anything else."""
    def answer(url):
        headers = email.message.Message()
        if location:
            headers["Location"] = location
        if status >= 300:
            raise urllib.error.HTTPError(url, status, "answer", headers, io.BytesIO(body))
        return urllib.response.addinfourl(io.BytesIO(body), headers, url, status)
    return answer


@pytest.fixture
def wire(monkeypatch, no_network):
    """Names resolve from a table, and every exchange is recorded here in place of the network."""
    from services import alert_routing

    for name in (SWITCH, *OLDER_SWITCHES):
        monkeypatch.delenv(name, raising=False)
    state = types.SimpleNamespace(
        names={INSIDE: [INSIDE_ADDRESS], OUTSIDE: [OUTSIDE_ADDRESS]},
        lookups=[], sockets=[], opened=[], answer=_answer(200, b"{}"), attempts=no_network)

    def resolve(host, port):
        state.lookups.append(str(host))
        if host not in state.names:
            raise socket.gaierror("no such name in this test")
        return list(state.names[host])

    def open_socket(address, port, timeout):
        state.sockets.append((address, port))
        raise ConnectionRefusedError("connections are off in this test")

    class Opener:
        def __init__(self, address):
            self.address = address

        def open(self, request, timeout=None):
            url = request.full_url if hasattr(request, "full_url") else str(request)
            state.opened.append((self.address, url))
            return state.answer(url)

    monkeypatch.setattr(alert_routing, "resolve_host", resolve)
    monkeypatch.setattr(alert_routing, "open_socket", open_socket)
    monkeypatch.setattr(alert_routing, "_opener", Opener)
    return state


def _senders():
    """Each feature's own function that sends to a customer's address, called with that address.

    "notify" features deliver something and have no use for the answer; "client" features read JSON
    from a system the customer runs; "raw" hands the answer to a parser in the same module.
    """
    import events
    import scanner
    from services import (alerting, cert_inventory, cloud_discovery, code_hosts, kms_health, migration_autopilot,
                          push_notify, secrets_scanner, slack, ticket_sync, ticketing)

    return {
        "integration webhook": ("notify", lambda url: events._post_json(url + "/hook", b"{}", "test.ping")),
        "teams alert": ("notify", lambda url: alerting.send_teams_alert(url + "/hook", "title", "summary")),
        "alert to slack": ("notify", lambda url: alerting.fire_alert("drift", "title", "summary", "info",
                                                                     slack_webhook=url + "/hook")),
        "push webhook": ("notify", lambda url: push_notify._post_json(url + "/hook", {"a": 1})),
        "slack notice": ("notify", lambda url: slack.test_slack_webhook(url + "/hook")),
        "revocation probe": ("notify", lambda url: scanner._probe_http_endpoint(url + "/crl")),
        "revocation probe by post": ("notify", lambda url: scanner._probe_ocsp_post_endpoint(url + "/ocsp")),
        "ticket creation": ("client", lambda url: ticketing._http_post(url + "/rest/api/3/issue", {"a": 1}, {})),
        "migration ticket": ("client", lambda url: migration_autopilot.create_jira_issue(
            url, "someone@example.test", "token", "PQ", "a.example.test:443", "high", "nginx")),
        "vault secret scan": ("client", lambda url: secrets_scanner.scan_vault(url, "token")),
        "vault key health": ("client", lambda url: kms_health.check_hashicorp_vault(None, "org", url, "token")),
        "cloud api read": ("client", lambda url: cloud_discovery._http_get(url + "/v1/things")),
        "cloud token request": ("client", lambda url: cloud_discovery._http_post(url + "/token", {"a": "b"})),
        "ticket status poll": ("client", lambda url: ticket_sync._http_get_json(url + "/rest/api/3/issue/PQ-1", {})),
        "code host": ("client", lambda url: code_hosts._http("GET", url + "/api/v4/user", {})),
        "certificate source": ("raw", lambda url: cert_inventory._transport("GET", url + "/api", {}, None)),
    }


SENDERS = ("integration webhook", "teams alert", "alert to slack", "push webhook", "slack notice",
           "revocation probe", "revocation probe by post", "ticket creation", "migration ticket",
           "vault secret scan", "vault key health", "cloud api read", "cloud token request",
           "ticket status poll", "code host", "certificate source")


def _seen(send, url):
    """Everything the caller of a sender gets to see: what it returned, or what it raised."""
    try:
        return repr(send(url))
    except Exception as exc:  # noqa: BLE001 - the text of the failure is what is under test
        return f"{type(exc).__name__}: {exc} {getattr(exc, 'detail', '')}"


def test_the_sender_table_names_every_sender():
    assert set(SENDERS) == set(_senders())


@pytest.mark.parametrize("name", SENDERS)
def test_an_address_inside_the_servers_network_is_refused_before_any_connection(name, wire):
    _kind, send = _senders()[name]
    seen = _seen(send, f"https://{INSIDE}")
    assert wire.opened == [] and wire.sockets == [], "the request left before the address was checked"
    assert not wire.attempts
    assert INSIDE_ADDRESS not in seen, "the refusal says what kind of address it is, never the address"
    # A literal address is no different from a name, and neither is a port or plain http.
    for url in ("https://127.0.0.1", "https://169.254.169.254", "https://[::ffff:10.0.0.5]",
                f"http://{OUTSIDE}", f"https://{OUTSIDE}:8443", f"https://user:pw@{OUTSIDE}"):
        _seen(send, url)
    opened = [url for _address, url in wire.opened]
    if name.startswith("revocation probe"):  # OCSP and CRL are plain http by design, on port 80 only
        assert opened and all(url.startswith(f"http://{OUTSIDE}/") for url in opened), opened
    elif name == "vault secret scan" or name == "vault key health":  # a vault also listens on 8200, never 8443
        assert opened == []
    else:
        assert opened == []
    assert wire.sockets == [] and not wire.attempts


@pytest.mark.parametrize("name", SENDERS)
def test_a_redirect_is_not_followed(name, wire):
    kind, send = _senders()[name]
    marker = _uid("ANSWER")
    wire.answer = _answer(302, marker.encode(), location=METADATA)
    seen = _seen(send, f"https://{OUTSIDE}")
    assert wire.opened, "the request was never sent"
    assert all(address == OUTSIDE_ADDRESS for address, _url in wire.opened), "not sent to the address that was checked"
    assert all(url.startswith(f"https://{OUTSIDE}/") for _address, url in wire.opened), wire.opened
    if kind == "raw":   # the 302 goes to the module's own parser, which refuses it (test_cert_inventory.py)
        assert seen.startswith("(302, ")
    else:
        assert marker not in seen and "169.254" not in seen
    assert wire.sockets == [] and not wire.attempts


@pytest.mark.parametrize("name", SENDERS)
def test_what_the_destination_answers_is_not_handed_back(name, wire):
    kind, send = _senders()[name]
    if kind == "raw":
        pytest.skip("this transport hands the bytes to its own parser, covered in test_cert_inventory.py")
    marker = _uid("ANSWER")
    wire.answer = _answer(500, f"<html>{marker}</html>".encode())
    assert marker not in _seen(send, f"https://{OUTSIDE}")
    if kind == "notify":
        wire.answer = _answer(200, marker.encode())
        assert marker not in _seen(send, f"https://{OUTSIDE}")
    assert wire.opened and not wire.attempts


@pytest.mark.parametrize("name", SENDERS)
def test_the_switch_lets_an_installation_reach_its_own_network(name, wire, monkeypatch):
    _kind, send = _senders()[name]
    monkeypatch.setenv(SWITCH, "1")
    _seen(send, f"http://{INSIDE}:8200")
    assert wire.opened, "the documented switch did not turn internal destinations back on"
    assert all(address is None for address, _url in wire.opened), "nothing to pin to inside a company network"
    assert all(url.startswith(f"http://{INSIDE}:8200") for _address, url in wire.opened)
    assert wire.lookups == []


@pytest.mark.parametrize("address", [
    "127.0.0.1", "127.8.8.8", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
    "224.0.0.1", "240.0.0.1", "0.0.0.0", "255.255.255.255", "192.0.2.1",
    "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1",
    "::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",   # IPv4-mapped
    "2002:0a00:0001::1", "2002:7f00:0001::1",                          # 6to4 of 10.0.0.1 and 127.0.0.1
    "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe",                            # NAT64 of 10.0.0.1 and 169.254.169.254
])
def test_no_form_of_an_internal_address_is_a_destination(address, wire):
    from services import alert_routing

    assert alert_routing.address_refusal(address)
    wire.names["form.example.test"] = [address]
    with pytest.raises(alert_routing.DestinationRefused) as refused:
        alert_routing.vet_destination("https://form.example.test/x")
    assert refused.value.kind == "address" and address not in str(refused.value)
    # One internal answer among public ones is enough: which one a connection would use is not ours to pick.
    wire.names["mixed.example.test"] = [OUTSIDE_ADDRESS, address]
    with pytest.raises(alert_routing.DestinationRefused):
        alert_routing.vet_destination("https://mixed.example.test/x")
    assert alert_routing.fetch("GET", "https://form.example.test/x")["http_status"] is None
    assert wire.opened == [] and wire.sockets == []


def test_a_public_address_is_a_destination_and_the_servers_own_address_is_not(wire, monkeypatch):
    from services import alert_routing, public_grade

    assert alert_routing.address_refusal(OUTSIDE_ADDRESS) == ""
    assert alert_routing.address_refusal("2606:2800:220:1:248:1893:25c8:1946") == ""
    assert alert_routing.vet_destination(f"https://{OUTSIDE}/x")[1] == OUTSIDE_ADDRESS
    monkeypatch.setattr(public_grade, "own_addresses", lambda: frozenset({OUTSIDE_ADDRESS}))
    with pytest.raises(alert_routing.DestinationRefused):
        alert_routing.vet_destination(f"https://{OUTSIDE}/x")
    with pytest.raises(alert_routing.DestinationRefused) as missing:
        alert_routing.vet_destination("https://nowhere.example.test/x")
    assert missing.value.kind == "unresolvable"


def test_an_older_switch_opens_its_own_feature_and_no_other(wire, monkeypatch):
    from services import alert_routing, code_hosts, ticket_sync

    monkeypatch.setenv("MORROW_CODE_HOSTS_ALLOW_PRIVATE", "1")
    code_hosts._http("GET", f"https://{INSIDE}:8443/api/v4/user", {})
    assert wire.opened == [(None, f"https://{INSIDE}:8443/api/v4/user")]
    with pytest.raises(ticket_sync.TicketSyncError):
        ticket_sync._http_get_json(f"https://{INSIDE}/rest/api/3/issue/PQ-1", {})
    assert alert_routing.fetch("POST", f"https://{INSIDE}/hook", body=b"{}")["http_status"] is None
    assert len(wire.opened) == 1


def test_the_real_opener_connects_to_the_checked_address_and_has_no_redirect_handler(monkeypatch, no_network):
    """The real opener, with only the socket replaced: the piece the tests above stand in for."""
    from services import alert_routing

    for name in (SWITCH, *OLDER_SWITCHES):
        monkeypatch.delenv(name, raising=False)
    connected = []

    def open_socket(address, port, timeout):
        connected.append((address, port))
        raise ConnectionRefusedError("connections are off in this test")

    monkeypatch.setattr(alert_routing, "resolve_host", lambda host, port: [OUTSIDE_ADDRESS])
    monkeypatch.setattr(alert_routing, "open_socket", open_socket)
    for pinned in (OUTSIDE_ADDRESS, None):
        handlers = alert_routing._opener(pinned).handlers
        assert not [h for h in handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
    got = alert_routing.fetch("POST", f"https://{OUTSIDE}/hook", body=b"{}")
    assert got == {"ok": False, "http_status": None, "error": "Connection failed.", "body": b""}
    assert connected == [(OUTSIDE_ADDRESS, 443)], "the name was looked up again, or never pinned"
    got = alert_routing.fetch("GET", f"http://{OUTSIDE}/crl", ports=(80, 443), schemes=("http", "https"))
    assert connected[-1] == (OUTSIDE_ADDRESS, 80) and got["http_status"] is None
    assert not no_network


def test_a_redirect_comes_back_as_its_status_through_the_real_opener(monkeypatch, no_network):
    """A plain-http exchange over a socket pair: the opener reads a 302 and stops there."""
    from services import alert_routing

    for name in (SWITCH, *OLDER_SWITCHES):
        monkeypatch.delenv(name, raising=False)
    marker = _uid("ANSWER")
    connected, far_ends = [], []

    def open_socket(address, port, timeout):
        connected.append((address, port))
        ours, theirs = socket.socketpair()
        far_ends.append(theirs)   # stays open while the request is written; the answer is already waiting
        theirs.sendall((f"HTTP/1.1 302 Found\r\nLocation: {METADATA}\r\nContent-Length: {len(marker)}\r\n"
                        f"Connection: close\r\n\r\n{marker}").encode())
        return ours

    monkeypatch.setattr(alert_routing, "resolve_host", lambda host, port: [OUTSIDE_ADDRESS])
    monkeypatch.setattr(alert_routing, "open_socket", open_socket)
    try:
        got = alert_routing.fetch("GET", f"http://{OUTSIDE}/crl", ports=(80,), schemes=("http",))
    finally:
        for far_end in far_ends:
            far_end.close()
    assert got["http_status"] == 302 and got["ok"] is False
    assert got["error"] == "HTTP 302 (redirects are not followed)"
    assert connected == [(OUTSIDE_ADDRESS, 80)], "the redirect was followed"
    assert not no_network


# ── 2a. What is stored, and what an API answers ──────────────────────────────────────────────

def test_a_webhook_delivery_record_keeps_a_status_and_nothing_the_receiver_said(jwt_client, wire):
    application, client = jwt_client
    admin = _bearer("admin")
    marker = _uid("ANSWER")
    made = client.post("/webhooks", headers=admin, json={"name": _uid("hook"), "url": f"https://{OUTSIDE}/hook"})
    assert made.status_code == 200, made.text[:200]
    hook = made.json()["id"]

    wire.answer = _answer(200, marker.encode())
    sent = client.post(f"/webhooks/{hook}/test", headers=admin)
    assert sent.status_code == 200 and sent.json()["results"][0]["status"] == "delivered"
    wire.answer = _answer(500, marker.encode())
    client.post(f"/webhooks/{hook}/test", headers=admin)
    wire.answer = _answer(302, marker.encode(), location=METADATA)
    client.post(f"/webhooks/{hook}/test", headers=admin)
    sent_so_far = len(wire.opened)
    assert sent_so_far == 3 and all(address == OUTSIDE_ADDRESS for address, _url in wire.opened)

    # The name now answers with an internal address: checked again at every send, refused, not sent.
    wire.names[OUTSIDE] = [INSIDE_ADDRESS]
    refused = client.post(f"/webhooks/{hook}/test", headers=admin)
    assert refused.json()["results"][0]["status"] == "failed"
    assert len(wire.opened) == sent_so_far

    records = client.get(f"/webhooks/{hook}/deliveries", headers=admin)
    assert records.status_code == 200 and records.json()["count"] == 4
    everything = sent.text + refused.text + records.text
    assert marker not in everything and INSIDE_ADDRESS not in everything and "169.254" not in everything
    notes = sorted(str(item["response_body"]) for item in records.json()["deliveries"])
    assert notes[0] == "" and notes[1] == "HTTP 302 (redirects are not followed)" and notes[2] == "HTTP 500"
    assert notes[3].startswith("Refused: ")
    assert wire.sockets == [] and not wire.attempts


def test_an_integration_webhook_event_keeps_no_excerpt_of_the_answer(application, wire):
    import db
    import events

    wire.names["hooks.slack.com"] = [OUTSIDE_ADDRESS]
    marker = _uid("ANSWER")
    saved = db.upsert_webhook(name=_uid("hook"), url="https://hooks.slack.com/services/T000/B000/" + uuid.uuid4().hex)
    hook = int(saved["id"])
    answers = []
    for status in (200, 500, 302):
        wire.answer = _answer(status, marker.encode(), location=METADATA if status == 302 else "")
        answers.append(events.deliver_test_ping(hook))
    assert [a.get("http_status") for a in answers] == [200, 500, 302]
    assert all(not a.get("response_excerpt") for a in answers)
    wire.names["hooks.slack.com"] = [INSIDE_ADDRESS]
    answers.append(events.deliver_test_ping(hook))
    assert answers[-1]["ok"] is False and answers[-1]["error"].startswith("Refused: ")
    assert len(wire.opened) == 3
    rows = [row for row in db.list_webhook_events(limit=500) if int(row.get("webhook_id") or 0) == hook]
    assert len(rows) == 4
    stored = repr(rows) + repr(answers)
    assert marker not in stored and INSIDE_ADDRESS not in stored and "169.254" not in stored
    assert wire.sockets == [] and not wire.attempts


@pytest.mark.parametrize("url", [
    "https://127.0.0.1/hook", "https://10.0.0.5/hook", "https://169.254.169.254/hook", "https://[::1]/hook",
    "https://[::ffff:10.0.0.5]/hook", "https://localhost/hook", f"http://{OUTSIDE}/hook",
    f"https://{OUTSIDE}:8443/hook", f"https://user:pw@{OUTSIDE}/hook", "file:///etc/hostname",
])
def test_an_address_the_server_would_refuse_is_refused_when_it_is_saved(url, jwt_client, wire):
    application, client = jwt_client
    admin = _bearer("admin")
    attempts = {
        "webhook": client.post("/webhooks", headers=admin, json={"name": _uid("hook"), "url": url}),
        "integration webhook": client.post("/integrations/webhooks", headers=admin,
                                           json={"name": _uid("hook"), "url": url, "enabled": False}),
        "push webhook": client.post("/push/webhooks", headers=admin, json={"channel": "slack", "url": url}),
        "slack setting": client.post("/integrations/slack/settings", headers=admin, json={"webhook_url": url}),
    }
    assert {name: r.status_code for name, r in attempts.items()} == dict.fromkeys(attempts, 400), \
        {name: r.text[:160] for name, r in attempts.items()}
    assert wire.lookups == [] and wire.opened == [] and not wire.attempts


def test_a_ticket_request_answers_with_the_issue_key_or_a_status(jwt_client, wire):
    application, client = jwt_client
    operator = _bearer("operator")
    marker = _uid("ANSWER")
    body = {"project_key": "PQ", "email": "someone@example.test", "api_token": "token", "summary": "s"}

    def create(host):
        return client.post("/integrations/jira/create-issue", headers=operator, json={**body, "jira_url": f"https://{host}"})

    inside = create(INSIDE)
    assert inside.status_code == 400 and "refused" in inside.text and INSIDE_ADDRESS not in inside.text
    assert wire.opened == []

    wire.answer = _answer(500, f"<html>{marker}</html>".encode())
    failed = create(OUTSIDE)
    assert failed.status_code == 500 and marker not in failed.text
    wire.answer = _answer(302, marker.encode(), location=METADATA)
    moved = create(OUTSIDE)
    assert moved.status_code == 502 and marker not in moved.text and "169.254" not in moved.text
    # Something that is not a ticket system answers 200 with whatever it likes: none of it comes back.
    wire.answer = _answer(200, ('{"key": "' + marker + ' not a key", "id": "' + marker + '"}').encode())
    odd = create(OUTSIDE)
    assert odd.status_code == 502 and marker not in odd.text
    wire.answer = _answer(201, b'{"key": "PQ-12", "id": "10001", "self": "x"}')
    made = create(OUTSIDE)
    assert made.status_code == 200 and made.json() == {"ok": True, "issue_key": "PQ-12", "issue_id": "10001",
                                                       "url": f"https://{OUTSIDE}/browse/PQ-12"}
    assert all(address == OUTSIDE_ADDRESS for address, _url in wire.opened)
    assert wire.sockets == [] and not wire.attempts


def test_a_chat_test_message_answers_without_the_receivers_words(jwt_client, wire):
    application, client = jwt_client
    marker = _uid("ANSWER")
    wire.answer = _answer(200, marker.encode())
    sent = client.post("/alerting/teams/test", headers=_bearer("operator"), params={"webhook_url": f"https://{OUTSIDE}/hook"})
    assert sent.status_code == 200 and sent.json()["ok"] is True and marker not in sent.text
    inside = client.post("/alerting/teams/test", headers=_bearer("operator"), params={"webhook_url": f"https://{INSIDE}/hook"})
    assert inside.json()["ok"] is False and INSIDE_ADDRESS not in inside.text
    assert len(wire.opened) == 1 and not wire.attempts


# ── 2b. Mail, model endpoints, key files, code hosts ─────────────────────────────────────────

def test_a_mail_server_is_reached_at_the_checked_address_or_not_at_all(wire, monkeypatch):
    import smtplib

    from services import alert_routing, smtp_notify

    with pytest.raises(alert_routing.DestinationRefused):
        smtp_notify._open_smtp(INSIDE, 587)
    with pytest.raises(alert_routing.DestinationRefused):
        smtp_notify._open_smtp(OUTSIDE, 6379)      # not a port mail is sent on
    assert wire.sockets == [] and not wire.attempts
    with pytest.raises(OSError):
        smtp_notify._open_smtp(OUTSIDE, 587)
    assert wire.sockets == [(OUTSIDE_ADDRESS, 587)]

    by_name = []
    monkeypatch.setattr(smtplib, "SMTP", lambda host, port, timeout=None: by_name.append((host, port)) or "connected")
    monkeypatch.setenv(SWITCH, "1")
    assert smtp_notify._open_smtp(INSIDE, 1025) == "connected" and by_name == [(INSIDE, 1025)]


def test_a_model_endpoint_an_organization_supplies_is_checked_and_the_operators_own_is_not(wire, monkeypatch):
    from services.llm import base as llm_base, transport

    opened = []

    def recorder(url, body, headers, timeout, method="POST"):
        opened.append((url, transport._PINNED_ADDRESS.get()))
        raise urllib.error.URLError("connections are off in this test")

    monkeypatch.setattr(transport, "_open", recorder)
    with pytest.raises(llm_base.LLMError) as refused:
        transport.post_json(f"https://{INSIDE}/v1/chat/completions", {"a": 1}, retries=0, tenant=True)
    assert "refused" in str(refused.value) and INSIDE_ADDRESS not in str(refused.value)
    assert opened == []
    with pytest.raises(llm_base.LLMError):
        transport.post_json(f"https://{OUTSIDE}/v1/chat/completions", {"a": 1}, retries=0, tenant=True)
    assert opened == [(f"https://{OUTSIDE}/v1/chat/completions", OUTSIDE_ADDRESS)]
    assert transport._PINNED_ADDRESS.get() is None, "the pin outlived its request"
    # The endpoint in this installation's own environment is the operator's business, as before.
    with pytest.raises(llm_base.LLMError):
        transport.post_json(f"http://{INSIDE}:11434/api/chat", {"a": 1}, retries=0)
    assert opened[-1] == (f"http://{INSIDE}:11434/api/chat", None)
    monkeypatch.setenv(SWITCH, "1")
    with pytest.raises(llm_base.LLMError):
        transport.post_lines(f"http://{INSIDE}:11434/api/chat", {"a": 1}, retries=0, tenant=True)
    assert opened[-1] == (f"http://{INSIDE}:11434/api/chat", None) and len(opened) == 3
    assert not wire.attempts


@pytest.mark.parametrize("provider", ["openai-compatible", "anthropic", "gemini", "ollama"])
def test_an_organizations_model_settings_mark_its_requests_as_the_organizations(provider, wire, monkeypatch):
    from services.llm import config as llm_config, registry, transport
    from services.llm.base import Conversation, LLMError, Provider, Settings

    seen = []

    def recorder(url, *args, **kwargs):
        seen.append(url)
        raise urllib.error.URLError("connections are off in this test")

    monkeypatch.setattr(transport, "_open", recorder)
    # The organization's data boundary has its own suite; here only what the adapter puts on the wire.
    monkeypatch.setattr(Provider, "_dispatch", lambda self, payload, invoke, **kwargs: invoke(payload))
    base = Settings(provider="openai", model="m", api_key="k", retries=0)
    merged = llm_config.merge_org(base, {"provider": provider, "base_url": f"https://{INSIDE}/v1",
                                         "model": "m", "api_key": "k"})
    assert merged.source == "organization"
    adapter = registry.build(merged)
    conversation = Conversation(system="", messages=[{"role": "user", "content": "hello"}])
    with pytest.raises(LLMError) as refused:
        adapter.complete(conversation, None)
    assert "refused" in str(refused.value) and seen == []
    # The same adapter on this installation's own settings is not the organization's request.
    own = registry.build(merged.with_(source="environment"))
    with pytest.raises(LLMError):
        own.complete(conversation, None)
    assert len(seen) == 1 and seen[0].startswith(f"https://{INSIDE}/")


def test_a_google_key_file_cannot_name_where_its_token_request_goes(wire, monkeypatch):
    from services import alert_routing

    info = {"type": "service_account", "client_email": "x@example.test", "token_uri": METADATA}
    assert alert_routing.google_key_file(info)["token_uri"] == "https://oauth2.googleapis.com/token"
    assert info["token_uri"] == METADATA, "the caller's own copy is left alone"
    monkeypatch.setenv(SWITCH, "1")
    assert alert_routing.google_key_file(info)["token_uri"] == METADATA


def test_a_code_host_redirect_is_followed_on_the_same_host_only(wire):
    from services import code_hosts

    hops = iter([_answer(301, b"", location="/api/v4/projects/renamed"), _answer(200, b'{"id": 7}')])
    wire.answer = lambda url: next(hops)(url)
    assert code_hosts._http("GET", f"https://{OUTSIDE}/api/v4/projects/old", {}) == (200, {"id": 7})
    assert [url for _address, url in wire.opened] == [f"https://{OUTSIDE}/api/v4/projects/old",
                                                      f"https://{OUTSIDE}/api/v4/projects/renamed"]
    for elsewhere in (METADATA, f"https://{INSIDE}/x", f"http://{OUTSIDE}/x", f"https://{OUTSIDE}:8443/x"):
        wire.opened.clear()
        wire.answer = _answer(302, b"", location=elsewhere)
        with pytest.raises(code_hosts.CodeHostError):
            code_hosts._http("GET", f"https://{OUTSIDE}/api/v4/user", {})
        assert len(wire.opened) == 1, elsewhere
    wire.opened.clear()
    wire.answer = _answer(307, b"", location="/api/v4/elsewhere")
    with pytest.raises(code_hosts.CodeHostError):   # a write is never replayed
        code_hosts._http("POST", f"https://{OUTSIDE}/api/v4/projects", {}, body={"a": 1})
    assert len(wire.opened) == 1
    wire.opened.clear()
    with pytest.raises(code_hosts.CodeHostError):   # and a loop ends
        code_hosts._http("GET", f"https://{OUTSIDE}/api/v4/user", {})
    assert len(wire.opened) == code_hosts.MAX_SAME_HOST_REDIRECTS + 1


# ── 2c. Scans ────────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def hosted_scans(wire, monkeypatch):
    """Organizations scan only their verified domains, and this one has verified both names."""
    from services import domain_verification

    monkeypatch.setattr(domain_verification, "enforcement_enabled", lambda: True)
    monkeypatch.setattr(domain_verification, "refusal_for_current_org", lambda host: "")
    connections = []

    def create_connection(address, timeout=None, *args, **kwargs):
        connections.append(address)
        raise ConnectionRefusedError("connections are off in this test")

    monkeypatch.setattr(socket, "create_connection", create_connection)
    wire.connections = connections
    return wire


def test_a_scan_of_a_verified_name_does_not_reach_an_address_inside_the_network(hosted_scans):
    import ike_scanner
    import scanner
    import ssh_scanner

    tls = scanner.scan_host(INSIDE, 443)
    ssh = ssh_scanner.scan_ssh(INSIDE, 22)
    ike = ike_scanner.scan_ike(INSIDE, 500)
    for result in (tls, ssh, ike):
        assert result["error_code"] == "NOT_PERMITTED", result.get("error")
        assert INSIDE_ADDRESS not in repr(result) and SWITCH in result["error"]
    assert hosted_scans.connections == [] and not hosted_scans.attempts


def test_a_scan_connects_to_the_address_that_was_checked_and_looks_the_name_up_once(hosted_scans):
    import ike_scanner
    import scanner
    import ssh_scanner

    scanner.scan_host(OUTSIDE, 443)
    assert hosted_scans.connections, "the scan never tried to connect"
    assert {address[0] for address in hosted_scans.connections} == {OUTSIDE_ADDRESS}
    assert hosted_scans.lookups.count(OUTSIDE) == 1

    ssh_scanner.scan_ssh(OUTSIDE, 22)
    ike_scanner.scan_ike(OUTSIDE, 500)
    assert ("connect", OUTSIDE_ADDRESS, 22) in hosted_scans.attempts
    assert OUTSIDE not in [attempt[1] for attempt in hosted_scans.attempts], "a scanner looked the name up itself"

    # The name is pointed inward after it was checked: the next scan looks it up again and stops.
    hosted_scans.names[OUTSIDE] = [INSIDE_ADDRESS]
    hosted_scans.connections.clear()
    assert scanner.scan_host(OUTSIDE, 443)["error_code"] == "NOT_PERMITTED"
    assert hosted_scans.connections == []


def test_an_installation_that_scans_its_own_network_still_does(hosted_scans, monkeypatch):
    import scanner
    from services import domain_verification

    monkeypatch.setenv(SWITCH, "1")
    assert scanner._scope_refusal(INSIDE) == "" and scanner._scan_address(INSIDE) == INSIDE
    monkeypatch.delenv(SWITCH)
    assert scanner._scope_refusal(INSIDE) != ""
    # Without the verified-domain limit an installation scans whatever it is asked to, by name.
    monkeypatch.setattr(domain_verification, "enforcement_enabled", lambda: False)
    assert scanner._scope_refusal(INSIDE) == "" and scanner._scan_address(INSIDE) == INSIDE
    assert hosted_scans.connections == []
