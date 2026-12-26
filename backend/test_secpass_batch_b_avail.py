"""Security pass, batch B: the public pages stay up under load, and anonymous traffic cannot fill the disk.

Four things are held here:

  * the public lists and counts are built once and kept, never once per request or once per name;
  * a request body over the route's ceiling is refused with 413 before it is read;
  * one address cannot use up the hourly budget every visitor shares, and a refused name does not spend it;
  * refusals of callers nobody identified are counted instead of written one row each, and the tables
    anonymous traffic writes to have a ceiling.

The list, budget and storage tests use a private SQLite store per test; the journal tests use their own
database too. Nothing here assumes an empty shared table, and nothing reaches the network.
"""

import asyncio
import os
import sqlite3
import threading
import time

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import pytest
from fastapi.testclient import TestClient

from services import changes, league, not_ready, sector_report, tranco
from services import org_rate_limits as _limits
from services import public_check as _check
from services import public_grade as _grade
from services import security_journal as journal

MIB = 1024 * 1024
FRONT_PAGE_CALLS = (
    "/api/public/stats",
    "/api/public/checked-safe?order=popular&days=8&limit=40&hide_infra=1",
    "/api/public/not-ready?order=popular&limit=40&hide_infra=1",
    "/api/public/league",
    "/api/public/changes?limit=100",
    "/api/public/not-ready",
    "/api/public/not-ready.atom",
    "/api/public/report",
    "/api/public/report/finance",
    "/api/public/changes?limit=200",
)


def _forget_everything_kept():
    """Every in-process copy this batch added or touched, so no test reads another test's lists."""
    for mod in (_check, _grade, league):
        mod._TABLES_READY.clear()
    league._table_cache.clear()
    not_ready._ready = ""
    not_ready.clear_cache()
    changes.clear_cache()
    sector_report.clear_cache()
    tranco._ready = ""
    _limits.reset()
    try:
        from services import built_cache
    except ImportError:
        return
    built_cache.clear_all()


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "avail.db"))
    monkeypatch.setenv("MORROW_FEATURE_STORE_BACKEND", "sqlite")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_IP_SALT", "test-salt")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "")
    monkeypatch.setenv("MORROW_PUBLIC_GRADE_ENABLED", "1")
    monkeypatch.setenv("MORROW_LEAGUE_TRANCO_SIZE", "10000")
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("CELERY_BROKER_URL", raising=False)
    monkeypatch.setattr(_grade, "own_addresses", lambda: frozenset({"203.0.113.250"}))
    monkeypatch.setattr(league, "load_spec", lambda path=None: {"sectors": [
        {"id": "finance", "name": "Banks", "method": "named", "sources": [], "suffixes": [], "suffix_patterns": [],
         "domains": ["site-0001.example", "site-0002.example", "site-0003.example"]}]})
    _forget_everything_kept()
    yield tmp_path / "avail.db"
    _forget_everything_kept()


def _result(domain, grade, when, pad=0):
    pq = grade in ("A", "B")
    out = {"domain": domain, "scanned_at": when, "cached": False, "grade": grade,
           "key_exchange": {"group": "X25519MLKEM768" if pq else "X25519", "post_quantum": pq},
           "exposure": {"recorded_traffic_at_risk": not pq, "decrypt_year_low": None if pq else 2035,
                        "decrypt_year_high": None if pq else 2040, "source_url": "https://example.org/gri"},
           "tls": {"versions": {"1.2": True, "1.3": True}, "untested": []}, "certificate": {"verified": True},
           "reasons": ["TLS 1.3 with classical key exchange only (x25519)."],
           "rubric_version": _grade.RUBRIC_VERSION}
    if pad:
        out["summaries"] = {"cryptographer": "x" * pad}
        out["fixes"] = [{"id": "nginx-pq-tls", "notes": "y" * 200}]
    return out


def _grade_it(domain, grade, when, pad=0):
    _grade.store(_result(domain, grade, when, pad))


def _seed_sites(n=120):
    names = [f"site-{i:04d}.example" for i in range(1, n + 1)]
    tranco.store(names, "TEST")
    recent = _grade.iso(_grade.now_utc())[:10]
    for i, name in enumerate(names):
        _grade_it(name, "A" if i % 4 == 0 else "C", f"{recent}T00:{i % 60:02d}:00Z")
    return names


def _counted(monkeypatch, module, name):
    calls = []
    original = getattr(module, name)

    def wrapper(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(module, name, wrapper)
    return calls


@pytest.fixture
def public_client(store, monkeypatch):
    import app as application

    monkeypatch.setenv("MORROW_AUTH_MODE", "header")
    monkeypatch.setattr(application.limiter, "enabled", False)
    with TestClient(application.app, raise_server_exceptions=False) as client:
        yield client


# ── Finding 5: the lists are built once and kept ─────────────────────────────

def test_the_public_pages_never_ask_the_store_once_per_listed_name(public_client, monkeypatch):
    names = _seed_sites(120)
    per_name = (_counted(monkeypatch, _check, "opted_out"), _counted(monkeypatch, _grade, "latest"),
                _counted(monkeypatch, _grade, "history_all"), _counted(monkeypatch, _grade, "history"))
    for _ in range(2):
        for url in FRONT_PAGE_CALLS:
            r = public_client.get(url)
            assert r.status_code == 200, (url, r.status_code, r.text[:200])
    asked = sum(len(calls) for calls in per_name)
    # 120 listed names and twenty requests: per-name work would be thousands of calls.
    assert asked == 0, f"{asked} per-name store calls for {len(names)} listed names"
    body = public_client.get("/api/public/not-ready?order=popular&limit=40&hide_infra=1").json()
    assert body["count"] == 90 and len(body["entries"]) == 40
    assert public_client.get("/api/public/checked-safe?order=popular&days=8&limit=40").json()["count"] == 30


def test_readers_arriving_together_share_one_build(store, monkeypatch):
    _seed_sites(40)
    not_ready.clear_cache()
    builds = []
    original = tranco.domains

    def slow_domains():
        builds.append(1)
        time.sleep(0.3)
        return original()

    monkeypatch.setattr(tranco, "domains", slow_domains)
    answers, errors = [], []

    def read():
        try:
            answers.append(not_ready.page(order="popular", limit=5)["count"])
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=read) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors and answers == [30] * 6
    assert len(builds) == 1, f"{len(builds)} passes over the list for six readers arriving together"


def test_a_stored_grade_is_not_a_rebuild_inside_the_next_request(store, monkeypatch):
    monkeypatch.setenv("MORROW_PUBLIC_LISTS_REBUILD_SECONDS", "30")
    _seed_sites(40)
    not_ready.clear_cache()
    assert not_ready.page(order="popular")["count"] == 30
    builds = _counted(monkeypatch, tranco, "domains")
    for i in range(5):
        _grade_it(f"site-{i * 4 + 1:04d}.example", "C", _grade.iso(_grade.now_utc()))     # five A sites drop to C
        body = not_ready.page(order="popular")
        assert body["count"] == 30      # answered from the copy in hand, at once
    time.sleep(0.3)
    assert len(builds) == 0, f"{len(builds)} rebuilds for five stored grades inside the rebuild interval"
    # Once the interval has passed, one rebuild runs behind the next reader and the list catches up.
    not_ready._named._state["built_at"] -= 31
    not_ready.page(order="popular")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not_ready.page(order="popular")["count"] != 35:
        time.sleep(0.05)
    assert not_ready.page(order="popular")["count"] == 35
    assert len(builds) == 1


def test_a_rebuild_that_fails_keeps_the_list_in_hand(store, monkeypatch):
    from services import built_cache

    monkeypatch.setenv("MORROW_PUBLIC_LISTS_REBUILD_SECONDS", "30")
    state = {"fail": False, "n": 0}

    def build():
        if state["fail"]:
            raise RuntimeError("store unavailable")
        state["n"] += 1
        return state["n"]

    kept = built_cache.Built("test-value", build, ttl=1000.0, version=lambda: state["n"] if not state["fail"] else -1)
    try:
        assert kept.get() == 1
        state["fail"] = True
        kept.mark_dirty()
        kept._state["built_at"] -= 31
        assert kept.get() == 1          # the rebuild is tried behind the reader and fails
        time.sleep(0.2)
        assert kept.get() == 1 and kept.builds == 1
        state["fail"] = False
        kept._state["tried_at"] -= 31
        kept.get()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and kept.get() != 2:
            time.sleep(0.02)
        assert kept.get() == 2
    finally:
        built_cache._registry.remove(kept)


def test_an_opt_out_leaves_every_list_at_once_without_a_rebuild(public_client, monkeypatch):
    monkeypatch.setenv("MORROW_PUBLIC_LISTS_REBUILD_SECONDS", "30")
    _seed_sites(40)
    not_ready.clear_cache()
    gone = "site-0002.example"       # graded C, in the finance sector
    urls = ("/api/public/not-ready?order=popular&limit=40", "/api/public/not-ready", "/api/public/not-ready.atom",
            "/api/public/changes?limit=200", "/api/public/report/finance")
    assert gone in public_client.get(urls[0]).text and gone in public_client.get(urls[1]).text
    for url in urls:
        public_client.get(url)
    builds = _counted(monkeypatch, tranco, "domains")
    _check.add_optout(gone, "asked by the owner", "test")
    for url in urls[:4]:
        r = public_client.get(url)
        assert r.status_code == 200 and gone not in r.text, url
    assert public_client.get("/api/public/not-ready?order=popular&limit=40").json()["count"] == 29
    assert len(builds) == 0          # served from the list in hand, filtered as it goes out


def test_an_opt_out_stored_by_another_process_is_honoured_within_seconds(store, monkeypatch):
    monkeypatch.setenv("MORROW_PUBLIC_LISTS_REBUILD_SECONDS", "30")
    monkeypatch.setattr(not_ready, "OPTOUT_SECONDS", 0.2)
    _seed_sites(40)
    not_ready.clear_cache()
    gone = "site-0003.example"
    assert gone in [e["domain"] for e in not_ready.page()["entries"]]
    with sqlite3.connect(str(store)) as other:       # another worker's write: nothing in this process is told
        other.execute("INSERT INTO public_check_optouts (domain, reason, created_by, created_at) VALUES (?, '', '', ?)",
                      (gone, "2026-12-26T00:00:00Z"))
        other.commit()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and gone in [e["domain"] for e in not_ready.page()["entries"]]:
        time.sleep(0.05)
    assert gone not in [e["domain"] for e in not_ready.page()["entries"]]
    assert gone not in not_ready.entries_json().decode()
    assert gone not in [e["domain"] for e in not_ready.changes(limit=200)]


def test_the_first_visitor_after_a_restart_does_not_wait_for_the_pass(store, monkeypatch):
    monkeypatch.setenv("MORROW_PUBLIC_LISTS_REBUILD_SECONDS", "30")
    _seed_sites(40)
    not_ready.clear_cache()
    assert not_ready.warm() == {"lists": 10, "feed": 1, "counts": len(_grade.stats())}      # what the server does as it starts
    builds = _counted(monkeypatch, tranco, "domains")
    counted = _counted(monkeypatch, _grade, "_count_stats")
    assert not_ready.page(order="popular", limit=300, kind="ready", hide_infra=True)["count"] == 10
    assert not_ready.page(order="popular", limit=300, hide_infra=True)["count"] == 30
    assert len(not_ready.changes(limit=100)) == 30 and _grade.stats()
    assert len(builds) == 0 and len(counted) == 0


def test_what_a_visitor_types_cannot_grow_the_kept_selections(store):
    _seed_sites(40)
    not_ready.clear_cache()
    for i in range(400):
        not_ready.page(sector=f"made-up-{i}", q=f"q{i}", order=("name", "checked", "popular")[i % 3],
                       kind=("ready", "not_ready")[i % 2], days=i % 300, hide_infra=bool(i % 2), limit=i)
    view = not_ready._view()
    assert len(view.selections) <= not_ready.SELECTIONS_MAX
    assert len(not_ready._view_cache) <= 2 and len(not_ready._entries_json) <= 2


def test_the_counts_are_read_once_for_many_visitors(public_client, monkeypatch):
    _seed_sites(40)
    monkeypatch.setenv("MORROW_PUBLIC_LISTS_REBUILD_SECONDS", "30")
    first = public_client.get("/api/public/stats").json()
    counted = _counted(monkeypatch, _grade, "_count_stats")
    for _ in range(25):
        assert public_client.get("/api/public/stats").json() == first
    assert len(counted) == 0


# ── Finding 8: request bodies have a ceiling ─────────────────────────────────

def send(asgi_app, method, path, chunks=(), declared=None, headers=None, client_ip="203.0.113.88"):
    """One request, body delivered in ``chunks``. Says how many of them the application took."""
    out = {"status": 0, "body": b"", "taken": 0, "messages": []}
    parts = list(chunks)

    async def receive():
        if out["taken"] < len(parts):
            out["taken"] += 1
            return {"type": "http.request", "body": parts[out["taken"] - 1], "more_body": out["taken"] < len(parts)}
        if not parts and not out.get("empty_sent"):
            out["empty_sent"] = True
            return {"type": "http.request", "body": b"", "more_body": False}
        return {"type": "http.disconnect"}

    async def reply(message):
        out["messages"].append(message["type"])
        if message["type"] == "http.response.start":
            out["status"] = message["status"]
        elif message["type"] == "http.response.body":
            out["body"] += message.get("body", b"")

    header_list = [(b"host", b"testserver"), (b"content-type", b"application/json")]
    header_list += [(str(k).lower().encode("latin-1"), str(v).encode("latin-1")) for k, v in (headers or {}).items()]
    if declared is not None:
        header_list.append((b"content-length", str(declared).encode()))
    else:
        header_list.append((b"transfer-encoding", b"chunked"))
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
             "path": path, "raw_path": path.encode("utf-8"), "query_string": b"", "root_path": "",
             "headers": header_list, "client": (client_ip, 40000), "server": ("testserver", 80)}
    asyncio.run(asgi_app(scope, receive, reply))
    return out


@pytest.fixture
def application(monkeypatch):
    import app as module

    monkeypatch.setattr(module.limiter, "enabled", False)
    monkeypatch.delenv("MORROW_MAX_BODY_BYTES", raising=False)
    return module


def test_a_declared_length_over_the_ceiling_is_refused_before_a_byte_is_read(application):
    for path in ("/auth/login", "/v1/auth/login", "/api/public/corrections", "/api/public/vendors/check", "/api/public/click"):
        out = send(application.app, "POST", path, chunks=[b"x" * 1024] * 4, declared=5 * MIB)
        assert out["status"] == 413 and out["taken"] == 0, (path, out["status"], out["taken"])
        assert b"too_large" in out["body"]


def test_a_body_with_no_declared_length_is_refused_when_the_count_passes_the_ceiling(application):
    chunk = b"x" * (256 * 1024)
    for path in ("/auth/login", "/api/public/corrections", "/api/public/click"):
        out = send(application.app, "POST", path, chunks=[chunk] * 40)       # 10 MiB, never declared
        assert out["status"] == 413, (path, out["status"])
        assert out["taken"] <= 5, f"{path}: {out['taken']} of 40 chunks were read"
        assert out["messages"].count("http.response.start") == 1


def test_a_body_under_the_ceiling_is_read_as_before(application):
    out = send(application.app, "POST", "/auth/login", chunks=[b"{"], declared=1)
    assert out["status"] == 400
    out = send(application.app, "POST", "/api/public/click", chunks=[b'{"p":"/simple","c":"Check"}'])
    assert out["status"] == 204          # the click counter, in front of the application, still answers


def test_the_ceiling_is_a_setting(application, monkeypatch):
    monkeypatch.setenv("MORROW_MAX_BODY_BYTES", "2048")
    assert send(application.app, "POST", "/auth/login", chunks=[b"x" * 4096], declared=4096)["status"] == 413
    assert send(application.app, "POST", "/auth/login", chunks=[b"{"], declared=1)["status"] == 400


def test_the_refusal_comes_before_the_sign_in_check(application, monkeypatch):
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    monkeypatch.setattr(application, "AUTH_REQUIRED", True)
    assert send(application.app, "POST", "/assets", chunks=[b"{}"], declared=2)["status"] == 401
    out = send(application.app, "POST", "/assets", chunks=[b"x" * 1024], declared=5 * MIB)
    assert out["status"] == 413 and out["taken"] == 0


def test_routes_that_take_more_keep_their_own_limit_and_no_more(application, monkeypatch):
    from services import body_limits, paste_anything

    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    monkeypatch.setattr(application, "AUTH_REQUIRED", True)
    two = 2 * MIB
    # The paste box reads up to its own limit; one byte over is refused before it is read.
    assert body_limits.limit_for("/api/public/paste") == paste_anything.MAX_BODY_BYTES
    out = send(application.app, "POST", "/api/public/paste", chunks=[b"x" * 1024], declared=two)
    assert out["status"] != 413
    out = send(application.app, "POST", "/api/public/paste", chunks=[b"x"], declared=paste_anything.MAX_BODY_BYTES + 1)
    assert out["status"] == 413 and out["taken"] == 0
    # Signed-in routes with their own limits: two megabytes gets as far as the sign-in check.
    for path in ("/v1/cbom/ingest", "/cbom/import", "/v1/sbom/import", "/v1/runtime/cbom/ingest", "/sast/scan-file",
                 "/v1/binary/scan"):
        out = send(application.app, "POST", path, chunks=[b"x" * 1024], declared=two)
        assert out["status"] in (401, 403), (path, out["status"])
    assert send(application.app, "POST", "/assets", chunks=[b"x" * 1024], declared=two)["status"] == 413
    # An allowance is for the path the router dispatches, spelled exactly; another spelling gets the default.
    assert body_limits.limit_for("/api/public/paste/") == body_limits.default_limit()
    assert body_limits.limit_for("/API/public/paste") == body_limits.default_limit()
    out = send(application.app, "POST", "/api/public/paste/x", chunks=[b"x" * 1024], declared=two)
    assert out["status"] == 413
    # A handler's own smaller limit is still the handler's; the allowance never drops below the default.
    monkeypatch.setenv("MORROW_PASSIVE_MAX_BODY_BYTES", "2048")
    assert body_limits.limit_for("/v1/runtime/passive/ingest") == body_limits.default_limit()


def test_every_allowance_names_a_route_that_takes_a_body(application):
    from services import body_limits, known_routes

    taking = set()
    for ctx in known_routes._contexts(application.app):
        methods = set(getattr(ctx, "methods", None) or getattr(getattr(ctx, "original_route", None), "methods", None) or [])
        if methods & {"POST", "PUT", "PATCH"}:
            taking.add(application._dispatch_path(ctx.path))
    allowed = body_limits.allowances()
    assert allowed and not [path for path in allowed if path not in taking]
    assert all(limit <= 101 * MIB for limit in allowed.values())


def test_answers_sent_in_pieces_pass_through_untouched():
    from services import body_limits

    async def streaming(scope, receive, send_):
        seen = b""
        while True:
            message = await receive()
            seen += message.get("body") or b""
            if not message.get("more_body"):
                break
        await send_({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/event-stream")]})
        for piece in (b"data: one\n\n", b"data: two\n\n", seen):
            await send_({"type": "http.response.body", "body": piece, "more_body": True})
        await send_({"type": "http.response.body", "body": b"", "more_body": False})

    wrapped = body_limits.BodyLimit(streaming)
    out = send(wrapped, "POST", "/anything", chunks=[b"a" * 1000, b"b" * 1000])
    assert out["status"] == 200 and out["body"] == b"data: one\n\ndata: two\n\n" + b"a" * 1000 + b"b" * 1000
    assert out["messages"].count("http.response.body") == 4

    async def answers_first(scope, receive, send_):       # replies, then keeps reading: the reply already went out
        await send_({"type": "http.response.start", "status": 200, "headers": []})
        while (await receive()).get("more_body"):
            pass
        await send_({"type": "http.response.body", "body": b"late", "more_body": False})

    out = send(body_limits.BodyLimit(answers_first), "POST", "/anything", chunks=[b"x" * MIB] * 3)
    assert out["messages"].count("http.response.start") == 1 and out["taken"] == 2


# ── Finding 10: the budget everyone shares ───────────────────────────────────

@pytest.fixture
def no_network(store, monkeypatch):
    """DNS, the address guard and the probe are replaced; ``state`` says what went out."""
    from services import domain_check, third_party

    state = {"probed": [], "refuse": set(), "exposure_runs": [], "domain_runs": []}

    def fake_resolve(host):
        if host in state["refuse"]:
            raise _grade.GradeError(400, "refused_address", f"{host} resolves to an address this service does not contact.")
        return "93.184.216.34"

    def fake_probe(host, address, timeout=None, deadline=None):
        state["probed"].append(host)
        facts = _grade.empty_facts(host, address)
        facts.update({"tls": True, "reachable": True, "tls_versions": {"1.0": False, "1.1": False, "1.2": True, "1.3": True},
                      "negotiated_version": "TLSv1.3", "negotiated_cipher": "TLS_AES_128_GCM_SHA256",
                      "certificate_verified": True,
                      "certificate": {"key_type": "RSA", "key_bits": 2048, "signature_algorithm": "sha256WithRSAEncryption",
                                      "not_after": "2027-03-01T00:00:00Z", "issuer": "CN=R11", "days_until_expiry": 100},
                      "kx_group": "X25519MLKEM768", "kx_family": "pq_hybrid", "kx_observed": True,
                      "pq_groups_accepted": ["X25519MLKEM768"], "rsa_kx_accepted": False,
                      "weak_ciphers_accepted": [], "weak_cipher_probe": "tested", "connections": 11})
        return facts

    def fake_exposure_run(host, own=None):
        state["exposure_runs"].append(host)
        return {"domain": host, "services": [], "probed": 0, "scanned_at": _grade.iso(_grade.now_utc())}

    def fake_domain_run(host, client_ip="", resolver=None):
        state["domain_runs"].append(host)
        row = {"tone": "ok"}
        return {"domain": host, "scanned_at": _grade.iso(_grade.now_utc()), "rows": {"web": row, "mail": row, "dns": row}}

    monkeypatch.setattr(_grade, "resolve_pinned", fake_resolve)
    monkeypatch.setattr(_grade, "probe", fake_probe)
    monkeypatch.setattr(third_party, "run", fake_exposure_run)
    monkeypatch.setattr(domain_check, "run", fake_domain_run)
    monkeypatch.setattr(domain_check, "store", lambda result: None)
    for name in ("MORROW_PUBLIC_GRADE_IP_PER_MINUTE", "MORROW_EXPOSURE_IP_PER_MINUTE", "MORROW_PUBLIC_DOMAIN_IP_PER_MINUTE"):
        monkeypatch.setenv(name, "1000")
    with third_party._cache_lock:
        third_party._domain_cache.clear()
    return state


def _refused(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except _grade.GradeError as exc:
        return exc
    return None


def test_one_address_cannot_spend_the_grade_budget_everyone_shares(no_network, monkeypatch):
    monkeypatch.setenv("MORROW_PUBLIC_GRADE_GLOBAL_PER_HOUR", "20")
    greedy = [_refused(_grade.check, f"greedy-{i}.example", "198.51.100.7") for i in range(20)]
    stopped = [exc for exc in greedy if exc is not None]
    assert stopped and all(exc.status_code == 429 for exc in stopped)
    assert len(no_network["probed"]) <= 10          # half of the shared budget at most
    # Everybody else still gets an answer in the same hour.
    for i in range(5):
        assert _grade.check(f"visitor-{i}.example", f"203.0.113.{i + 1}")["grade"] == "A"


def test_a_refused_name_or_a_stored_answer_does_not_spend_the_grade_budget(no_network, monkeypatch):
    monkeypatch.setenv("MORROW_PUBLIC_GRADE_GLOBAL_PER_HOUR", "4")
    no_network["refuse"].update(f"inside-{i}.example" for i in range(12))
    for i in range(12):                               # twelve addresses, each sending a name that is refused
        exc = _refused(_grade.check, f"inside-{i}.example", f"198.51.100.{i + 1}")
        assert exc is not None and exc.error == "refused_address"
    for bad in ("http://example.com/x", "10.0.0.1", "not a name"):
        assert _refused(_grade.check, bad, "198.51.100.200") is not None
    assert _grade.check("stored.example", "203.0.113.1")["grade"] == "A"
    for i in range(12):                               # twelve readers of the stored answer
        assert _grade.check("stored.example", f"203.0.113.{i + 10}")["cached"] is True
    for i in range(3):                                # the three checks left this hour are still there
        assert _grade.check(f"fresh-{i}.example", f"203.0.113.{i + 40}")["grade"] == "A"
    assert no_network["probed"] == ["stored.example", "fresh-0.example", "fresh-1.example", "fresh-2.example"]


def test_one_address_cannot_spend_the_outside_services_budget(no_network, monkeypatch):
    from services import third_party

    monkeypatch.setenv("MORROW_EXPOSURE_GLOBAL_PER_HOUR", "8")
    greedy = [_refused(third_party.exposure, f"greedy-{i}.example", "198.51.100.7") for i in range(8)]
    assert [exc.status_code for exc in greedy if exc is not None] == [429] * 4
    assert len(no_network["exposure_runs"]) == 4
    no_network["refuse"].update(f"inside-{i}.example" for i in range(6))
    for i in range(6):                                # refused where the domain's own grade is taken
        exc = _refused(third_party.exposure, f"inside-{i}.example", f"198.51.100.{i + 20}")
        assert exc is not None and exc.error == "refused_address"
    for i in range(4):
        assert third_party.exposure(f"visitor-{i}.example", f"203.0.113.{i + 1}")["domain"] == f"visitor-{i}.example"
    assert len(no_network["exposure_runs"]) == 8


def test_one_address_cannot_spend_the_whole_domain_budget(no_network, monkeypatch):
    from services import domain_check

    monkeypatch.setenv("MORROW_PUBLIC_DOMAIN_GLOBAL_PER_HOUR", "8")
    greedy = [_refused(domain_check.check, f"greedy-{i}.example", "198.51.100.7") for i in range(8)]
    assert [exc.status_code for exc in greedy if exc is not None] == [429] * 4
    for bad in ("http://example.com/x", "not a name"):
        assert _refused(domain_check.check, bad, "198.51.100.200") is not None
    for i in range(4):
        assert domain_check.check(f"visitor-{i}.example", f"203.0.113.{i + 1}")["domain"] == f"visitor-{i}.example"
    assert len(no_network["domain_runs"]) == 8


def test_one_address_cannot_spend_the_paste_budget(store, monkeypatch):
    from services import paste_anything

    monkeypatch.setenv("MORROW_PUBLIC_GRADE_IP_PER_MINUTE", "1000")
    monkeypatch.setenv("MORROW_PUBLIC_GRADE_GLOBAL_PER_HOUR", "10")
    stopped = 0
    for _ in range(10):
        try:
            paste_anything.charge("198.51.100.7")
        except paste_anything.PasteError as exc:
            assert exc.status_code == 429
            stopped += 1
    assert stopped == 5
    for i in range(5):
        paste_anything.charge(f"203.0.113.{i + 1}")       # raises if the shared budget were gone


def test_the_hourly_allowance_per_address_is_a_setting_under_the_shared_budget(monkeypatch):
    from services import domain_check, paste_anything, third_party

    assert (_grade.ip_per_hour(), third_party.ip_per_hour(), domain_check.ip_per_hour(), paste_anything.ip_per_hour()) == (60, 20, 60, 60)
    monkeypatch.setenv("MORROW_PUBLIC_GRADE_IP_PER_HOUR", "25")
    assert _grade.ip_per_hour() == 25
    monkeypatch.setenv("MORROW_PUBLIC_GRADE_IP_PER_HOUR", "5000")
    monkeypatch.setenv("MORROW_PUBLIC_GRADE_GLOBAL_PER_HOUR", "100")
    assert _grade.ip_per_hour() == 50               # never more than half of what everyone shares


# ── Finding 11: what anonymous traffic can write ─────────────────────────────

KEY = "avail-tests-platform-key"
SECRET = "avail-test-jwt-signing-key-not-for-deployment-0001"


@pytest.fixture
def journaled(tmp_path, monkeypatch):
    import app

    from services import auth_issuer

    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "avail-journal.db"))
    monkeypatch.setenv("MORROW_MAIN_DB_BACKEND", "sqlite")
    monkeypatch.setenv("MORROW_FEATURE_STORE_BACKEND", "sqlite")
    monkeypatch.setenv("MORROW_AUTH_JWT_SECRET", SECRET)
    monkeypatch.setenv("MORROW_ADMIN_PASSWORD", "avail-tests-only-password-311!")
    monkeypatch.setenv("MORROW_ADMIN_EMAIL", "avail-user@example.test")
    for name, value in {"AUTH_MODE": "jwt", "AUTH_REQUIRED": True, "AUTH_ISSUER_ENABLED": True,
                        "AUTH_JWT_ALGORITHMS": ["HS256"], "AUTH_JWT_SECRET": SECRET,
                        "AUTH_JWT_ISSUER": "morrow", "AUTH_JWT_AUDIENCE": "morrow",
                        "AUTH_USER_ID_CLAIM": "sub", "AUTH_ROLE_CLAIM": "role", "AUTH_ORG_ID_CLAIM": "org_id",
                        "_PLATFORM_ADMIN_KEY": KEY, "_TRAFFIC_PERSIST_TO_DB": True, "_TRAFFIC_MONITOR_ENABLED": True,
                        "API_KEY": "", "PRODUCTION_ENVIRONMENT": False, "RATE_LIMIT_MAX_REQUESTS": 100000}.items():
        monkeypatch.setattr(app, name, value)
    monkeypatch.setattr(auth_issuer, "_SECRET", SECRET)
    monkeypatch.setattr(auth_issuer, "_ISSUER", "morrow")
    monkeypatch.setattr(auth_issuer, "_AUDIENCE", "morrow")
    monkeypatch.setattr(auth_issuer, "_ENABLED", True)
    monkeypatch.setattr(app.limiter, "enabled", False)
    app.init_db()
    with app._db() as conn:
        auth_issuer.init_tables(conn)
    app._TRAFFIC_EVENTS.clear()
    app._TRAFFIC_BY_IP.clear()
    if hasattr(journal, "reset_refusal_counts"):
        journal.reset_refusal_counts()
    client = TestClient(app.app, client=("192.0.2.44", 12345))
    yield client, app
    client.close()
    if hasattr(journal, "reset_refusal_counts"):
        journal.reset_refusal_counts()


def _rows(status):
    return [e for e in journal.request_events(limit=5000) if e["status_code"] == status]


def test_refusals_of_an_unidentified_caller_are_counted_not_written_one_by_one(journaled):
    client, app = journaled
    for _ in range(40):
        assert client.get("/assets", headers={"authorization": "Bearer not-a-token"}).status_code == 401
    rejected = journal.auth_events(event_type="token.rejected", limit=2000)
    assert 1 <= len(rejected) <= 5, f"{len(rejected)} authentication rows for 40 refusals from one address"
    assert 1 <= len(_rows(401)) <= 5
    counts = journal.health()["unidentified_refusals"]["since_start"]
    assert counts["token.rejected"] == {"seen": 40, "journaled": 5}
    assert counts["traffic.401"] == {"seen": 40, "journaled": 5}
    # The recent buffer, which is bounded, still has every one of them for the operator's live view.
    assert sum(1 for e in app._TRAFFIC_EVENTS if e["status_code"] == 401) == 40


def test_many_addresses_cannot_turn_refusals_into_rows_either(journaled, monkeypatch):
    client, app = journaled
    monkeypatch.setenv("MORROW_JOURNAL_REFUSALS_PER_HOUR", "20")
    for i in range(120):
        out = send(app.app, "GET", "/assets", headers={"authorization": "Bearer not-a-token"},
                   client_ip=f"198.51.{i // 200}.{i % 200 + 1}")
        assert out["status"] == 401
    # One caller moving inside its own IPv6 block is one caller.
    for i in range(30):
        send(app.app, "GET", "/assets", headers={"authorization": "Bearer not-a-token"}, client_ip=f"2001:db8:1:2::{i + 1:x}")
    assert len(journal.auth_events(event_type="token.rejected", limit=2000)) == 20
    assert len(_rows(401)) == 20
    assert journal.health()["unidentified_refusals"]["since_start"]["token.rejected"]["seen"] == 150


def test_a_rate_limited_sign_in_page_is_counted_and_sampled(journaled, monkeypatch):
    client, app = journaled
    monkeypatch.setattr(app.limiter, "enabled", True)
    app.limiter.reset()
    try:
        statuses = [client.post("/auth/login", content="{").status_code for _ in range(40)]
    finally:
        app.limiter.reset()
    limited = statuses.count(429)
    assert limited >= 25
    rows = journal.auth_events(event_type="auth.rate_limited", limit=2000)
    assert 1 <= len(rows) <= 5 and rows[0]["status_code"] == 429
    assert journal.health()["unidentified_refusals"]["since_start"]["auth.rate_limited"]["seen"] == limited


def test_sign_in_outcomes_and_identified_callers_are_still_written_every_time(journaled):
    client, app = journaled
    for i in range(12):
        r = client.post("/auth/login", json={"email": "avail-user@example.test", "password": f"wrong-{i}"})
        assert r.status_code == 401
    assert len(journal.auth_events(event_type="login.failure", limit=2000)) == 12
    session = client.post("/auth/login", json={"email": "avail-user@example.test", "password": "avail-tests-only-password-311!"})
    assert session.status_code == 200
    assert len(journal.auth_events(event_type="login.success", limit=2000)) == 1
    # A refusal that belongs to an organization or a signed-in caller is a row, however many there are.
    for i in range(30):
        assert app._traffic_row_wanted({"status_code": 429, "authenticated": True, "organization_id": "org-a", "source_ip": "192.0.2.44"})
        assert app._traffic_row_wanted({"status_code": 403, "authenticated": False, "organization_id": "", "source_ip": "192.0.2.44"})
        assert app._traffic_row_wanted({"status_code": 200, "authenticated": False, "organization_id": "", "source_ip": "192.0.2.44"})
    wanted = [app._traffic_row_wanted({"status_code": 429, "authenticated": False, "organization_id": "", "source_ip": "192.0.2.44"})
              for _ in range(30)]
    assert wanted == [True] * 5 + [False] * 25


def _count(db_path, sql, params=()):
    journal.flush_pending()
    with sqlite3.connect(str(db_path)) as conn:
        return conn.execute(sql, params).fetchone()[0]


def test_rows_without_an_identity_have_a_ceiling_and_the_others_do_not(journaled, tmp_path, monkeypatch):
    db_path = tmp_path / "avail-journal.db"
    member = {"id": "user-1", "org_id": "org-a", "role": "admin"}
    for i in range(30):
        journal.record_auth("login.failure", source_ip="198.51.100.9", subject=f"someone-{i}@example.test", status_code=401)
        journal.record_request({"source_ip": "198.51.100.9", "method": "GET", "path": "/assets", "status_code": 404})
    for i in range(12):
        journal.record_auth("login.success", user=member, source_ip="192.0.2.44", subject="a@example.test")
        journal.record_request({"source_ip": "192.0.2.44", "method": "GET", "path": "/assets", "status_code": 200,
                                "organization_id": "org-a", "actor_id": "user-1", "authenticated": True})
    newest_anonymous = _count(db_path, "SELECT MAX(created_at) FROM platform_auth_events WHERE user_id = ''")
    assert journal.prune(flush=True)["auth"] == 0        # nothing has expired, and nothing is over the default ceiling
    assert _count(db_path, "SELECT COUNT(*) FROM platform_auth_events") == 42
    monkeypatch.setenv("MORROW_AUTH_LOG_MAX_UNIDENTIFIED_ROWS", "10")
    monkeypatch.setenv("MORROW_TRAFFIC_MAX_UNIDENTIFIED_ROWS", "10")
    result = journal.prune()
    assert result["over_ceiling"] == {"auth": 20, "traffic": 20} and result["backlog"] is False
    assert _count(db_path, "SELECT COUNT(*) FROM platform_auth_events WHERE user_id = ''") == 10
    assert _count(db_path, "SELECT COUNT(*) FROM platform_auth_events WHERE user_id = 'user-1'") == 12
    assert _count(db_path, "SELECT COUNT(*) FROM platform_request_events WHERE authenticated = 0") == 10
    assert _count(db_path, "SELECT COUNT(*) FROM platform_request_events WHERE authenticated = 1") == 12
    # The oldest went; the newest unidentified row is still there.
    assert _count(db_path, "SELECT MAX(created_at) FROM platform_auth_events WHERE user_id = ''") == newest_anonymous
    assert journal.prune()["over_ceiling"] == {"auth": 0, "traffic": 0}
    assert journal.health()["unidentified_row_ceilings"] == {"auth": 10, "traffic": 10}


def _stored(db_path):
    with sqlite3.connect(str(db_path)) as conn:
        return conn.execute("SELECT domain, scanned_at, LENGTH(result_json), result_json FROM public_grade_checks "
                            "ORDER BY scanned_at, id").fetchall()


def test_the_stored_checks_stay_under_their_ceiling_and_history_is_the_last_thing_to_go(store, monkeypatch):
    from services import vendor_evidence

    listed = [f"site-{i:04d}.example" for i in range(1, 21)]
    tranco.store(listed, "TEST")
    for day in (1, 2, 3, 4):                           # four checks of every listed site, 3 KB of text each
        for name in listed:
            _grade_it(name, "C" if day < 4 else "A", f"2026-12-{day:02d}T00:00:00Z", pad=3000)
    before = _grade.stored_bytes()
    assert _grade.prune()["reduced"] == 0 and _grade.stored_bytes() == before      # far under the default ceiling
    history = {name: _grade.history_all(name) for name in listed}

    # 1. Over the ceiling: replaced checks lose their generated text, oldest first. Nothing is removed.
    monkeypatch.setattr(_grade, "max_stored_bytes", lambda: 150 * 1024)
    result = _grade.prune()
    rows = _stored(store)
    assert result["removed_unlisted"] == result["removed_replaced"] == 0 and result["reduced"] >= 40
    assert len(rows) == 80 and _grade.stored_bytes() <= 150 * 1024 and result["over"] is False
    assert {name: _grade.history_all(name) for name in listed} == history
    assert all(length < 1000 for _, when, length, _ in rows if when.startswith("2026-12-01"))
    for name in listed:
        newest = _grade.latest(name)
        assert newest["grade"] == "A" and len(newest["summaries"]["cryptographer"]) == 3000
    evidence = vendor_evidence.grade_checks(listed[0])
    assert [e["grade"] for e in evidence] == ["A", "C", "C", "C"]
    assert all(e["tls_versions_accepted"] == ["1.2", "1.3"] and e["certificate_verified"] is True for e in evidence)
    oldest = _grade.history(listed[0], limit=10, detail=True)[-1]["result"]
    assert oldest["detail"] == "reduced" and oldest["grade"] == "C" and "summaries" not in oldest

    # 2. Names on no list, asked about once: the one checked longest ago goes first, whole.
    for i in range(60):
        _grade_it(f"asked-{i:02d}.example", "C", f"2026-12-10T00:{i:02d}:00Z", pad=3000)
    assert _grade.stored_bytes() > 150 * 1024
    version = _grade.store_version()
    result = _grade.prune()
    kept = {domain for domain, _, _, _ in _stored(store)}
    assert result["removed_unlisted"] > 0 and result["removed_replaced"] == 0
    assert _grade.stored_bytes() <= 150 * 1024 and result["over"] is False
    assert set(listed) <= kept and "asked-00.example" not in kept and "asked-59.example" in kept
    assert {name: _grade.history_all(name) for name in listed} == history
    assert _grade.store_version() != version           # the lists hear about it

    # 3. Still too much with only listed sites left: replaced checks go, oldest first; the newest never.
    monkeypatch.setattr(_grade, "max_stored_bytes", lambda: 70 * 1024)
    result = _grade.prune()
    rows = _stored(store)
    assert result["removed_replaced"] > 0
    assert all(_grade.latest(name)["grade"] == "A" for name in listed)
    assert not [1 for _, when, _, _ in rows if when.startswith("2026-12-01")]
    # 4. A ceiling smaller than the newest check of every listed site removes nothing more, and says so.
    monkeypatch.setattr(_grade, "max_stored_bytes", lambda: 8 * 1024)
    result = _grade.prune()
    assert result["over"] is True and result["backlog"] is False
    assert all(len(_grade.latest(name)["summaries"]["cryptographer"]) == 3000 for name in listed)
    assert len(_stored(store)) == 20


def test_nothing_is_removed_when_a_list_cannot_be_read(store, monkeypatch):
    tranco.store(["site-0001.example"], "TEST")
    for i in range(40):
        _grade_it(f"asked-{i:02d}.example", "C", f"2026-12-10T00:{i:02d}:00Z", pad=3000)
    monkeypatch.setattr(_grade, "max_stored_bytes", lambda: 40 * 1024)

    def broken():
        raise RuntimeError("list unavailable")

    monkeypatch.setattr(tranco, "domains", broken)
    with pytest.raises(RuntimeError):
        _grade.prune()
    assert len(_stored(store)) == 40


def test_a_large_table_is_measured_from_a_sample(store, monkeypatch):
    monkeypatch.setattr(_grade, "_EXACT_BELOW", 50)
    monkeypatch.setattr(_grade, "_SAMPLE_ROWS", 40)
    for i in range(200):
        _grade_it(f"asked-{i:03d}.example", "C", f"2026-12-10T{i // 60:02d}:{i % 60:02d}:00Z", pad=1000)
    with sqlite3.connect(str(store)) as conn:
        exact = conn.execute("SELECT SUM(LENGTH(result_json)) + 200 * COUNT(*) FROM public_grade_checks").fetchone()[0]
    assert abs(_grade.stored_bytes() - exact) <= exact * 0.05


def test_the_server_builds_the_lists_and_prunes_the_stored_checks_by_itself(store, monkeypatch):
    import app as application

    called, warmed = threading.Event(), threading.Event()
    monkeypatch.setattr(_grade, "prune", lambda: called.set() or {"backlog": False})
    monkeypatch.setattr(not_ready, "warm", lambda: warmed.set() or {})
    monkeypatch.setenv("MORROW_PUBLIC_LISTS_REBUILD_SECONDS", "30")
    monkeypatch.setenv("MORROW_AUTH_MODE", "header")
    with TestClient(application.app, raise_server_exceptions=False) as client:
        assert client.get("/healthz").status_code == 200
        assert called.wait(20), "the maintenance loop never asked for the stored checks to be pruned"
        assert warmed.is_set(), "the public lists were not built as the server started"
