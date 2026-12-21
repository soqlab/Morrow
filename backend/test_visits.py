"""Anonymous visit counts and the owner's numbers (services/visits.py, routers/owner_numbers.py)."""

import json
import os
import pathlib
import uuid
from types import SimpleNamespace

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import pytest
from fastapi.testclient import TestClient

import db_feature_store as store
from services import visits

KEY = "k" * 40
CHROME = "Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36"
PAGE = {"user-agent": CHROME, "sec-fetch-dest": "document", "accept": "text/html"}
STATIC = pathlib.Path(__file__).parent / "static"


@pytest.fixture()
def client(monkeypatch, tmp_path):
    # Other tests load pages too, and the background writer may be storing those counts right now. Wait
    # for it and drop what is left before switching databases, or they land in this test's own.
    with visits._flush_lock:
        visits._counts.clear()
        visits._seen.clear()
        monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "visits.db"))
        # On PostgreSQL (CI, and the live site) every test shares one database: start from no counts.
        visits.init_tables()
        with store.feature_conn() as conn:
            conn.execute("DELETE FROM visit_daily")
            conn.execute("DELETE FROM visit_seen")
            conn.commit()
    monkeypatch.setenv("MORROW_MONITOR_KEY", KEY)
    import app as application

    monkeypatch.setattr(application, "AUTH_REQUIRED", True)
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    visits._clicks["by"].clear()
    with TestClient(application.app) as c:
        yield c
    visits._counts.clear()
    visits._seen.clear()


def numbers(client, **params):
    r = client.get("/api/owner/numbers", headers={"X-Monitor-Key": KEY, "user-agent": "curl/8"}, params=params)
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    return r.json()


def click(client, page, label, **headers):
    sent = {"user-agent": CHROME, "origin": "http://testserver", **headers}
    return client.post("/api/public/click", content=json.dumps({"p": page, "c": label}), headers=sent)


def test_views_visitors_referrers_and_devices(client):
    for path in ("/simple", "/simple", "/pricing"):
        assert client.get(path, headers={**PAGE, "referer": "https://www.news.example.com/story?id=7"}).status_code == 200
    client.get("/simple", headers={**PAGE, "user-agent": "Mozilla/5.0 (iPhone) Mobile Safari"})
    client.get("/simple", headers={**PAGE, "referer": "http://testserver/pricing"})
    client.get("/simple", headers={**PAGE, "user-agent": "Googlebot/2.1"})
    client.get("/simple", headers={**PAGE, "sec-purpose": "prefetch"})
    client.get("/ui/simple.js", headers=PAGE)
    body = numbers(client, days=7)
    day = body["days"][-1]
    assert (day["views"], day["visitors"], day["bots"]) == (5, 2, 1)
    assert dict(body["pages"]) == {"/simple": 4, "/pricing": 1}
    assert dict(body["referrers"]) == {"news.example.com": 3}
    assert dict(body["devices"]) == {"computer": 4, "phone": 1}
    # Before counting began a day is unknown, not zero.
    assert body["counting_since"] == day["day"] and body["days"][0]["views"] is None


def test_the_site_that_was_looked_up_is_never_kept(client):
    client.get("/secret-client.example", headers=PAGE)
    click(client, "/secret-client.example", "Fix secret-client.example now")
    click(client, "/simple", "Write to jo@secret-client.example 42")
    body = numbers(client)
    assert dict(body["pages"]) == {"/{domain}": 1}
    assert dict(body["clicks"]) == {"/{domain} · Fix [site] now": 1, "/simple · Write to [email] #": 1}
    with store.feature_conn() as conn:
        stored = str([tuple(r) for t in ("visit_daily", "visit_seen") for r in conn.execute(f"SELECT * FROM {t}").fetchall()])
    assert "secret" not in stored and "testclient" not in stored and "Chrome" not in stored


def test_a_click_says_nothing_and_leaves_no_request_record(client, monkeypatch):
    r = click(client, "/simple", "Check")
    assert r.status_code == 204 and r.content == b"" and "set-cookie" not in r.headers
    click(client, "/simple", "Check", origin="https://evil.example")
    click(client, "/simple", "Check", **{"sec-gpc": "1"})
    click(client, "/simple", "Check", dnt="1")
    click(client, "/estate", "Acme Bank mainframe")
    click(client, "/simple", "x" * 900)
    client.post("/api/public/click", content=b"\xff not json", headers={"user-agent": CHROME, "origin": "http://testserver"})
    assert dict(numbers(client)["clicks"]) == {"/simple · Check": 1}
    import app as application
    assert not [e for e in application._TRAFFIC_EVENTS if "click" in e["path"]]
    visits._clicks["by"].clear()
    monkeypatch.setattr(visits, "time", SimpleNamespace(time=lambda: 600.0))  # one minute, however slow the machine
    for _ in range(visits.CLICKS_PER_MINUTE + 20):
        click(client, "/simple", "Again")
    assert dict(numbers(client)["clicks"])["/simple · Again"] == visits.CLICKS_PER_MINUTE


def test_privacy_signals_leave_only_the_page_view(client):
    client.get("/simple", headers={**PAGE, "sec-gpc": "1", "referer": "https://news.example.com/"})
    body = numbers(client)
    assert (body["days"][-1]["views"], body["days"][-1]["visitors"]) == (1, 0) and body["referrers"] == []


def test_checks_from_people_and_from_programs():
    visits._counts.clear()
    visits._seen.clear()
    args = ("/api/public/grade/a.example", "/api/public/grade/{domain}", "GET", 200, "application/json")
    visits.count_response(*args, {"user-agent": CHROME, "sec-fetch-site": "same-origin"}, "192.0.2.1")
    visits.count_response(*args, {"user-agent": CHROME}, "192.0.2.1")
    visits.count_response(*args, {"user-agent": "curl/8"}, "192.0.2.1")
    kinds = {k[1]: n for k, n in visits._counts.items()}
    assert kinds == {"checks": 1, "api_checks": 2} and {s[1] for s in visits._seen} == {"checker"}
    visits._counts.clear()
    visits._seen.clear()


def test_a_day_ends_as_a_number_and_its_hashes_are_gone(client, monkeypatch):
    monkeypatch.setattr(visits, "today", lambda: "2026-12-20")
    a, b = (visits.visitor_hash(d, "192.0.2.1", CHROME) for d in ("2026-12-20", "2026-12-21"))
    assert a != b
    visits._see("2026-12-20", "visitor", a)
    visits._see("2026-12-20", "visitor", b)
    visits.flush()
    monkeypatch.setattr(visits, "today", lambda: "2026-12-21")
    for _ in range(2):  # closing a day twice must not count it twice
        visits._add("2026-12-21", "views", "/")
        visits.flush()
    with store.feature_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM visit_seen").fetchone()[0] == 0
        assert conn.execute("SELECT n FROM visit_daily WHERE kind='visitors'").fetchone()[0] == 2


def test_a_failed_write_is_kept_and_names_are_capped(client, monkeypatch):
    real = store.feature_conn
    visits._add("2026-12-21", "clicks", "one")
    monkeypatch.setattr(store, "feature_conn", lambda: (_ for _ in ()).throw(OSError("down")))
    visits.flush()
    assert visits._counts[("2026-12-21", "clicks", "one")] == 1
    monkeypatch.setattr(store, "feature_conn", real)
    monkeypatch.setattr(visits, "MAX_NAMES", 3)
    for i in range(9):
        visits._add("2026-12-21", "clicks", f"name {i}")
    visits.flush()
    with store.feature_conn() as conn:
        rows = dict(tuple(r) for r in conn.execute("SELECT name, n FROM visit_daily WHERE kind='clicks'").fetchall())
    assert sum(rows.values()) == 10 and len(rows) <= 4 and "(other)" in rows


def test_the_numbers_open_only_with_their_own_key(client, monkeypatch):
    assert client.get("/api/owner/numbers").status_code == 401
    assert client.get("/api/owner/numbers", headers={"X-Monitor-Key": "wrong"}).status_code == 401
    assert client.get("/platform/logins", headers={"X-Monitor-Key": KEY, "X-Platform-Key": KEY}).status_code in (401, 403, 503)
    for weak in ("", "short"):
        monkeypatch.setenv("MORROW_MONITOR_KEY", weak)
        assert client.get("/api/owner/numbers", headers={"X-Monitor-Key": weak}).status_code == 404


def test_accounts_and_sign_ins(client):
    import app as application
    from services import auth_issuer, security_journal
    user_id = uuid.uuid4().hex  # the accounts and the sign-in journal can hold other tests' rows
    name = "Jo " + user_id[:8]
    with application._db() as db:
        auth_issuer.create_passkey_user(db, user_id, "", full_name=name, role="admin", org_id="org-alpha")
        db.commit()
    security_journal.record_auth("login.failure", method="passkey", source_ip="192.0.2.9", user_agent=CHROME, status_code=401)
    security_journal.record_auth("login.success", user={"id": user_id, "org_id": "org-alpha", "role": "admin"},
                                 method="passkey", source_ip="192.0.2.9", user_agent=CHROME)
    body = numbers(client)
    mine = next(a for a in body["accounts"] if a["name"] == name)
    assert (mine["signins"], mine["days_signed_in"]) == (1, 1)
    assert body["days"][-1]["signins"] >= 1 and body["days"][-1]["signups"] >= 1
    assert [(s["who"], s["ok"], s["browser"]) for s in body["signins"][:2]] == [(name, True, "Chrome"), ("", False, "Chrome")]
    assert "192.0.2.9" not in json.dumps(body)


def test_the_page_script_and_the_privacy_page_agree():
    script = (STATIC / "feel.js").read_text(encoding="utf-8")
    assert "/api/public/click" in script and "globalPrivacyControl" in script and "doNotTrack" in script
    privacy = (STATIC / "privacy.html").read_text(encoding="utf-8")
    assert 'id="counts"' in privacy and "Global Privacy Control" in privacy and "400 days" in privacy
    assert visits.KEEP_DAYS == 400
