"""The mail probe relay (mail_relay_server.py) and the main service's side of it (services/mail_relay.py).

No mail server and no outside host is ever contacted: the relay's measurement is a fake, or the real
measure_mx over a scripted fake socket; HTTP is Starlette's test client, or a server on 127.0.0.1. An
autouse fixture makes any connection that is not to this machine a test failure. The "public" address
used throughout (PUBLIC) is only ever handed to those fakes.
"""

import http.server
import ipaddress
import json
import logging
import os
import socket
import threading
import time
from urllib.parse import urlsplit

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import pytest
from starlette.testclient import TestClient

import mail_relay_server as server
from services import alert_routing as _alert_routing
from services import domain_check as dc
from services import mail_relay as proto
from services import org_rate_limits as _limits
from services import public_check as _check
from services import public_grade as _grade
from test_domain_check import BANNER, EHLO_PLAIN, EHLO_TLS, MAIL_DNS, READY, FakeDns, FakeSock, server_hello

SECRET = "relay-test-secret-0123456789abcdefghij"      # 38 characters; a test value, used nowhere else
PUBLIC = "93.184.216.34"                                # a public-range address; never connected to
HOST = "mx.example.net"
BACKEND = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(BACKEND)
_real_create_connection = socket.create_connection


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "relay.db"))
    monkeypatch.setenv("MORROW_FEATURE_STORE_BACKEND", "sqlite")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_IP_SALT", "test-salt")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "")
    for name in ("MORROW_PUBLIC_MAIL_CHECK", "MORROW_PUBLIC_MAIL_EHLO_NAME", "MORROW_PUBLIC_MAIL_TIMEOUT",
                 proto.URL_ENV, proto.SECRET_ENV, proto.TIMEOUT_ENV, server.PER_MINUTE_ENV,
                 server.CONCURRENCY_ENV, server.HOST_ENV, server.PORT_ENV, server.TLS_CERT_ENV,
                 server.TLS_KEY_ENV, "REDIS_URL", "CELERY_BROKER_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(_grade, "own_addresses", lambda: frozenset({"192.0.2.250"}))

    def only_this_machine(address, *args, **kwargs):
        assert address[0] in ("127.0.0.1", "localhost", "::1"), f"a test tried to connect to {address}"
        return _real_create_connection(address, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", only_this_machine)
    for mod in (_check, _grade, dc):
        mod._TABLES_READY.clear()
    _limits.reset()
    dc._egress.update(state="untested", checked_at="", detail="", target="", at=0.0)
    proto._last.update(state="unused", at="", detail="")
    yield
    for mod in (_check, _grade, dc):
        mod._TABLES_READY.clear()
    _limits.reset()


# ── fakes and helpers ────────────────────────────────────────────────────────


def measured(status="pq", group="X25519MLKEM768"):
    """A measure_mx stand-in that records its calls and answers as measure_mx would."""
    calls = []

    def measure(host, address, timeout, helo):
        calls.append({"host": host, "address": address, "timeout": timeout, "helo": helo})
        pq = status == "pq"
        return {"host": host, "address": address, "status": status, "connections": 2, "starttls": True,
                "extensions": ["STARTTLS", "SIZE"], "banner": "mx.example.net ESMTP ready",
                "key_exchange": group, "key_exchange_family": "pq_hybrid" if pq else "classical",
                "post_quantum": pq, "key_exchange_observed": True, "tls_version": "1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "chain": {"certificates": [{"subject": "CN=mx.example.net", "issuer": "CN=Example CA",
                                            "key": "EC / secp256r1", "not_after": "2027-06-01T00:00:00Z"}],
                          "leaf": {"key_type": "EC", "key_bits": 256, "issuer": "CN=Exämple CA",
                                   "days_until_expiry": 150}, "p256_ca": None}}

    measure.calls = calls
    return measure


def make(measure=None, now=None, **kwargs):
    relay = server.Relay(SECRET, measure=measure or measured(), clock=(lambda: now[0]) if now else time.time,
                         own=lambda: frozenset({"192.0.2.250"}), **kwargs)
    return relay, TestClient(server.create_app(relay))


def ask(client, host=HOST, address=PUBLIC, helo="morrow.test", secret=SECRET, at=None, body=None, headers=None):
    """One signed POST /probe, as the main service sends it."""
    raw = body if body is not None else proto.build_request(host, address, helo)
    stamp = str(int(time.time() if at is None else at))
    signed = {proto.TIMESTAMP_HEADER: stamp, proto.SIGNATURE_HEADER: "v1=" + proto.sign_request(secret, stamp, raw),
              "Content-Type": "application/json"}
    signed.update(headers or {})
    return client.post(proto.PROBE_PATH, content=raw, headers=signed)


def through(client):
    """services.mail_relay's transport, pointed at a test client instead of the network."""
    def post(url, headers, body, timeout):
        got = client.post(urlsplit(url).path, content=body, headers=dict(headers))
        return got.status_code, dict(got.headers), got.content
    return post


def configure(monkeypatch, url="https://relay.example.org", secret=SECRET):
    monkeypatch.setenv(proto.URL_ENV, url)
    monkeypatch.setenv(proto.SECRET_ENV, secret)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# ── the relay: who may ask ───────────────────────────────────────────────────


def test_a_signed_request_is_measured_and_the_answer_is_signed():
    measure = measured()
    relay, client = make(measure)
    raw = proto.build_request(HOST, PUBLIC, "morrow.test")
    got = ask(client, body=raw)
    assert got.status_code == 200 and got.headers["cache-control"] == "no-store"
    result = got.json()["result"]
    assert result["status"] == "pq" and result["key_exchange"] == "X25519MLKEM768" and result["address"] == PUBLIC
    assert result["chain"]["leaf"]["issuer"] == "CN=Exämple CA"          # certificate names keep their script
    assert measure.calls == [{"host": HOST, "address": PUBLIC, "timeout": dc.mail_timeout(), "helo": "morrow.test"}]
    stamp_sig = proto.sign_request(SECRET, got.request.headers[proto.TIMESTAMP_HEADER], raw)
    assert got.headers[proto.SIGNATURE_HEADER] == "v1=" + proto.sign_response(SECRET, stamp_sig, got.content)


@pytest.mark.parametrize("change", ["wrong_secret", "no_signature", "no_timestamp", "malformed", "other_body",
                                    "other_time"])
def test_a_request_without_a_valid_signature_is_refused_and_nothing_is_measured(change):
    measure = measured()
    relay, client = make(measure)
    raw = proto.build_request(HOST, PUBLIC, "morrow.test")
    stamp = str(int(time.time()))
    good = "v1=" + proto.sign_request(SECRET, stamp, raw)
    headers = {proto.TIMESTAMP_HEADER: stamp, proto.SIGNATURE_HEADER: good}
    if change == "wrong_secret":
        headers[proto.SIGNATURE_HEADER] = "v1=" + proto.sign_request("another-secret-of-thirty-two-chars!!", stamp, raw)
    elif change == "no_signature":
        del headers[proto.SIGNATURE_HEADER]
    elif change == "no_timestamp":
        del headers[proto.TIMESTAMP_HEADER]
    elif change == "malformed":
        headers[proto.SIGNATURE_HEADER] = good[3:]                        # the digest without its "v1="
    elif change == "other_body":
        raw = proto.build_request("mx.other.example", PUBLIC, "morrow.test")   # signed for a different body
    elif change == "other_time":
        headers[proto.TIMESTAMP_HEADER] = str(int(stamp) + 1)             # signed for a different second
    got = client.post(proto.PROBE_PATH, content=raw, headers=headers)
    assert got.status_code == 401 and got.json() == {"error": "unauthorized"}
    assert proto.SIGNATURE_HEADER.lower() not in got.headers and measure.calls == []


def test_a_stale_or_future_timestamp_is_refused_even_when_signed():
    now = [1_800_000_000.0]
    measure = measured()
    relay, client = make(measure, now=now)
    assert ask(client, at=now[0] - proto.WINDOW - 1).status_code == 401
    assert ask(client, at=now[0] + proto.WINDOW + 1).status_code == 401
    assert measure.calls == []
    assert ask(client, at=now[0] - proto.WINDOW + 1).status_code == 200


def test_the_same_request_is_acted_on_once():
    now = [1_800_000_000.0]
    measure = measured()
    relay, client = make(measure, now=now)
    raw = proto.build_request(HOST, PUBLIC, "morrow.test")
    assert ask(client, at=now[0], body=raw).status_code == 200
    assert ask(client, at=now[0], body=raw).status_code == 401           # a recorded copy, replayed
    assert len(measure.calls) == 1
    now[0] += 30
    assert ask(client, at=now[0] - 30, body=raw).status_code == 401      # still inside the window: still refused
    now[0] += 2 * proto.WINDOW
    assert ask(client, at=now[0] - 30 - 2 * proto.WINDOW, body=raw).status_code == 401   # and now it is stale
    assert len(relay._seen) <= 1 and len(measure.calls) == 1


def test_authentication_reasons_are_distinct_for_the_log_and_compared_in_constant_time(monkeypatch):
    relay, _client = make()
    raw = b"{}"
    stamp = str(int(time.time()))
    assert relay.authenticate(stamp, "", raw) == "no signature"
    assert relay.authenticate("١٢٣", "v1=" + "0" * 64, raw) == "no signature"       # not ASCII digits
    assert relay.authenticate(stamp, "v1=" + "0" * 64, raw) == "bad signature"
    good = "v1=" + proto.sign_request(SECRET, stamp, raw)
    compared = []
    real = proto.hmac.compare_digest
    monkeypatch.setattr(proto.hmac, "compare_digest", lambda a, b: compared.append(1) or real(a, b))
    assert relay.authenticate(stamp, good, raw) == "" and compared == [1]
    assert relay.authenticate(stamp, good, raw) == "replayed"


# ── the relay: what it will connect to ───────────────────────────────────────


@pytest.mark.parametrize("address,word", [
    ("10.0.0.5", "private"), ("192.168.1.10", "private"), ("127.0.0.1", "loopback"), ("::1", "loopback"),
    ("169.254.169.254", "link-local"), ("100.64.0.1", "carrier-grade"), ("0.0.0.0", "unspecified"),
    ("::ffff:10.0.0.5", "private"), ("64:ff9b::a00:5", "private"), ("192.0.2.250", "own address"),
    ("224.0.0.1", "multicast"),
])
def test_the_relay_refuses_addresses_that_are_not_public_whatever_the_caller_vetted(address, word):
    measure = measured()
    relay, client = make(measure)
    got = ask(client, address=str(ipaddress.ip_address(address)))       # the form this Python writes it in
    assert got.status_code == 200
    result = got.json()["result"]
    assert result["status"] == "refused" and word in result["reason"] and result["address"] == ""
    assert measure.calls == []


def test_the_request_cannot_name_a_port_or_anything_else():
    measure = measured()
    relay, client = make(measure)
    for extra in ({"port": 22}, {"timeout": 600}, {"url": "http://127.0.0.1/"}):
        body = json.loads(proto.build_request(HOST, PUBLIC, "morrow.test"))
        body.update(extra)
        assert ask(client, body=json.dumps(body).encode()).status_code == 400
    for field, value in (("host", "mx.example.net:22"), ("host", "MX.example.net"), ("host", "localhost"),
                         ("host", "10.0.0.1"), ("address", "mx.example.net"), ("address", PUBLIC + ":22"),
                         ("address", "093.184.216.034"), ("address", "fe80::1%eth0"), ("helo", "a b\r\nRSET"),
                         ("helo", ""), ("helo", "morrow.test\n"), ("host", "mx.example.net\n"),
                         ("nonce", "short"), ("nonce", "0" * 32 + "\n"), ("v", 2), ("v", True)):
        body = json.loads(proto.build_request(HOST, PUBLIC, "morrow.test"))
        body[field] = value
        assert ask(client, body=json.dumps(body).encode()).status_code == 400, (field, value)
    assert ask(client, body=b"not json").status_code == 400
    assert ask(client, body=b"[1, 2]").status_code == 400
    assert measure.calls == []


def test_every_connection_goes_to_port_25_of_the_vetted_address(monkeypatch):
    opened = []

    def connect(target, timeout=None):
        opened.append(target)
        return FakeSock(BANNER, [EHLO_PLAIN, b""])

    monkeypatch.setattr(socket, "create_connection", connect)
    relay, client = make(measure=dc.measure_mx)
    result = ask(client, helo="check.morrow.test").json()["result"]
    assert opened == [(PUBLIC, 25)] and dc.SMTP_PORT == 25
    assert result["status"] == "no_starttls" and result["connections"] == 1


def test_the_relay_says_the_callers_ehlo_name_unless_it_has_its_own(monkeypatch):
    socks = []

    def connect(target, timeout=None):
        socks.append(FakeSock(BANNER, [EHLO_TLS, READY, server_hello(0x11EC)]))
        return socks[-1]

    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(dc, "smtp_certificate", lambda address, host, timeout, helo, connect=None: {
        "tls_version": "1.3", "cipher": "TLS_AES_256_GCM_SHA384", "chain": {}, "reason": ""})
    relay, client = make(measure=dc.measure_mx)
    result = ask(client, helo="check.morrow.test").json()["result"]
    assert result["status"] == "pq" and result["key_exchange"] == "X25519MLKEM768" and result["connections"] == 2
    assert socks[0].sent[0] == b"EHLO check.morrow.test\r\n" and socks[0].sent[1] == b"STARTTLS\r\n"
    assert not any(word in b"".join(socks[0].sent) for word in (b"MAIL FROM", b"RCPT", b"DATA"))
    monkeypatch.setenv("MORROW_PUBLIC_MAIL_EHLO_NAME", "relay.morrow.test")
    ask(client, helo="check.morrow.test")
    assert socks[1].sent[0] == b"EHLO relay.morrow.test\r\n"


def test_the_relays_own_opt_out_list_is_honoured(monkeypatch):
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "example.net, other.example")
    measure = measured()
    relay, client = make(measure)
    result = ask(client).json()["result"]
    assert result["status"] == "skipped" and measure.calls == []
    assert server.opted_out("mx.example.net") == "example.net" and server.opted_out("mx.example.org") == ""


# ── the relay: how much ──────────────────────────────────────────────────────


def test_the_per_minute_cap_answers_429_and_frees_up_after_a_minute():
    now = [1_800_000_000.0]
    measure = measured()
    relay, client = make(measure, now=now, per_minute_cap=2)
    assert ask(client, at=now[0]).status_code == 200 and ask(client, at=now[0]).status_code == 200
    third = ask(client, at=now[0])
    assert third.status_code == 429 and third.json() == {"error": "rate_limited"} and int(third.headers["retry-after"]) >= 1
    assert len(measure.calls) == 2
    now[0] += 61
    assert ask(client, at=now[0]).status_code == 200


def test_unsigned_requests_do_not_spend_the_cap():
    measure = measured()
    relay, client = make(measure, per_minute_cap=1)
    for _ in range(5):
        assert client.post(proto.PROBE_PATH, content=b"{}").status_code == 401
    assert ask(client).status_code == 200


def test_the_concurrency_cap_refuses_rather_than_queues():
    entered, release = threading.Event(), threading.Event()

    def slow(host, address, timeout, helo):
        entered.set()
        assert release.wait(10)
        return {"host": host, "address": address, "status": "unreachable", "connections": 1, "starttls": None,
                "extensions": [], "banner": "", "key_exchange": "", "key_exchange_family": "", "post_quantum": False,
                "key_exchange_observed": False, "reason": "no connection on port 25: timed out"}

    relay, client = make(slow, slots=1)
    first = {}
    worker = threading.Thread(target=lambda: first.update(got=relay.answer(
        {"host": HOST, "address": PUBLIC, "helo": "morrow.test"})))
    worker.start()
    try:
        assert entered.wait(10)
        with pytest.raises(server.Busy):
            relay.answer({"host": "mx2.example.net", "address": PUBLIC, "helo": "morrow.test"})
        busy = ask(client, host="mx2.example.net")
        assert busy.status_code == 429 and busy.json() == {"error": "busy"}
    finally:
        release.set()
        worker.join(10)
    assert first["got"]["status"] == "unreachable"
    assert ask(client, host="mx2.example.net").status_code == 200       # the slot was given back


def test_request_bodies_and_answers_are_bounded():
    measure = measured()
    relay, client = make(measure)
    big = b'{"pad":"' + b"x" * 4000 + b'"}'
    assert ask(client, body=big).status_code == 413 and measure.calls == []

    def chatty(host, address, timeout, helo):
        out = measured()(host, address, timeout, helo)
        out.update(banner="b" * 5000, extensions=["E" * 500] * 400, cipher="c" * 500)
        return out

    relay, client = make(chatty)
    got = ask(client)
    result = got.json()["result"]
    assert len(got.content) < proto.MAX_RESPONSE_BYTES
    assert len(result["banner"]) == 160 and len(result["extensions"]) == 40 and len(result["cipher"]) == 80

    def wrong(host, address, timeout, helo):
        return {"host": host, "address": address, "status": "pq", "connections": 2, "secret": "leak"}

    relay, client = make(wrong)
    assert ask(client).status_code == 500                                # an unknown field never leaves


def test_only_the_host_and_the_outcome_are_logged(caplog):
    caplog.set_level(logging.INFO, logger="mail_relay")
    relay, client = make()
    raw = proto.build_request(HOST, PUBLIC, "morrow.test")
    got = ask(client, body=raw)
    client.post(proto.PROBE_PATH, content=raw, headers={proto.TIMESTAMP_HEADER: "1",
                                                        proto.SIGNATURE_HEADER: "v1=" + "a" * 64})
    text = caplog.text
    assert "mail relay: mx.example.net pq" in text and "refused 1 unauthenticated request" in text
    nonce = json.loads(raw)["nonce"]
    for private in (SECRET, nonce, got.headers[proto.SIGNATURE_HEADER], "a" * 64, PUBLIC):
        assert private not in text


def test_healthz_says_ok_and_nothing_else_is_served():
    relay, client = make()
    assert client.get("/healthz").text == "ok\n"
    assert client.get(proto.PROBE_PATH).status_code == 405
    for path in ("/", "/docs", "/openapi.json", "/probe/x"):
        assert client.get(path).status_code == 404


# ── the relay: starting ──────────────────────────────────────────────────────


@pytest.mark.parametrize("secret", ["", "   ", "short", "x" * 31])
def test_the_relay_does_not_start_without_a_long_enough_secret(monkeypatch, capsys, secret):
    with pytest.raises(server.ConfigError):
        server.Relay(secret)
    monkeypatch.setenv(proto.SECRET_ENV, secret)
    with pytest.raises(server.ConfigError):
        server.create_app()
    served = []
    assert server.main([], serve=lambda *a, **k: served.append(1), egress=dict) == 2
    assert served == [] and "not starting" in capsys.readouterr().err


def test_main_serves_on_loopback_by_default_and_never_prints_the_secret(monkeypatch, capsys, caplog):
    monkeypatch.setenv(proto.SECRET_ENV, SECRET)
    served = []
    tested = threading.Event()

    def egress():
        tested.set()
        return {"state": "blocked", "detail": "timed out"}

    caplog.set_level(logging.INFO, logger="mail_relay")
    assert server.main([], serve=lambda app, **k: served.append((app, k)), egress=egress) == 0
    assert tested.wait(10)
    app, options = served[0]
    assert options["host"] == "127.0.0.1" and options["port"] == 8025 and options["access_log"] is False
    assert options["ssl_certfile"] is None and isinstance(app.state.relay, server.Relay)
    out = capsys.readouterr()
    assert SECRET not in out.out + out.err + caplog.text
    assert server.main(["--check-config"], serve=lambda *a, **k: pytest.fail("served")) == 0
    monkeypatch.setenv(server.TLS_CERT_ENV, "/etc/relay/cert.pem")          # a certificate without its key
    assert server.main([], serve=lambda *a, **k: pytest.fail("served")) == 2


# ── the main service: settings ───────────────────────────────────────────────


@pytest.mark.parametrize("url,ok", [
    ("https://relay.example.org", True), ("https://relay.example.org:8443/mail", True),
    ("http://localhost:8025", True), ("http://127.0.0.1:8025", True), ("http://[::1]:8025", True),
    ("http://relay.example.org", False), ("http://10.0.0.5:8025", False), ("ftp://relay.example.org", False),
    ("relay.example.org", False), ("https://user:pw@relay.example.org", False),
    ("https://relay.example.org/?secret=x", False), ("https://relay.example.org:port", False), ("", False),
])
def test_only_https_or_localhost_relay_addresses_are_accepted(monkeypatch, url, ok):
    assert (proto.url_problem(url) == "") is ok
    monkeypatch.setenv(proto.URL_ENV, url)
    monkeypatch.setenv(proto.SECRET_ENV, SECRET)
    assert proto.usable() is ok
    if not ok:
        with pytest.raises(proto.RelayError):
            proto.measure(HOST, PUBLIC, "morrow.test", post=lambda *a: pytest.fail("called an unusable relay"))


def test_a_half_or_badly_configured_relay_is_not_used_and_health_says_why(monkeypatch):
    assert proto.usable() is False and proto.status() == {} and proto.problem() == ""
    monkeypatch.setenv(proto.URL_ENV, "https://relay.example.org")
    assert proto.usable() is False and "SECRET is not set" in proto.status()["problem"]
    monkeypatch.setenv(proto.SECRET_ENV, "too-short")
    assert proto.usable() is False and "shorter than 32" in proto.status()["problem"]
    monkeypatch.setenv(proto.SECRET_ENV, SECRET)
    state = proto.status()
    assert proto.usable() is True and state == {"usable": True, "problem": "", "host": "relay.example.org",
                                                "last_call": {"state": "unused", "at": "", "detail": ""}}
    assert SECRET not in json.dumps(state)
    monkeypatch.setenv(proto.URL_ENV, "http://relay.example.org")
    monkeypatch.setattr(proto, "_post", lambda *a: pytest.fail("called a relay over plain http"))
    mail = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), fetch_policy=_policy(),
                        egress=lambda: {"state": "blocked", "detail": "timed out"})
    assert mail["smtp"] == {"measured": False, "why": "switched_off", "port_25": {"state": "blocked", "detail": "timed out"}}


# ── the main service: asking, and every way it can go wrong ──────────────────


def _policy(mode="enforce"):
    return lambda domain, deadline: {"fetched": True, "version": "STSv1", "mode": mode, "mx": [], "max_age": 1}


def test_the_round_trip_returns_what_the_relay_measured(monkeypatch):
    configure(monkeypatch)
    measure = measured()
    relay, client = make(measure)
    result = proto.measure(HOST, PUBLIC, "morrow.test", post=through(client))
    assert result == proto.bounded_result(measured()(HOST, PUBLIC, 6.0, "morrow.test"), HOST, PUBLIC)
    assert list(result)[:4] == ["host", "address", "status", "connections"]
    assert proto.status()["last_call"]["state"] == "ok"
    out = dc.probe_mx(HOST, resolve=lambda h: (PUBLIC, ""), relay=lambda h, a, helo: proto.measure(h, a, helo, post=through(client)))
    assert out["status"] == "pq" and out["via"] == "relay" and out["address"] == PUBLIC
    assert measure.calls[-1]["helo"] == dc.ehlo_name()


def test_the_main_service_vets_and_opts_out_before_it_asks_the_relay(monkeypatch):
    configure(monkeypatch)
    monkeypatch.setattr(proto, "_post", lambda *a: pytest.fail("asked the relay"))
    monkeypatch.setattr(_alert_routing, "resolve_host", lambda host, port: ["10.0.0.5"])
    assert dc.probe_mx(HOST)["status"] == "refused"
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "example.net")
    assert dc.probe_mx(HOST)["status"] == "skipped"


def _mail_via(monkeypatch, post):
    monkeypatch.setattr(proto, "_post", post)
    monkeypatch.setattr(_alert_routing, "resolve_host", lambda host, port: [PUBLIC])
    return dc.mail_part("example.com", "", FakeDns(MAIL_DNS), fetch_policy=_policy(),
                        egress=lambda: pytest.fail("the local port-25 test is not what decides this"))


def test_with_a_relay_the_mail_row_is_measured_and_says_where_from(monkeypatch):
    configure(monkeypatch)
    relay, client = make(measured())
    mail = _mail_via(monkeypatch, through(client))
    assert mail["smtp"]["measured"] is True and mail["smtp"]["via"] == "relay"
    assert [h["status"] for h in mail["smtp"]["hosts"]] == ["pq", "pq"]
    row = dc.mail_verdict(mail)
    assert row["tone"] == "good" and "X25519MLKEM768" in row["headline"]
    facts = dict(dc.mail_facts(mail))
    assert facts["Measured from"] == dc.RELAY_FACT and "Port 25 from Morrow" not in facts
    assert "X25519MLKEM768" in facts["aspmx.l.google.com"]


def _not_measured(mail):
    """The mail row for a relay that failed: 'not measured', with the reason, and no verdict on the encryption."""
    assert mail["smtp"]["measured"] is False and mail["smtp"]["why"] == "relay_unavailable"
    assert all(h["status"] == "relay_failed" and not h.get("key_exchange") for h in mail["smtp"]["hosts"])
    row = dc.mail_verdict(mail)
    assert row["tone"] == "unknown" and row["label"] == "Not measured"
    assert "did not give a usable answer" in row["headline"]
    for word in ("post-quantum", "classical", "x25519", "unencrypted"):
        assert word not in row["headline"].lower()
    facts = dict(dc.mail_facts(mail))
    assert facts["Measured from"] == dc.RELAY_FAILED_FACT
    return [h["reason"] for h in mail["smtp"]["hosts"]]


def test_a_relay_that_is_down_is_not_measured(monkeypatch):
    configure(monkeypatch, url=f"http://127.0.0.1:{free_port()}")           # nothing listens there
    monkeypatch.setattr(_alert_routing, "resolve_host", lambda host, port: [PUBLIC])
    mail = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), fetch_policy=_policy(), egress=dict)
    reasons = _not_measured(mail)
    assert reasons == ["Morrow's mail probe relay could not be reached"] * 2
    assert "127.0.0.1" not in json.dumps(mail) and proto.status()["last_call"]["state"] == "failed"


def test_a_relay_that_is_slow_is_not_measured(monkeypatch):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)                                                   # accepts, then never answers
    try:
        configure(monkeypatch, url=f"http://127.0.0.1:{listener.getsockname()[1]}")
        monkeypatch.setenv(proto.TIMEOUT_ENV, "1")
        monkeypatch.setattr(_alert_routing, "resolve_host", lambda host, port: [PUBLIC])
        started = time.monotonic()
        mail = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), fetch_policy=_policy(), egress=dict)
        assert time.monotonic() - started < 8
    finally:
        listener.close()
    assert _not_measured(mail) == ["Morrow's mail probe relay did not answer in time"] * 2


class _Garbage(http.server.BaseHTTPRequestHandler):
    answer = (200, {}, b"")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        code, headers, body = type(self).answer
        self.send_response(code)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def garbage_server():
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Garbage)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()
    thread.join(5)


@pytest.mark.parametrize("answer,reason", [
    ((200, {}, b"<html>welcome to nginx</html>"), "not signed"),
    ((200, {}, json.dumps({"result": {"host": HOST, "address": PUBLIC, "status": "pq", "post_quantum": True,
                                      "key_exchange": "X25519MLKEM768", "key_exchange_observed": True}}).encode()),
     "not signed"),                                                      # a plausible answer, without the secret
    ((200, {proto.SIGNATURE_HEADER: "v1=" + "0" * 64}, b'{"result":{}}'), "not signed"),
    ((500, {}, b"oops"), "error (500)"),
    ((429, {}, b'{"error":"rate_limited"}'), "error (429)"),
    ((302, {"Location": "http://127.0.0.1:9/elsewhere"}, b""), "error (302)"),      # redirects are not followed
    ((200, {}, b"x" * (proto.MAX_RESPONSE_BYTES + 10)), "too large"),
])
def test_a_relay_that_answers_with_garbage_is_not_measured(monkeypatch, garbage_server, answer, reason):
    monkeypatch.setattr(_Garbage, "answer", answer)
    configure(monkeypatch, url=garbage_server)
    monkeypatch.setattr(_alert_routing, "resolve_host", lambda host, port: [PUBLIC])
    mail = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), fetch_policy=_policy(), egress=dict)
    reasons = _not_measured(mail)
    assert all(reason in text for text in reasons), reasons


def _signed(result=None, body=None):
    """A transport whose answer carries a valid signature: what only the holder of the secret can send."""
    def post(url, headers, raw, timeout):
        payload = body if body is not None else json.dumps({"result": result}).encode()
        request_signature = proto.signature_value(headers[proto.SIGNATURE_HEADER])
        return 200, {proto.SIGNATURE_HEADER: "v1=" + proto.sign_response(SECRET, request_signature, payload)}, payload
    return post


@pytest.mark.parametrize("result", [
    None, "pq", [], {},
    {"host": "mx.other.example", "address": PUBLIC, "status": "pq"},                       # another host
    {"host": HOST, "address": "198.18.0.1", "status": "unreachable"},                      # another address
    {"host": HOST, "address": PUBLIC, "status": "excellent"},                              # not a status
    {"host": HOST, "address": PUBLIC, "status": "pq"},                                     # a verdict with no facts
    {"host": HOST, "address": PUBLIC, "status": "pq", "post_quantum": True, "key_exchange_observed": True,
     "key_exchange": ""},
    {"host": HOST, "address": PUBLIC, "status": "classical", "post_quantum": True, "key_exchange_observed": True,
     "key_exchange": "x25519"},
    {"host": HOST, "address": PUBLIC, "status": "unreachable", "post_quantum": True},
    {"host": HOST, "address": PUBLIC, "status": "unknown", "banner": 7},                   # the wrong type
    {"host": HOST, "address": PUBLIC, "status": "unknown", "connections": 99},
    {"host": HOST, "address": PUBLIC, "status": "unknown", "html": "<script>alert(1)</script>"},
    {"host": HOST, "address": PUBLIC, "status": "unknown", "chain": {"a": {"b": {"c": {"d": {"e": {"f": 1}}}}}}},
])
def test_a_signed_answer_of_the_wrong_shape_is_refused(monkeypatch, result):
    configure(monkeypatch)
    with pytest.raises(proto.RelayError, match="could not be (used|read)"):
        proto.measure(HOST, PUBLIC, "morrow.test", post=_signed(result))
    out = dc.probe_mx(HOST, resolve=lambda h: (PUBLIC, ""),
                      relay=lambda h, a, helo: proto.measure(h, a, helo, post=_signed(result)))
    assert out["status"] == "relay_failed" and out["via"] == "relay" and out["address"] == PUBLIC
    assert not out.get("post_quantum") and "key_exchange" not in out


def test_an_answer_cannot_be_replayed_for_another_question(monkeypatch):
    configure(monkeypatch)
    relay, client = make(measured())
    kept = []

    def record(url, headers, body, timeout):
        kept.append(through(client)(url, headers, body, timeout))
        return kept[-1]

    assert proto.measure(HOST, PUBLIC, "morrow.test", post=record)["status"] == "pq"
    with pytest.raises(proto.RelayError, match="not signed"):
        proto.measure(HOST, PUBLIC, "morrow.test", post=lambda *a: kept[0])     # yesterday's answer, served again

    def other_secret(url, headers, body, timeout):
        signature = proto.sign_response("another-secret-of-thirty-two-chars!!",
                                        proto.signature_value(headers[proto.SIGNATURE_HEADER]), b"{}")
        return 200, {proto.SIGNATURE_HEADER: "v1=" + signature}, b"{}"

    with pytest.raises(proto.RelayError, match="not signed"):
        proto.measure(HOST, PUBLIC, "morrow.test", post=other_secret)


def test_one_host_failing_at_the_relay_does_not_hide_the_other(monkeypatch):
    configure(monkeypatch)
    relay, client = make(measured("classical", "x25519"))
    good = through(client)
    count = []

    def flaky(url, headers, body, timeout):
        count.append(1)
        if json.loads(body)["host"] == "alt1.aspmx.l.google.com":
            raise ConnectionResetError("reset")
        return good(url, headers, body, timeout)

    mail = _mail_via(monkeypatch, flaky)
    assert mail["smtp"]["measured"] is True and len(count) == 2
    assert sorted(h["status"] for h in mail["smtp"]["hosts"]) == ["classical", "relay_failed"]
    row = dc.mail_verdict(mail)
    assert row["tone"] == "warn" and "aspmx.l.google.com chose x25519" in row["headline"]
    facts = dict(dc.mail_facts(mail))
    assert facts["alt1.aspmx.l.google.com"] == "Morrow's mail probe relay could not be reached"


def test_an_unreachable_mail_server_seen_through_the_relay_reads_as_unreachable(monkeypatch):
    configure(monkeypatch)

    def closed(host, address, timeout, helo):
        return {"host": host, "address": address, "status": "unreachable", "connections": 1, "starttls": None,
                "extensions": [], "banner": "", "key_exchange": "", "key_exchange_family": "", "post_quantum": False,
                "key_exchange_observed": False, "reason": "no connection on port 25: timed out"}

    relay, client = make(closed)
    mail = _mail_via(monkeypatch, through(client))
    assert mail["smtp"]["measured"] is False and mail["smtp"]["why"] == "unreachable" and mail["smtp"]["via"] == "relay"
    assert "none of its mail servers accepted a connection" in dc.mail_verdict(mail)["headline"]
    assert dict(dc.mail_facts(mail))["Measured from"] == dc.RELAY_FACT


# ── a real server on 127.0.0.1: the transport itself ─────────────────────────


@pytest.fixture
def live_relay():
    """The relay's ASGI app behind uvicorn on 127.0.0.1, with a fake measurement."""
    import uvicorn

    measure = measured()
    relay = server.Relay(SECRET, measure=measure, own=lambda: frozenset())
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    live = uvicorn.Server(uvicorn.Config(server.create_app(relay), log_level="error", access_log=False, ws="none"))
    thread = threading.Thread(target=live.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 30
    while not live.started:
        assert thread.is_alive() and time.monotonic() < deadline, "the test relay did not start"
        time.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{sock.getsockname()[1]}", measure
    finally:
        live.should_exit = True
        thread.join(30)
        sock.close()


def test_over_a_real_local_socket_the_whole_path_works(monkeypatch, live_relay):
    url, measure = live_relay
    configure(monkeypatch, url=url + "/")                                # a trailing slash is not a different address
    monkeypatch.setattr(_alert_routing, "resolve_host", lambda host, port: [PUBLIC])
    mail = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), fetch_policy=_policy(), egress=dict)
    assert mail["smtp"]["measured"] is True and mail["smtp"]["via"] == "relay"
    assert sorted(c["host"] for c in measure.calls) == ["alt1.aspmx.l.google.com", "aspmx.l.google.com"]
    assert all(c["address"] == PUBLIC for c in measure.calls)
    assert dc.mail_verdict(mail)["tone"] == "good"
    monkeypatch.setenv(proto.SECRET_ENV, "a-different-secret-of-thirty-two-chars")
    again = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), fetch_policy=_policy(), egress=dict)
    assert _not_measured(again) == ["Morrow's mail probe relay answered with an error (401)"] * 2
    assert len(measure.calls) == 2                                      # the wrong secret measured nothing


# ── with no relay configured, nothing changes ────────────────────────────────


def test_without_a_relay_the_probe_and_the_mail_row_are_what_they_were(monkeypatch):
    monkeypatch.setattr(proto, "measure", lambda *a, **k: pytest.fail("asked a relay that is not configured"))
    out = dc.probe_mx(HOST, connect=lambda a, t: FakeSock(BANNER, [EHLO_PLAIN, b""]), resolve=lambda h: (PUBLIC, ""))
    same = dc.measure_mx(HOST, PUBLIC, dc.mail_timeout(), dc.ehlo_name(), lambda a, t: FakeSock(BANNER, [EHLO_PLAIN, b""]))
    assert out == same and json.dumps(out) == json.dumps(same)
    assert list(out) == ["host", "address", "status", "connections", "starttls", "extensions", "banner", "key_exchange",
                         "key_exchange_family", "post_quantum", "key_exchange_observed", "reason"]
    port = {"state": "blocked", "detail": "timed out"}
    mail = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), fetch_policy=_policy(), egress=lambda: port,
                        probe=lambda h: pytest.fail("probed with the mail check off"))
    assert mail["smtp"] == {"measured": False, "why": "switched_off", "port_25": port}
    row = dc.mail_verdict(mail)
    assert row["label"] == "Not measured" and "blocks outbound port 25" in row["headline"]
    facts = [f[0] for f in dc.mail_facts(mail)]
    assert "Port 25 from Morrow" in facts and "Measured from" not in facts
    measured_here = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), smtp=True, fetch_policy=_policy(),
                                 probe=lambda h: {"host": h, "status": "pq", "key_exchange": "X25519MLKEM768"})
    assert measured_here["smtp"] == {"measured": True, "hosts": [
        {"host": "aspmx.l.google.com", "status": "pq", "key_exchange": "X25519MLKEM768"},
        {"host": "alt1.aspmx.l.google.com", "status": "pq", "key_exchange": "X25519MLKEM768"}]}
    assert "Measured from" not in dict(dc.mail_facts(measured_here))


def test_health_and_the_statements_change_only_when_a_relay_is_in_use(monkeypatch):
    from routers.public_check import acceptable_use
    from services import watch

    monkeypatch.setattr(dc, "port25_egress", lambda: {"state": "blocked", "detail": "", "target": "t", "checked_at": ""})
    assert set(dc.health()) == {"mail_check_enabled", "port_25", "max_mx", "ehlo_name"}
    before = acceptable_use()["whole_domain"][2]
    assert before.startswith("When this server can reach port 25 and the mail check is switched on, opens at most two "
                             "connections to each of the domain's first two mail servers: it reads the greeting")
    mail_line = next(p["sends"] for p in watch.about_scanner()["what"] if p["part"] == "Web, mail and DNS")
    assert "Where Morrow's server can reach port 25 and the mail check is on, at most two connections" in mail_line
    configure(monkeypatch)
    health = dc.health()
    assert health["mail_relay"]["usable"] is True and health["mail_relay"]["host"] == "relay.example.org"
    assert SECRET not in json.dumps(health)
    after = acceptable_use()["whole_domain"][2]
    assert "a separate Morrow server" in after and "never sends mail" in after and "QUIT" in after
    mail_line = next(p["sends"] for p in watch.about_scanner()["what"] if p["part"] == "Web, mail and DNS")
    assert "From a separate Morrow server that can reach port 25" in mail_line and "EHLO " in mail_line


# ── shipping ─────────────────────────────────────────────────────────────────


def test_the_relay_ships_in_both_images_and_the_image_check_runs_it():
    from test_threat_board import _dockerignore_keeps

    for path in ("backend/mail_relay_server.py", "backend/services/mail_relay.py"):
        assert os.path.exists(os.path.join(REPO_ROOT, path)), path
        assert _dockerignore_keeps(path), path                           # the hosted build: context is the repository
    with open(os.path.join(BACKEND, ".dockerignore"), encoding="utf-8") as fh:
        ignored = [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    assert "test_*.py" in ignored and not any("mail_relay" in line or line in ("*.py", "services/") for line in ignored)
    with open(os.path.join(REPO_ROOT, "scripts", "test-production-image.py"), encoding="utf-8") as fh:
        script = fh.read()
    assert '"mail_relay_server.py", "--check-config"' in script
    with open(os.path.join(REPO_ROOT, "render.yaml"), encoding="utf-8") as fh:
        render = fh.read()
    for name in (proto.URL_ENV, proto.SECRET_ENV):
        assert f"- key: {name}\n        sync: false" in render.replace("\r\n", "\n")
