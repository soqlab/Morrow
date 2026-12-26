"""Web, mail and DNS in one check (services/domain_check.py): parsing, verdicts, guards and the API.

No network: SMTP is a scripted fake socket fed synthetic banners, EHLO replies, STARTTLS answers and a
hand-built TLS ServerHello; DNS is a fake resolver answering in presentation format; the SSRF guard
runs with services.alert_routing.resolve_host replaced (the seam the other public checks use).
"""

import os
import socket

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import pytest
from fastapi.testclient import TestClient

from services import alert_routing as _alert_routing
from services import domain_check as dc
from services import domain_check_page as dc_page
from services import org_rate_limits as _limits
from services import public_check as _check
from services import public_grade as _grade


@pytest.fixture(autouse=True)
def isolated_store(tmp_path, monkeypatch):
    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "domain.db"))
    monkeypatch.setenv("MORROW_FEATURE_STORE_BACKEND", "sqlite")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_IP_SALT", "test-salt")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "")
    monkeypatch.setenv("MORROW_PUBLIC_GRADE_ENABLED", "1")
    monkeypatch.delenv("MORROW_PUBLIC_MAIL_CHECK", raising=False)
    monkeypatch.delenv("MORROW_PUBLIC_MAIL_RELAY_URL", raising=False)
    monkeypatch.delenv("MORROW_PUBLIC_MAIL_RELAY_SECRET", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("CELERY_BROKER_URL", raising=False)
    monkeypatch.setattr(_grade, "own_addresses", lambda: frozenset({"203.0.113.250"}))
    for mod in (_check, _grade, dc):
        mod._TABLES_READY.clear()
    _limits.reset()
    dc._egress.update(state="untested", checked_at="", detail="", target="", at=0.0)
    yield
    for mod in (_check, _grade, dc):
        mod._TABLES_READY.clear()
    _limits.reset()


# ── fakes ────────────────────────────────────────────────────────────────────


class FakeSock:
    """Answers each send with the next scripted reply; records everything sent."""

    def __init__(self, greeting, replies):
        self.inbox = [greeting] if greeting else []
        self.replies = list(replies)
        self.sent = []
        self.closed = False

    def settimeout(self, _t):
        pass

    def setblocking(self, _b):
        pass

    def recv(self, n):
        if not self.inbox:
            raise socket.timeout("nothing more")
        chunk = self.inbox.pop(0)
        if len(chunk) > n:
            self.inbox.insert(0, chunk[n:])
            chunk = chunk[:n]
        return chunk

    def sendall(self, data):
        self.sent.append(bytes(data))
        if self.replies:
            reply = self.replies.pop(0)
            if reply:
                self.inbox.append(reply)

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


BANNER = b"220 mx.example.net ESMTP ready\r\n"
EHLO_TLS = (b"250-mx.example.net at your service\r\n250-SIZE 35882577\r\n250-8BITMIME\r\n"
            b"250-STARTTLS\r\n250-ENHANCEDSTATUSCODES\r\n250 SMTPUTF8\r\n")
EHLO_PLAIN = b"250-mx.example.net\r\n250-SIZE 1000\r\n250 8BITMIME\r\n"
READY = b"220 2.0.0 Ready to start TLS\r\n"


def server_hello(group: int) -> bytes:
    """A TLS 1.3 ServerHello record selecting ``group`` (RFC 8446 section 4.1.3)."""
    exts = bytes.fromhex("002b00020304")
    share = b"\x00" * 32
    ks = group.to_bytes(2, "big") + len(share).to_bytes(2, "big") + share
    exts += b"\x00\x33" + len(ks).to_bytes(2, "big") + ks
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32 + b"\x13\x01" + b"\x00"
            + len(exts).to_bytes(2, "big") + exts)
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs


class FakeDns:
    def __init__(self, answers, zone="example.com"):
        self.answers = answers
        self._zone = zone
        self.asked = []

    def query(self, name, rtype):
        self.asked.append((name, rtype))
        got = self.answers.get((name, rtype))
        if got is None:
            return "noanswer", []
        if isinstance(got, str):
            return got, []
        return "ok", list(got)

    def zone(self, name):
        return self._zone


# ── SMTP parsing ─────────────────────────────────────────────────────────────


def test_a_multi_line_reply_parses_into_its_code_and_lines():
    code, texts = dc.parse_reply(["250-mx.example.net", "250-STARTTLS", "250 SIZE 100"])
    assert code == 250 and texts == ["mx.example.net", "STARTTLS", "SIZE 100"]
    assert dc.ehlo_extensions(texts) == ["STARTTLS", "SIZE"]


@pytest.mark.parametrize("lines", [
    ["250-a", "251 b"],            # the code changes inside one reply
    ["250 a", "250 b"],            # a second reply hidden inside the first
    ["250-a", "250-b"],            # never finished
    ["hello"],                     # not SMTP at all
    [],
])
def test_a_malformed_reply_is_refused(lines):
    with pytest.raises(dc.SmtpError):
        dc.parse_reply(lines)


def test_the_reader_stops_at_its_byte_and_line_limits():
    sock = FakeSock(b"220-" + b"x" * (dc.MAX_LINE + 10) + b"\r\n", [])
    with pytest.raises(dc.SmtpError):
        dc.SmtpReader(sock, deadline=float("inf")).reply()
    many = b"".join(b"220-line\r\n" for _ in range(dc.MAX_REPLY_LINES + 2)) + b"220 end\r\n"
    with pytest.raises(dc.SmtpError):
        dc.SmtpReader(FakeSock(many, []), deadline=float("inf")).reply()
    flood = FakeSock(b"220-" + b"y" * 1000 + b"\r\n", [])
    with pytest.raises(dc.SmtpError):
        dc.SmtpReader(flood, deadline=float("inf"), budget=500).reply()


def test_starttls_transcript_ends_ready_for_a_client_hello():
    sock = FakeSock(BANNER, [EHLO_TLS, READY])
    got = dc.smtp_to_starttls(sock, float("inf"), "morrow.test")
    assert got["starttls"] is True and got["banner"] == "mx.example.net ESMTP ready"
    assert "STARTTLS" in got["extensions"]
    assert sock.sent == [b"EHLO morrow.test\r\n", b"STARTTLS\r\n"]


def test_a_server_without_starttls_gets_quit_and_never_a_mail_command():
    sock = FakeSock(BANNER, [EHLO_PLAIN, b""])
    got = dc.smtp_to_starttls(sock, float("inf"), "morrow.test")
    assert got["starttls"] is False
    assert sock.sent[-1] == b"QUIT\r\n"
    assert not any(s.upper().startswith((b"MAIL", b"RCPT", b"DATA")) for s in sock.sent)


def test_a_refusing_banner_is_reported_and_quit_is_sent():
    sock = FakeSock(b"554 5.7.1 go away\r\n", [b""])
    with pytest.raises(dc.SmtpError, match="refused the connection"):
        dc.smtp_to_starttls(sock, float("inf"), "morrow.test")
    assert sock.sent == [b"QUIT\r\n"]


def test_bytes_after_the_starttls_go_ahead_are_refused():
    sock = FakeSock(BANNER, [EHLO_TLS, READY + b"\x16\x03\x03injected"])
    with pytest.raises(dc.SmtpError, match="after agreeing to STARTTLS"):
        dc.smtp_to_starttls(sock, float("inf"), "morrow.test")


def test_the_key_exchange_is_read_from_the_server_hello_after_starttls():
    sock = FakeSock(BANNER, [EHLO_TLS, READY, server_hello(0x11EC)])
    out = dc.smtp_key_exchange("198.51.100.7", "mx.example.net", 2.0, "morrow.test", connect=lambda a, t: sock)
    assert out["key_exchange"] == "X25519MLKEM768" and out["post_quantum"] is True
    hello = sock.sent[2]
    assert hello[:1] == b"\x16" and b"mx.example.net" in hello          # the web check's own ClientHello, SNI set
    classical = FakeSock(BANNER, [EHLO_TLS, READY, server_hello(0x001D)])
    out = dc.smtp_key_exchange("198.51.100.7", "mx.example.net", 2.0, "morrow.test", connect=lambda a, t: classical)
    assert out["key_exchange_family"] == "classical" and out["post_quantum"] is False


def test_a_tls_alert_after_starttls_is_not_observed_rather_than_classical():
    sock = FakeSock(BANNER, [EHLO_TLS, READY, b"\x15\x03\x03\x00\x02\x02\x28"])
    out = dc.smtp_key_exchange("198.51.100.7", "mx.example.net", 2.0, "morrow.test", connect=lambda a, t: sock)
    assert out["key_exchange_observed"] is False and "alert" in out["reason"]


def test_probe_mx_refuses_a_mail_host_on_a_private_address(monkeypatch):
    monkeypatch.setattr(_alert_routing, "resolve_host", lambda host, port: ["10.0.0.5"])
    connected = []
    out = dc.probe_mx("mx.example.net", connect=lambda a, t: connected.append(a))
    assert out["status"] == "refused" and "private" in out["reason"]
    assert connected == []


def test_probe_mx_skips_an_opted_out_mail_host(monkeypatch):
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "example.net")
    out = dc.probe_mx("mx.example.net", resolve=lambda h: pytest.fail("resolved an opted-out host"))
    assert out["status"] == "skipped"


def test_probe_mx_reports_no_starttls_and_makes_one_connection(monkeypatch):
    sock = FakeSock(BANNER, [EHLO_PLAIN, b""])
    out = dc.probe_mx("mx.example.net", connect=lambda a, t: sock, resolve=lambda h: ("198.51.100.7", ""))
    assert out["status"] == "no_starttls" and out["connections"] == 1


def test_port25_egress_reports_blocked_on_a_timeout_and_caches_it():
    def blocked(address, timeout):
        raise socket.timeout("timed out")
    out = dc.port25_egress(connect=blocked, resolve=lambda h: ("142.250.0.27", ""))
    assert out["state"] == "blocked" and "blocked" in out["detail"]
    again = dc.port25_egress(connect=lambda a, t: pytest.fail("tested twice"), resolve=lambda h: ("142.250.0.27", ""))
    assert again["state"] == "blocked"


def test_port25_egress_reports_open_and_says_quit():
    sock = FakeSock(b"220 mx.google.com ESMTP\r\n", [b""])
    out = dc.port25_egress(force=True, connect=lambda a, t: sock, resolve=lambda h: ("142.250.0.27", ""))
    assert out["state"] == "open" and sock.sent == [b"QUIT\r\n"]


# ── DNS parsing ──────────────────────────────────────────────────────────────


def test_mx_records_sort_by_preference_and_a_null_mx_means_no_mail():
    mx = dc.parse_mx(["20 alt1.aspmx.l.google.com.", "10 aspmx.l.google.com."])
    assert [h["host"] for h in mx["hosts"]] == ["aspmx.l.google.com", "alt1.aspmx.l.google.com"]
    assert dc.parse_mx(["0 ."]) == {"hosts": [], "null_mx": True}
    assert dc.mail_provider(["aspmx.l.google.com"]) == "Google"
    assert dc.mail_provider(["example-com.mail.protection.outlook.com"]) == "Microsoft 365"
    assert dc.mail_provider(["mail.example.com"]) == ""


def test_caa_records_name_the_issuers_and_the_report_address():
    caa = dc.parse_caa(['0 issue "letsencrypt.org"', '0 issue "pki.goog; cansignhttpexchanges=yes"',
                        '0 issuewild ";"', '0 iodef "mailto:security@example.com"', '128 future "x"'])
    assert caa["issue"] == ["letsencrypt.org", "pki.goog"]
    assert caa["issuewild"] == [";"]
    assert caa["iodef"] == ["mailto:security@example.com"]
    assert caa["critical_unknown"] == ["future"]


def test_dnssec_records_give_their_algorithms_and_all_are_quantum_vulnerable():
    assert dc.parse_ds(["2371 13 2 ABCDEF"]) == [{"key_tag": 2371, "algorithm": 13, "digest_type": 2}]
    keys = dc.parse_dnskey(["257 3 13 mdsswUyr3DPW", "256 3 13 oJMRESz5E4gY"])
    assert [k["ksk"] for k in keys] == [True, False]
    for number in (5, 8, 13, 15, 16):
        assert dc.algorithm_info(number)["quantum_vulnerable"] is True
    assert dc.algorithm_info(5)["deprecated"] is True and dc.algorithm_info(13)["deprecated"] is False
    assert "No post-quantum DNSSEC algorithm is standardised" in dc.PQ_DNSSEC_NOTE


def test_txt_policies_and_the_mta_sts_file_parse():
    tags = dc.parse_txt_tags(['"v=STSv1; " "id=20190429T010101;"', '"unrelated"'], "STSv1")
    assert tags == {"v": "STSv1", "id": "20190429T010101"}
    assert dc.parse_txt_tags(['"v=TLSRPTv1; rua=mailto:tls@example.com"'], "TLSRPTv1")["rua"] == "mailto:tls@example.com"
    assert dc.parse_txt_tags(['"v=spf1 -all"'], "STSv1") is None
    policy = dc.parse_mta_sts_policy("version: STSv1\r\nmode: enforce\r\nmx: *.mail.example.com\r\nmax_age: 86400\r\n")
    assert policy == {"version": "STSv1", "mode": "enforce", "mx": ["*.mail.example.com"], "max_age": 86400}
    assert dc.parse_mta_sts_policy("version: STSv1\nmode: sometimes\n")["mode"] == "invalid"
    assert dc.parse_tlsa(["3 1 1 0C72AC70B745AC19998811B131D662C9AC69DBDBE7CB23E5B514B56664C5D3D6"]) == [
        {"usage": 3, "selector": 1, "matching_type": 1}]


def test_dns_part_signed_with_caa_found_at_the_parent():
    fake = FakeDns({("example.com", "DS"): ["2371 13 2 ABCD"], ("example.com", "DNSKEY"): ["257 3 13 AAAA", "256 3 13 BBBB"],
                    ("example.com", "CAA"): ['0 issue "letsencrypt.org"']})
    out = dc.dns_part("www.example.com", fake)
    assert out["dnssec"]["state"] == "signed" and [a["number"] for a in out["dnssec"]["algorithms"]] == [13]
    assert out["caa"]["found_at"] == "example.com" and out["caa"]["issue"] == ["letsencrypt.org"]
    row = dc.dns_verdict(out)
    assert row["tone"] == "good" and "ECDSA P-256" in row["headline"] and "letsencrypt.org" in row["headline"]
    assert "quantum" in row["headline"]


def test_dns_part_unsigned_island_and_weak_algorithm_verdicts():
    unsigned = dc.dns_part("example.com", FakeDns({}))
    assert unsigned["dnssec"]["state"] == "unsigned" and unsigned["caa"]["status"] == "none"
    row = dc.dns_verdict(unsigned)
    assert row["tone"] == "warn" and "CAA" in row["todo"] and "DNSSEC" in row["todo"]
    island = dc.dns_part("example.com", FakeDns({("example.com", "DNSKEY"): ["257 3 8 AAAA"]}))
    assert island["dnssec"]["state"] == "island" and dc.dns_verdict(island)["label"] == "Not anchored"
    weak = dc.dns_part("example.com", FakeDns({("example.com", "DS"): ["1 5 1 ABCD"]}))
    assert dc.dns_verdict(weak)["tone"] == "bad"
    timeout = dc.dns_part("example.com", FakeDns({("example.com", "DS"): "timeout", ("example.com", "CAA"): "timeout"}))
    assert dc.dns_verdict(timeout)["tone"] == "unknown"


# ── mail part and verdicts ───────────────────────────────────────────────────


MAIL_DNS = {
    ("example.com", "MX"): ["10 aspmx.l.google.com.", "20 alt1.aspmx.l.google.com.", "30 alt2.aspmx.l.google.com."],
    ("_mta-sts.example.com", "TXT"): ['"v=STSv1; id=1"'],
    ("_smtp._tls.example.com", "TXT"): ['"v=TLSRPTv1; rua=mailto:t@example.com"'],
}


def _policy(mode="enforce"):
    return lambda domain, deadline: {"fetched": True, "version": "STSv1", "mode": mode, "mx": [], "max_age": 1}


def test_mail_when_port_25_is_blocked_says_so_and_does_not_guess():
    out = dc.mail_part("example.com", "example.com", FakeDns(MAIL_DNS), smtp=False, fetch_policy=_policy(),
                       egress=lambda: {"state": "blocked", "detail": "timed out"})
    assert out["provider"] == "Google" and out["tls_rpt"] is True and out["mta_sts"]["mode"] == "enforce"
    row = dc.mail_verdict(out)
    assert row["tone"] == "unknown" and "blocks outbound port 25" in row["headline"]
    assert "post-quantum" not in row["headline"].lower() and "classical" not in row["headline"].lower()
    facts = dict(dc.mail_facts(out))
    assert facts["Port 25 from Morrow"].startswith("blocked")


def test_mail_measured_post_quantum_classical_and_unencrypted():
    def probe_with(statuses):
        it = iter(statuses)

        def probe(host):
            status, group = next(it)
            return {"host": host, "status": status, "key_exchange": group, "tls_version": "1.3",
                    "chain": {"certificates": [{"key": "EC / secp256r1"}, {"key": "RSA / 2048"}]}}
        return probe

    pq = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), smtp=True, fetch_policy=_policy(),
                      probe=probe_with([("pq", "X25519MLKEM768"), ("pq", "X25519MLKEM768")]))
    assert len(pq["smtp"]["hosts"]) == 2                          # the top two MX hosts only
    row = dc.mail_verdict(pq)
    assert row["tone"] == "good" and "X25519MLKEM768" in row["headline"]
    assert "chain keys: EC / secp256r1, RSA / 2048" in dict(dc.mail_facts(pq))["aspmx.l.google.com"]
    mixed = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), smtp=True, fetch_policy=_policy("testing"),
                         probe=probe_with([("pq", "X25519MLKEM768"), ("classical", "x25519")]))
    row = dc.mail_verdict(mixed)
    assert row["tone"] == "warn" and "Google's to change" in row["todo"] and "testing to enforce" in row["todo"]
    plain = dc.mail_part("example.com", "", FakeDns(MAIL_DNS), smtp=True, fetch_policy=_policy(),
                         probe=probe_with([("no_starttls", ""), ("pq", "X25519MLKEM768")]))
    assert dc.mail_verdict(plain)["tone"] == "bad"


def test_no_mx_and_null_mx_are_no_mail_and_self_hosted_mail_gets_server_advice():
    assert dc.mail_verdict(dc.mail_part("example.com", "", FakeDns({}), smtp=False, egress=dict))["label"] == "No mail"
    null = dc.mail_part("example.com", "", FakeDns({("example.com", "MX"): ["0 ."]}), smtp=False, egress=dict)
    assert null["null_mx"] and "null MX" in dc.mail_verdict(null)["headline"]
    own = dc.mail_part("example.com", "", FakeDns({("example.com", "MX"): ["10 mail.example.com."]}), smtp=True,
                       probe=lambda h: {"host": h, "status": "classical", "key_exchange": "x25519"})
    row = dc.mail_verdict(own)
    assert "tls_eecdh_auto_curves" in row["todo"] and "MTA-STS" in row["todo"]


def test_a_subdomain_without_mx_uses_its_zone():
    fake = FakeDns({("example.com", "MX"): ["10 mx.example.com."]})
    out = dc.mail_part("www.example.com", "example.com", fake, smtp=False, egress=dict)
    assert out["mail_domain"] == "example.com" and out["mx"][0]["host"] == "mx.example.com"


# ── the whole check and the API ──────────────────────────────────────────────


def _fake_run(monkeypatch, calls):
    def run(host, client_ip="", resolver=None):
        calls.append(host)
        web = {"ok": True, "grade": "C", "key_exchange": "x25519", "post_quantum": False, "tls": "TLSv1.3",
               "scanned_at": "2026-12-18T10:00:00Z"}
        mail = dc.mail_part(host, "", FakeDns(MAIL_DNS), smtp=False, fetch_policy=_policy(),
                            egress=lambda: {"state": "blocked"})
        dns = dc.dns_part(host, FakeDns({}, zone=host))
        return dc.build(host, web, mail, dns, _grade.iso(_grade.now_utc()))
    monkeypatch.setattr(dc, "run", run)


def test_check_caches_stores_and_rate_limits(monkeypatch):
    calls = []
    _fake_run(monkeypatch, calls)
    first = dc.check("Example.COM", "198.51.100.1")
    assert first["domain"] == "example.com" and set(first["rows"]) == {"web", "mail", "dns"}
    assert first["rows"]["web"]["tone"] == "warn" and first["rows"]["web"]["href"] == "/example.com#make-safe"
    again = dc.check("example.com", "198.51.100.1")
    assert again["cached"] is True and calls == ["example.com"]
    assert dc.stored("example.com")["checked_at"] == first["checked_at"]
    monkeypatch.setenv("MORROW_PUBLIC_DOMAIN_IP_PER_MINUTE", "2")
    with pytest.raises(_grade.GradeError) as exc:
        dc.check("example.org", "198.51.100.1")
    assert exc.value.status_code == 429


def test_check_refuses_opted_out_and_internal_names(monkeypatch):
    _fake_run(monkeypatch, [])
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "example.com")
    with pytest.raises(_grade.GradeError) as exc:
        dc.check("mail.example.com", "198.51.100.1")
    assert exc.value.error == "refused_optout"
    with pytest.raises(_grade.GradeError) as exc:
        dc.check("http://10.0.0.1/", "198.51.100.1")
    assert exc.value.status_code == 400


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("MORROW_AUTH_MODE", "header")
    import app as application

    application.limiter.enabled = False
    with TestClient(application.app, raise_server_exceptions=False) as test_client:
        yield test_client
    application._requests_by_org.clear()


def test_the_api_answers_without_sign_in_and_stored_never_checks(client, monkeypatch):
    calls = []
    _fake_run(monkeypatch, calls)
    assert client.get("/api/public/domain/example.com?stored=1").status_code == 404
    assert calls == []
    body = client.get("/api/public/domain/example.com").json()
    assert body["rows"]["mail"]["label"] == "Not measured"
    assert client.get("/api/public/domain/example.com?stored=1").json()["checked_at"] == body["checked_at"]
    assert calls == ["example.com"]


def test_health_reports_the_flag_and_port_25(client, monkeypatch):
    monkeypatch.setattr(dc, "port25_egress", lambda: {"state": "blocked", "detail": "timed out", "target": "t", "checked_at": ""})
    body = client.get("/api/public/domain-health").json()
    assert body["mail_check_enabled"] is False and body["port_25"]["state"] == "blocked"


def test_the_record_panel_renders_stored_rows_and_an_honest_empty_state():
    empty = dc_page.panel("example.com", None, "https://morrow.test")
    assert "Not checked yet" in empty and 'data-dc-stored="0"' in empty and "<script" not in empty
    result = dc.build("example.com", {"ok": False, "error": "unreachable"},
                      {"mail_domain": "example.com", "mx": [], "null_mx": True}, {"zone": "example.com", "dnssec": {"state": "unsigned"},
                                                                                  "caa": {"status": "none"}},
                      "2026-12-18T10:00:00Z")
    page = dc_page.panel("example.com", result, "https://morrow.test")
    assert page.count('class="dc-row"') == 3 and "Checked 2026-12-18 10:00 UTC." in page
    assert "No website" in page and "No mail" in page and "Unsigned" in page


def test_the_acceptable_use_statement_names_the_new_lookups():
    from routers.public_check import acceptable_use

    text = " ".join(acceptable_use()["whole_domain"])
    for word in ("MX", "DNSKEY", "CAA", "MTA-STS", "port 25", "QUIT", "never sends mail"):
        assert word in text
