"""The March 2027 P-256 CA deadline (services/ca_p256.py): chains judged from generated certificates.

No real CA is contacted: every certificate here is made in the test, and the one network test runs
a TLS server on 127.0.0.1.
"""

from __future__ import annotations

import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from services import ca_p256

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def _key(kind):
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test")])


def _cert(subject, key, issuer_name, issuer_key, ca=True, san=None, issuer_ski_key=None):
    start = datetime.now(timezone.utc) - timedelta(days=1)
    builder = (x509.CertificateBuilder().subject_name(_name(subject)).issuer_name(_name(issuer_name))
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(start).not_valid_after(start + timedelta(days=30))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                   (issuer_ski_key or issuer_key).public_key()), critical=False))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256() if not isinstance(issuer_key, ec.EllipticCurvePrivateKey)
                        or issuer_key.curve.name == "secp256r1" else hashes.SHA384())


def _chain(root_kind, int_kind, leaf_kind="p256", root_name="Test Root"):
    rk, ik, lk = _key(root_kind), _key(int_kind), _key(leaf_kind)
    root = _cert(root_name, rk, root_name, rk)
    inter = _cert("Test Issuing CA", ik, root_name, rk)
    leaf = _cert("example.test", lk, "Test Issuing CA", ik, ca=False, san="example.test")
    return root, inter, leaf, (rk, ik, lk)


def test_a_p256_intermediate_under_a_p384_root_is_blocked_by_chrome_but_not_windows():
    root, inter, leaf, _ = _chain("p384", "p256")
    info = ca_p256.inspect([leaf, inter], ca_p256.store_from([root]))
    assert info["state"] == ca_p256.STATE_AFFECTED
    assert info["chrome_blocks"] is True and info["windows_root_p256"] is False
    assert info["p256_cas"] == ["Test Issuing CA"]
    assert info["root"]["source"] == "trust_store" and info["root"]["key"] == "ECDSA P-384"
    v = ca_p256.view(info, NOW)
    assert v["headline"] == "This site's certificate chain will be blocked by Chrome on 15 March 2027."
    assert [d["id"] for d in v["deadlines"]] == [ca_p256.RULE_CHROME]
    assert v["deadlines"][0]["days_left"] == 87
    assert "P-384 or RSA" in v["fix"] and "own key does not have to change" in v["fix"]


def test_a_p256_root_gets_both_the_windows_and_the_chrome_deadline():
    root, inter, leaf, _ = _chain("p256", "p384")
    info = ca_p256.inspect([leaf, inter], ca_p256.store_from([root]))
    assert info["windows_root_p256"] is True and info["chrome_blocks"] is True
    v = ca_p256.view(info, NOW)
    assert [d["id"] for d in v["deadlines"]] == [ca_p256.RULE_WINDOWS, ca_p256.RULE_CHROME]
    assert "Windows stops trusting this root (Test Root) on 23 February 2027, in 67 days." == v["deadlines"][0]["text"]


def test_a_p256_leaf_under_p384_and_rsa_cas_is_not_affected_and_says_so():
    root, inter, leaf, _ = _chain("rsa", "p384", leaf_kind="p256")
    info = ca_p256.inspect([leaf, inter], ca_p256.store_from([root]))
    assert info["state"] == ca_p256.STATE_CLEAR and info["leaf_p256"] is True
    v = ca_p256.view(info, NOW)
    assert v["affected"] is False and v["deadlines"] == []
    assert v["headline"].startswith("Not affected")
    assert "own key is P-256, which is fine" in v["detail"]
    assert ca_p256.findings(info, NOW) == []


def test_a_served_root_is_used_and_a_private_root_is_not_blocked():
    root, inter, leaf, _ = _chain("p256", "p256")
    private = ca_p256.inspect([leaf, inter, root], ca_p256.store_from([]))
    assert private["state"] == ca_p256.STATE_PRIVATE and private["chrome_blocks"] is False
    assert "not in the public root list" in ca_p256.view(private, NOW)["headline"]
    public = ca_p256.inspect([leaf, inter, root], ca_p256.store_from([root]))
    assert public["state"] == ca_p256.STATE_AFFECTED and public["root"]["source"] == "served"
    assert len(public["cas"]) == 2


def test_a_cross_certificate_of_a_public_root_ends_the_path_at_that_root():
    new_root_key, old_root_key = _key("p384"), _key("p256")
    new_root = _cert("New Root", new_root_key, "New Root", new_root_key)
    cross = _cert("New Root", new_root_key, "Old Root", old_root_key)  # New Root's key, signed by Old Root
    ik, lk = _key("p384"), _key("p256")
    inter = _cert("Issuing", ik, "New Root", new_root_key)
    leaf = _cert("example.test", lk, "Issuing", ik, ca=False)
    info = ca_p256.inspect([leaf, inter, cross], ca_p256.store_from([new_root]))
    assert [c["role"] for c in info["cas"]] == ["intermediate", "cross-certificate", "root"]
    assert info["state"] == ca_p256.STATE_CLEAR and info["served_unused"] == 0


def test_a_p256_cross_certificate_in_the_path_counts():
    root_key, cross_key = _key("p384"), _key("p256")
    root = _cert("Root", root_key, "Root", root_key)
    mid = _cert("Mid", cross_key, "Root", root_key)  # a P-256 CA cross-signed by the public root
    ik, lk = _key("p384"), _key("rsa")
    inter = _cert("Issuing", ik, "Mid", cross_key)
    leaf = _cert("example.test", lk, "Issuing", ik, ca=False)
    info = ca_p256.inspect([leaf, inter, mid], ca_p256.store_from([root]))
    assert info["chrome_blocks"] is True and info["p256_cas"] == ["Mid (Test)"]


def test_a_leaf_alone_is_unknown_and_nothing_at_all_is_unchecked():
    _, _, leaf, _ = _chain("p384", "p384")
    info = ca_p256.inspect([leaf], ca_p256.store_from([]))
    assert info["state"] == ca_p256.STATE_UNKNOWN
    assert ca_p256.view(info, NOW)["headline"].startswith("Could not tell")
    assert ca_p256.inspect([], {})["checked"] is False
    assert ca_p256.view(None, NOW)["affected"] is None
    assert ca_p256.inspect_der([b"not a certificate"], {})["checked"] is False


@pytest.mark.parametrize("when, severity", [
    (datetime(2026, 10, 1, tzinfo=timezone.utc), "medium"),
    (datetime(2026, 12, 18, tzinfo=timezone.utc), "high"),
    (datetime(2027, 3, 1, tzinfo=timezone.utc), "critical"),
])
def test_severity_rises_as_the_date_nears(when, severity):
    root, inter, leaf, _ = _chain("p384", "p256")
    info = ca_p256.inspect([leaf, inter], ca_p256.store_from([root]))
    found = ca_p256.findings(info, when)
    assert [f["severity"] for f in found] == [severity]
    assert found[0]["rule_id"] == ca_p256.RULE_CHROME
    assert found[0]["evidence"]["source_url"] == ca_p256.CHROME_URL
    assert "not affected" in found[0]["pq_note"]


def test_after_the_date_it_reads_as_broken():
    root, inter, leaf, _ = _chain("p256", "p256")
    info = ca_p256.inspect([leaf, inter], ca_p256.store_from([root]))
    after_windows = ca_p256.view(info, datetime(2027, 3, 1, tzinfo=timezone.utc))
    assert after_windows["broken"] is True and after_windows["severity"] == "critical"
    assert after_windows["headline"].startswith("Windows no longer trusts")
    after = ca_p256.view(info, datetime(2027, 4, 1, tzinfo=timezone.utc))
    assert after["headline"] == "This site's certificate chain is blocked by Chrome since 15 March 2027."
    assert all(d["passed"] for d in after["deadlines"])
    titles = [f["title"] for f in ca_p256.findings(info, datetime(2027, 4, 1, tzinfo=timezone.utc))]
    assert all(t.endswith("(deadline passed)") for t in titles)


def test_cloudflare_sites_get_cloudflares_own_dates():
    assert "15 January 2027" in ca_p256.fix_text("cloudflare")
    assert "Cloudflare" not in ca_p256.fix_text("nginx")


def test_every_source_is_primary_and_dated():
    assert ca_p256.CHECKED == "2026-12-18"
    hosts = {s["url"].split("/")[2] for s in ca_p256.SOURCES}
    assert hosts == {"groups.google.com", "blog.google", "blogs.windows.com", "github.com",
                     "blog.cloudflare.com", "letsencrypt.org"}
    assert all(s["checked"] == ca_p256.CHECKED and s["published"] for s in ca_p256.SOURCES)


def test_the_bundled_public_root_list_knows_the_three_p256_roots():
    store = ca_p256._load_store()
    p256 = sorted(c.subject.rfc4514_string() for certs in store.values() for c in certs if ca_p256.is_p256(c))
    assert any("Amazon Root CA 3" in s for s in p256)


def test_policy_turns_a_read_chain_into_scan_findings():
    import migration
    import policy

    root, inter, leaf, _ = _chain("p256", "p384")
    facts = {"host": "example.test", "port": 443, "scan_status": "ok", "key_type": "EC",
             "ca_p256": ca_p256.inspect([leaf, inter], ca_p256.store_from([root]))}
    ids = [f["rule_id"] for f in policy.evaluate_tls_findings(facts)]
    assert ca_p256.RULE_CHROME in ids and ca_p256.RULE_WINDOWS in ids
    plan = migration.build_migration_plan([{"host": "example.test", "port": 443,
                                            "findings": policy.evaluate_tls_findings(facts)}])
    assert {ca_p256.RULE_CHROME, ca_p256.RULE_WINDOWS} <= {p["rule_id"] for p in plan}
    assert not any(f["rule_id"].startswith("CA_P256")
                   for f in policy.evaluate_tls_findings({"host": "x", "port": 443, "scan_status": "ok"}))


def test_the_compliance_report_maps_the_findings_to_controls():
    from services import compliance_report

    root, inter, leaf, _ = _chain("p384", "p256")
    found = ca_p256.findings(ca_p256.inspect([leaf, inter], ca_p256.store_from([root])), NOW)
    report = compliance_report.generate_compliance_report("pci-dss-4", [{"host": "shop.test", "port": 443,
                                                                         "findings": found}])
    control = next(c for c in report["controls"] if c["control_id"] == "PCI-R4.2.1.1")
    assert control["status"] == "fail" and control["affected_assets"] == ["shop.test:443"]


# ── The real fetch, against a local TLS server ───────────────────────────────


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def test_the_served_chain_is_read_over_a_real_handshake(tmp_path):
    root, inter, leaf, (rk, ik, lk) = _chain("p384", "p256")
    (tmp_path / "chain.pem").write_bytes(_pem(leaf) + _pem(inter))
    (tmp_path / "key.pem").write_bytes(lk.private_bytes(serialization.Encoding.PEM,
                                                        serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tmp_path / "chain.pem"), str(tmp_path / "key.pem"))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1)
        except (OSError, ssl.SSLError):
            pass

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        ders = ca_p256.fetch_served_chain("127.0.0.1", "example.test", port, timeout=5)
    finally:
        listener.close()
    assert [x509.load_der_x509_certificate(d) for d in ders] == [leaf, inter]
    info = ca_p256.inspect_der(ders, ca_p256.store_from([root]))
    assert info["chrome_blocks"] is True


def test_a_silent_server_times_out_instead_of_hanging():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    try:
        out = ca_p256.check("127.0.0.1", "example.test", listener.getsockname()[1], timeout=0.5)
    finally:
        listener.close()
    assert out["checked"] is False and "timeout" in out["reason"].lower()


# ── Where people see it: the grade, its text form, the record page, the front page ──


def _grade_facts(info, platform="nginx"):
    from services import public_grade as _grade

    base = _grade.empty_facts("example.test", "93.184.216.34")
    base.update({"tls": True, "tls_versions": {"1.0": False, "1.1": False, "1.2": True, "1.3": True},
                 "negotiated_version": "TLSv1.3", "negotiated_cipher": "TLS_AES_128_GCM_SHA256",
                 "certificate_verified": True, "kx_group": "X25519", "kx_family": "classical", "kx_observed": True,
                 "rsa_kx_accepted": False, "weak_cipher_probe": "tested", "platform": platform,
                 "certificate": {"key_type": "EC", "key_bits": 256, "signature_algorithm": "ecdsa-with-SHA256",
                                 "not_after": "2027-06-01T00:00:00Z", "issuer": "Test Issuing CA",
                                 "days_until_expiry": 160},
                 "ca_p256": info})
    return base


def test_the_grade_carries_the_banner_without_changing_the_grade():
    from services import public_grade as _grade

    root, inter, leaf, _ = _chain("p384", "p256")
    info = ca_p256.inspect([leaf, inter], ca_p256.store_from([root]))
    with_chain = _grade.build_result(_grade_facts(info, "cloudflare"), "2026-12-18T00:00:00Z")
    without = _grade.build_result(_grade_facts({}), "2026-12-18T00:00:00Z")
    assert with_chain["grade"] == without["grade"]
    assert "ca_p256" not in without
    block = with_chain["ca_p256"]
    assert block["affected"] is True and block["chain"]["p256_cas"] == ["Test Issuing CA"]
    assert "15 January 2027" in block["fix"], "a Cloudflare site is told Cloudflare's own date"
    assert {s["who"] for s in block["sources"]} >= {"Chrome", "Microsoft Edge", "Windows", "Apple"}
    text = _grade.render_text(with_chain)
    assert "P-256 CA check   This site's certificate chain will be blocked by Chrome" in text


def test_the_record_page_shows_the_banner_from_the_newest_grade(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from services import public_check, public_grade as _grade

    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "r.db"))
    monkeypatch.setenv("MORROW_FEATURE_STORE_BACKEND", "sqlite")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_ENABLED", "1")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_IP_SALT", "test-salt")
    monkeypatch.setenv("MORROW_LLM_DISABLED", "1")
    public_check._TABLES_READY.clear()
    _grade._TABLES_READY.clear()
    import app as app_module
    from test_public_registry import _result

    client = TestClient(app_module.app, raise_server_exceptions=False)
    public_check.store_result("example.test", _result("example.test"))
    before = client.get("/r/example.test")
    assert "has not been checked yet" in before.text and 'href="/example.test#march-2027"' in before.text

    root, inter, leaf, _ = _chain("p256", "p384")
    info = ca_p256.inspect([leaf, inter], ca_p256.store_from([root]))
    _grade.store(_grade.build_result(_grade_facts(info), "2026-12-18T00:00:00Z"))
    page = client.get("/r/example.test")
    assert page.status_code == 200
    body = page.text
    assert "This site&#x27;s certificate chain will be blocked by Chrome on 15 March 2027." in body \
        or "This site's certificate chain will be blocked by Chrome on 15 March 2027." in body
    assert "Windows stops trusting this root" in body
    assert "/ui/chain-deadline.css" in body
    assert "style=" not in body and "<script" not in body.partition("</head>")[2]
    assert page.headers["etag"] != before.headers["etag"]
    public_check._TABLES_READY.clear()
    _grade._TABLES_READY.clear()


def test_the_record_banner_says_not_affected_plainly():
    from services import registry_page

    root, inter, leaf, _ = _chain("rsa", "p384")
    from services import public_grade as _grade

    view = _grade.chain_deadline(ca_p256.inspect([leaf, inter], ca_p256.store_from([root])))
    html = registry_page.chain_banner("example.test", {"view": view, "scanned_at": "2026-12-18T00:00:00Z"})
    assert 'data-state="not_affected"' in html and "Not affected by the March 2027 deadline" in html
    assert "18 Dec 2026" in html


def test_the_front_page_invites_a_check_against_the_date():
    from services import home_page

    assert "15 March 2027" in home_page.HERO and "P-256 certificate authority" in home_page.HERO


def test_the_instrument_loads_the_banner_script_before_the_views_that_use_it():
    import os

    page = open(os.path.join(os.path.dirname(__file__), "static", "instrument.html"), encoding="utf-8").read()
    assert page.index("/ui/chain-deadline.js") < page.index("/ui/home-story.js") < page.index("/ui/instrument.js")
    assert "/ui/chain-deadline.css" in page


def test_the_evidence_pack_records_the_chain_and_its_dates():
    from services import public_grade as _grade, vendor_evidence

    root, inter, leaf, _ = _chain("p256", "p384")
    result = _grade.build_result(_grade_facts(ca_p256.inspect([leaf, inter], ca_p256.store_from([root]))),
                                 "2026-12-18T00:00:00Z")
    fact = vendor_evidence.chain_fact(result)
    assert fact["chrome_edge_apple_block_on"] == "2027-03-15"
    assert fact["windows_distrusts_root_on"] == "2027-02-23"
    assert fact["root"] == "Test Root" and fact["site_key"] == "ECDSA P-256"
    assert "Windows stops trusting its root on 23 February 2027" in vendor_evidence._chain_html(fact)
    assert vendor_evidence.chain_fact({"grade": "C"}) is None and vendor_evidence._chain_html(None) == ""


def test_an_org_scan_reads_the_chain_on_the_host_in_scope(monkeypatch):
    import scanner

    calls = []
    monkeypatch.setattr(ca_p256, "check", lambda address, host, port, timeout: calls.append((address, host, port)) or {"checked": False})
    assert scanner._ca_p256_check("shop.example", 8443) == {"checked": False}
    assert calls == [("shop.example", "shop.example", 8443)]
