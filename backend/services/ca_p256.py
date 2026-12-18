"""The March 2027 P-256 CA deadline: will browsers and Windows still trust this site's certificate chain?

What changes, from the primary sources (checked 2026-12-18; ``SOURCES`` below)
-------------------------------------------------------------------------------
* Chrome (Chrome Root Program, CCADB public list, 4 Dec 2026): from 00:00 UTC on 15 March 2027,
  Chrome 164 and later reject a TLS server certificate whose chain to a Chrome Root Store root
  includes a CA key on ECDSA P-256 -- "roots and subordinate CAs (including cross-certificates)".
  No grandfathering: it applies however old the certificate is. "Subscriber keys are not
  affected": a site's own P-256 key is fine when its CAs are P-384 or RSA. Locally trusted
  private PKIs are not blocked (Google's blog update of 11 Dec 2026).
* Microsoft Edge (Edge blog, 4 Dec 2026): by 15 March 2027 Edge stops trusting "any site
  certificate that chains to a CA with an ECDSA P-256 key", the root included; WebView2 apps too.
* Windows (Microsoft Trusted Root Program announcement, 4 Dec 2026): trust in ECDSA P-256 *root*
  certificates is removed on 23 February 2027. Microsoft names roots only; it has not said that
  Windows will refuse P-256 intermediates, so this module does not claim it.
* Apple (Apple Root Program policy 2.1, section 1.7.1, 10 Dec 2026): on 15 March 2027 Apple
  "will block all CA Certificates currently in the Apple Root Program that have an ECDSA P-256 key".
* Cloudflare (blog, 11 Dec 2026): reissues the certificates it manages onto P-384-only chains by
  15 January 2027; certificates a customer uploaded must be replaced by the customer, before
  23 February 2027.
* Let's Encrypt (its "Chains of Trust" page, updated 11 Nov 2026): every ECDSA root and
  intermediate is P-384, so its chains are not affected.
Firefox: secondary reports disagree and no Mozilla primary source was found, so nothing here
names Firefox.

How a chain is judged
---------------------
``inspect`` takes the certificates the server sent (leaf first). Each CA certificate in it is
checked for a P-256 key. Servers rarely send their root, so the root is found by matching the last
certificate's issuer (and authority key id) against Mozilla's root list as shipped in certifi --
the closest public stand-in for the Chrome Root Store; the three P-256 roots in it (Amazon Root
CA 3, GlobalSign ECC Root CA - R4, e-Szigno Root CA 2017) match the "3 roots" Chrome counted.
A chain that ends at no known public root is reported as such: Chrome does not block private PKI.

The fetch (``fetch_served_chain``) is one TLS handshake to an address the caller has already
vetted (the public grade's pinned, SSRF-checked address), reading only the certificate list
OpenSSL received (it caps that list at 100 KB) and keeping at most ``MAX_CERTS`` of it. Nothing
is fetched from inside the certificates (no AIA chasing).
"""

from __future__ import annotations

import select
import socket
import threading
import time
import warnings
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

#: When these facts were last checked against the primary sources.
CHECKED = "2026-12-18"

CHROME_DATE = date(2027, 3, 15)
WINDOWS_DATE = date(2027, 2, 23)
CLOUDFLARE_REISSUE_DATE = date(2027, 1, 15)

CHROME_URL = "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o"
EDGE_URL = "https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/"
WINDOWS_URL = "https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md"
APPLE_URL = "https://github.com/apple/apple-root-program/blob/main/policy.md"
CLOUDFLARE_URL = "https://blog.cloudflare.com/pq-your-domain/"
LETSENCRYPT_URL = "https://letsencrypt.org/certificates/"

SOURCES: List[Dict[str, str]] = [
    {"who": "Chrome", "url": CHROME_URL, "published": "2026-12-04", "checked": CHECKED,
     "says": "From 00:00 UTC on 15 March 2027 (Chrome 164+), a chain to a Chrome Root Store root that "
             "includes any P-256 CA key (root, subordinate or cross-certificate) is rejected. "
             "Subscriber keys are not affected. No grandfathering."},
    {"who": "Chrome (blog)", "url": "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
     "published": "2026-12-03", "checked": CHECKED,
     "says": "Locally trusted private PKIs are not blocked (update of 11 Dec 2026)."},
    {"who": "Microsoft Edge", "url": EDGE_URL, "published": "2026-12-04", "checked": CHECKED,
     "says": "By 15 March 2027 Edge stops trusting any site certificate that chains to a CA with an "
             "ECDSA P-256 key, including the root. Applies to WebView2 apps too."},
    {"who": "Windows", "url": WINDOWS_URL, "published": "2026-12-04", "checked": CHECKED,
     "says": "Microsoft removes trust in ECDSA P-256 root certificates: Windows on 23 February 2027. "
             "Roots only are named."},
    {"who": "Apple", "url": APPLE_URL, "published": "2026-12-10", "checked": CHECKED,
     "says": "Policy 2.1, section 1.7.1: on 15 March 2027 Apple blocks all CA certificates in its "
             "root program that have an ECDSA P-256 key."},
    {"who": "Cloudflare", "url": CLOUDFLARE_URL, "published": "2026-12-11", "checked": CHECKED,
     "says": "Managed certificates move to P-384-only chains by 15 January 2027; uploaded "
             "certificates must be replaced by the customer before 23 February 2027."},
    {"who": "Let's Encrypt", "url": LETSENCRYPT_URL, "published": "2026-11-11", "checked": CHECKED,
     "says": "All Let's Encrypt ECDSA roots and intermediates are P-384."},
]

#: The quantum threat board, which carries these dates among the others (routers/threat_board.py).
BOARD_URL = "/threat"

#: Most certificates read from one server's list; a real chain is 2 to 4.
MAX_CERTS = 10

#: Finding rule ids (policy.evaluate_tls_findings, migration plan, compliance controls).
RULE_CHROME = "CA_P256_CHAIN_BLOCKED"
RULE_WINDOWS = "CA_P256_ROOT_WINDOWS"

STATE_AFFECTED = "affected"
STATE_CLEAR = "not_affected"
STATE_PRIVATE = "private_root"
STATE_UNKNOWN = "unknown"


# ── Keys and names ───────────────────────────────────────────────────────────


def is_p256(cert: x509.Certificate) -> bool:
    try:
        key = cert.public_key()
    except Exception:
        return False
    return isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1"


def key_label(cert: x509.Certificate) -> str:
    try:
        key = cert.public_key()
    except Exception:
        return "unknown"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {"secp256r1": "ECDSA P-256", "secp384r1": "ECDSA P-384",
                "secp521r1": "ECDSA P-521"}.get(key.curve.name, f"ECDSA {key.curve.name}")
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}"
    return key.__class__.__name__.replace("PublicKey", "") or "unknown"


def _name(n: x509.Name) -> str:
    try:
        cn = n.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        org = n.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
        if cn:
            return str(cn[0].value) + (f" ({org[0].value})" if org and str(org[0].value) not in str(cn[0].value) else "")
        ou = n.get_attributes_for_oid(x509.NameOID.ORGANIZATIONAL_UNIT_NAME)
        if ou:
            return str(ou[0].value)
        return n.rfc4514_string()
    except Exception:
        return ""


def _ski(cert: x509.Certificate) -> bytes:
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    except Exception:
        return b""


def _aki(cert: x509.Certificate) -> bytes:
    try:
        return cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier or b""
    except Exception:
        return b""


def _self_issued(cert: x509.Certificate) -> bool:
    return cert.subject == cert.issuer


# ── The public root list (Mozilla's, via certifi) ───────────────────────────

_STORE_LOCK = threading.Lock()
_STORE: Optional[Dict[bytes, List[x509.Certificate]]] = None


def _load_store() -> Dict[bytes, List[x509.Certificate]]:
    global _STORE
    with _STORE_LOCK:
        if _STORE is None:
            index: Dict[bytes, List[x509.Certificate]] = {}
            try:
                import certifi

                with open(certifi.where(), "rb") as handle:
                    pem = handle.read()
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    roots = x509.load_pem_x509_certificates(pem)
                for root in roots:
                    index.setdefault(root.subject.public_bytes(), []).append(root)
            except Exception:
                index = {}
            _STORE = index
        return _STORE


def find_root(issuer_of: x509.Certificate,
              store: Optional[Dict[bytes, List[x509.Certificate]]] = None) -> Optional[x509.Certificate]:
    """The public root that issued ``issuer_of``, matched by name and (when present) key id."""
    store = _load_store() if store is None else store
    candidates = store.get(issuer_of.issuer.public_bytes()) or []
    if not candidates:
        return None
    aki = _aki(issuer_of)
    if aki:
        for root in candidates:
            if _ski(root) == aki:
                return root
    return candidates[0]


def store_from(certs: Sequence[x509.Certificate]) -> Dict[bytes, List[x509.Certificate]]:
    """A root index built from given certificates (tests, or a private trust list)."""
    index: Dict[bytes, List[x509.Certificate]] = {}
    for cert in certs:
        index.setdefault(cert.subject.public_bytes(), []).append(cert)
    return index


# ── Judging a chain (pure) ───────────────────────────────────────────────────


def _spki(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _public_root_for_key(cert: x509.Certificate,
                         store: Dict[bytes, List[x509.Certificate]]) -> Optional[x509.Certificate]:
    """The public root with this certificate's subject and key: the cert is that root, or a cross-certificate of it."""
    try:
        spki = _spki(cert)
    except Exception:
        return None
    for root in store.get(cert.subject.public_bytes()) or []:
        try:
            if _spki(root) == spki:
                return root
        except Exception:
            continue
    return None


def _entry(cert: x509.Certificate, role: str, source: str) -> Dict[str, Any]:
    return {"subject": _name(cert.subject), "issuer": _name(cert.issuer), "role": role,
            "key": key_label(cert), "p256": is_p256(cert), "source": source}


def inspect(chain: Sequence[x509.Certificate],
            store: Optional[Dict[bytes, List[x509.Certificate]]] = None) -> Dict[str, Any]:
    """What the chain the server sent means for the March 2027 deadlines. Never raises.

    The path is built the way a browser would: up the served CA certificates until one carries a
    public root's name and key (that root itself, or a cross-certificate of it -- the browser stops
    there and uses its own copy of the root); otherwise the last served certificate's issuer is
    looked up in the root list. The result is plain JSON (it is stored with the grade) and holds
    facts only; dates and wording come from ``view`` so a stored result reads right on any later day.
    """
    chain = list(chain or [])[:MAX_CERTS]
    if not chain:
        return {"checked": False, "reason": "no certificate was read"}
    try:
        roots = _load_store() if store is None else store
        leaf = chain[0]
        cas: List[Dict[str, Any]] = []
        root: Optional[Dict[str, Any]] = None
        unused = 0
        for i, cert in enumerate(chain[1:], start=1):
            anchor = _public_root_for_key(cert, roots)
            if anchor is not None:
                if not _self_issued(cert):
                    cas.append(_entry(cert, "cross-certificate", "served"))
                root = _entry(anchor, "root", "served" if _self_issued(cert) else "trust_store")
                cas.append(root)
                unused = len(chain) - 1 - i
                break
            cas.append(_entry(cert, "root" if _self_issued(cert) else "intermediate", "served"))
        if root is None:
            last = chain[-1]
            known = None if (len(chain) > 1 and _self_issued(last)) else find_root(last, roots)
            if known is not None:
                root = _entry(known, "root", "trust_store")
                cas.append(root)
        public_root = root is not None
        p256 = [c for c in cas if c["p256"]]
        if public_root:
            state = STATE_AFFECTED if p256 else STATE_CLEAR
        elif len(chain) == 1:
            state = STATE_UNKNOWN
        elif _self_issued(chain[-1]):
            state = STATE_PRIVATE
        else:
            state = STATE_AFFECTED if p256 else STATE_UNKNOWN
        return {
            "checked": True,
            "state": state,
            "leaf_key": key_label(leaf),
            "leaf_p256": is_p256(leaf),
            "cas": cas,
            "p256_cas": [c["subject"] for c in p256],
            "root": root,
            "public_root": public_root,
            "chrome_blocks": state == STATE_AFFECTED,
            "windows_root_p256": bool(root and root.get("p256")),
            "served_count": len(chain),
            "served_unused": unused,
        }
    except Exception as exc:  # a malformed certificate must never break a grade
        return {"checked": False, "reason": f"the chain could not be read ({type(exc).__name__})"}


def inspect_der(chain_der: Sequence[bytes],
                store: Optional[Dict[bytes, List[x509.Certificate]]] = None) -> Dict[str, Any]:
    certs: List[x509.Certificate] = []
    for der in list(chain_der or [])[:MAX_CERTS]:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                certs.append(x509.load_der_x509_certificate(bytes(der)))
        except Exception:
            continue
    return inspect(certs, store)


# ── Deadlines, severity and the words people read ───────────────────────────


def _today(now: Optional[datetime] = None) -> date:
    return (now or datetime.now(timezone.utc)).astimezone(timezone.utc).date()


def severity_for(days_left: int) -> str:
    """Rises as the date nears; after it, the chain is broken for those clients."""
    if days_left <= 30:
        return "critical"
    if days_left <= 90:
        return "high"
    return "medium"


def _long(d: date) -> str:
    return f"{d.day} {d.strftime('%B')} {d.year}"


def fix_text(platform: str = "") -> str:
    text = ("Ask your certificate provider for a certificate whose whole chain, every intermediate and "
            "the root, uses ECDSA P-384 or RSA (3072-bit or more) CA keys, then install it with the new "
            "intermediates. Let's Encrypt's chains already qualify: all its ECDSA roots and intermediates are "
            "P-384.")
    if str(platform or "").lower() == "cloudflare":
        text += (" This site is behind Cloudflare: Cloudflare says it moves the certificates it manages onto "
                 "P-384 chains by 15 January 2027 with nothing for you to do; a certificate you uploaded to "
                 "Cloudflare yourself you must replace before 23 February 2027.")
    return text + " Your site's own key does not have to change for this."


LEAF_NOTE = ("Only the certificate authorities' keys count. A site's own certificate key on P-256 is not "
             "affected by this change.")


def view(info: Optional[Dict[str, Any]], now: Optional[datetime] = None, platform: str = "") -> Dict[str, Any]:
    """The banner, deadlines and severity for a stored ``inspect`` result, as of ``now``."""
    today = _today(now)
    base: Dict[str, Any] = {"sources": SOURCES, "checked": CHECKED, "leaf_note": LEAF_NOTE, "board_url": BOARD_URL}
    if not info or not info.get("checked"):
        return {**base, "state": STATE_UNKNOWN, "affected": None, "severity": "info",
                "headline": "The certificate chain was not read, so the March 2027 deadline could not be checked.",
                "detail": str((info or {}).get("reason") or ""), "deadlines": [], "fix": ""}
    state = str(info.get("state") or STATE_UNKNOWN)
    chrome_days = (CHROME_DATE - today).days
    windows_days = (WINDOWS_DATE - today).days
    deadlines: List[Dict[str, Any]] = []
    if info.get("windows_root_p256"):
        passed = windows_days <= 0
        deadlines.append({
            "id": RULE_WINDOWS, "who": "Windows", "date": WINDOWS_DATE.isoformat(), "days_left": windows_days,
            "passed": passed, "severity": severity_for(windows_days), "source_url": WINDOWS_URL,
            "text": (f"Windows stopped trusting this root ({(info.get('root') or {}).get('subject')}) on "
                     f"{_long(WINDOWS_DATE)}." if passed else
                     f"Windows stops trusting this root ({(info.get('root') or {}).get('subject')}) on "
                     f"{_long(WINDOWS_DATE)}, in {windows_days} days."),
        })
    if info.get("chrome_blocks"):
        passed = chrome_days <= 0
        deadlines.append({
            "id": RULE_CHROME, "who": "Chrome, Edge and Apple", "date": CHROME_DATE.isoformat(),
            "days_left": chrome_days, "passed": passed, "severity": severity_for(chrome_days),
            "source_url": CHROME_URL,
            "text": (f"Chrome, Edge and Apple devices have blocked this chain since {_long(CHROME_DATE)}."
                     if passed else
                     f"Chrome, Edge and Apple devices block this chain on {_long(CHROME_DATE)}, in {chrome_days} days."),
        })
    p256 = list(info.get("p256_cas") or [])
    if state == STATE_AFFECTED:
        broken = any(d["passed"] for d in deadlines)
        headline = ("This site's certificate chain is blocked by Chrome since 15 March 2027."
                    if chrome_days <= 0 else
                    "This site's certificate chain will be blocked by Chrome on 15 March 2027.")
        if chrome_days > 0 and windows_days <= 0 and info.get("windows_root_p256"):
            headline = "Windows no longer trusts this site's root, and Chrome blocks the chain on 15 March 2027."
        detail = ("Its chain includes a certificate authority with an ECDSA P-256 key: " + ", ".join(p256) + ".")
        sev = "critical" if broken else max((d["severity"] for d in deadlines),
                                            key=lambda s: {"medium": 1, "high": 2, "critical": 3}[s], default="high")
        return {**base, "state": state, "affected": True, "broken": broken, "severity": sev, "headline": headline,
                "detail": detail, "deadlines": deadlines, "fix": fix_text(platform)}
    if state == STATE_CLEAR:
        extra = " Its own key is P-256, which is fine." if info.get("leaf_p256") else ""
        return {**base, "state": state, "affected": False, "broken": False, "severity": "info",
                "headline": "Not affected by the March 2027 deadline: no P-256 certificate authority in its chain.",
                "detail": "Checked every certificate authority in the chain it serves, up to its root: "
                          f"{(info.get('root') or {}).get('subject')}, {(info.get('root') or {}).get('key')}." + extra,
                "deadlines": [], "fix": ""}
    if state == STATE_PRIVATE:
        return {**base, "state": state, "affected": False, "broken": False, "severity": "info",
                "headline": "Its chain ends at a root that is not in the public root list, so Chrome's March 2027 "
                            "rule does not apply to it.",
                "detail": "Chrome does not block P-256 CAs in locally trusted private PKIs. Browsers that do not "
                          "trust this root already refuse the site.", "deadlines": [], "fix": ""}
    return {**base, "state": STATE_UNKNOWN, "affected": None, "broken": False, "severity": "info",
            "headline": "Could not tell: the server sent no intermediate certificate, so the chain to the root is unknown.",
            "detail": "Serve the full chain (leaf plus intermediates); clients that cannot fetch the missing "
                      "certificate already fail.", "deadlines": [], "fix": ""}


def findings(info: Optional[Dict[str, Any]], now: Optional[datetime] = None, platform: str = "") -> List[Dict[str, Any]]:
    """Scan findings in policy.make_finding's shape, one per deadline that applies."""
    v = view(info, now, platform)
    out: List[Dict[str, Any]] = []
    for d in v.get("deadlines") or []:
        title = ("Certificate chain includes an ECDSA P-256 CA: blocked by Chrome, Edge and Apple"
                 if d["id"] == RULE_CHROME else "Root certificate is ECDSA P-256: Windows removes trust")
        title += (" (deadline passed)" if d["passed"] else f" on {_long(date.fromisoformat(d['date']))}")
        out.append({
            "rule_id": d["id"], "severity": "critical" if d["passed"] else d["severity"], "title": title,
            "fix": v["fix"], "confidence": "high",
            "confidence_reason": "Read from the certificate chain the server sent; the root matched against "
                                 "Mozilla's public root list.",
            "evidence": {"deadline": d["date"], "days_left": d["days_left"], "p256_cas": list(info.get("p256_cas") or []),
                         "root": (info.get("root") or {}).get("subject"), "root_key": (info.get("root") or {}).get("key"),
                         "leaf_key": info.get("leaf_key"), "source_url": d["source_url"], "sources_checked": CHECKED},
            "pq_note": LEAF_NOTE,
        })
    return out


# ── Reading the served chain (one handshake) ────────────────────────────────


def fetch_served_chain(address: str, host: str, port: int = 443, timeout: float = 5.0) -> List[bytes]:
    """DER certificates the server sends in its handshake, leaf first. Raises OSError on failure.

    ``address`` must already be vetted by the caller (the public grade pins an SSRF-checked address);
    SNI is ``host``. Uses pyOpenSSL because Python's ssl module only exposes the chain from 3.13.
    """
    from OpenSSL import SSL

    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_verify(SSL.VERIFY_NONE, lambda *a: True)
    end = time.monotonic() + float(timeout)
    sock = socket.create_connection((address, int(port)), timeout=timeout)
    try:
        sock.setblocking(False)
        conn = SSL.Connection(ctx, sock)
        conn.set_tlsext_host_name(host.encode("idna"))
        conn.set_connect_state()
        while True:
            left = end - time.monotonic()
            if left <= 0:
                raise socket.timeout("the handshake took too long")
            try:
                conn.do_handshake()
                break
            except SSL.WantReadError:
                if not select.select([sock], [], [], left)[0]:
                    raise socket.timeout("the handshake took too long")
            except SSL.WantWriteError:
                if not select.select([], [sock], [], left)[1]:
                    raise socket.timeout("the handshake took too long")
            except SSL.Error as exc:
                raise OSError(f"TLS handshake failed: {exc}") from None
        chain = conn.get_peer_cert_chain() or []
        out: List[bytes] = []
        for item in chain[:MAX_CERTS]:
            out.append(item.to_cryptography().public_bytes(serialization.Encoding.DER))
        return out
    finally:
        try:
            sock.close()
        except OSError:
            pass


def check(address: str, host: str, port: int = 443, timeout: float = 5.0) -> Dict[str, Any]:
    """Fetch and inspect. Never raises."""
    try:
        return inspect_der(fetch_served_chain(address, host, port, timeout))
    except Exception as exc:
        return {"checked": False, "reason": f"the chain could not be read: {type(exc).__name__}: {exc}"[:200]}
