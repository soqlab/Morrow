# backend/scanner.py
from __future__ import annotations

import contextvars
import socket
import ssl
import hashlib
import logging
import time
import urllib.parse
import urllib.request
import urllib.error
import warnings
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import AuthorityInformationAccessOID
from cryptography.x509 import ocsp as x509_ocsp

from policy import evaluate_tls_findings, derive_risk_and_score, derive_pq_relevance, derive_quantum_readiness

DEFAULT_TIMEOUT = 6
#: Recorded on every scan result, so evidence built from a stored scan (a migration proof, for one)
#: can say which scanner produced it. Bump when what the scanner observes or how it classifies changes.
SCANNER_VERSION = "morrow-tls-scanner/2026.11.1"

logger = logging.getLogger(__name__)

ERR_TLS_VERSION_TOO_LOW = "TLS_VERSION_TOO_LOW"
ERR_CERT_EXPIRED = "CERT_EXPIRED"
ERR_HOSTNAME_MISMATCH = "HOSTNAME_MISMATCH"
ERR_SELF_SIGNED = "SELF_SIGNED"
ERR_DNS = "DNS_ERROR"
ERR_TIMEOUT = "TIMEOUT"
ERR_CONNECTION_ERROR = "CONNECTION_ERROR"
ERR_TLS_VERIFY_FAILED = "TLS_VERIFY_FAILED"
ERR_TLS_ERROR = "TLS_ERROR"
ERR_NOT_PERMITTED = "NOT_PERMITTED"


def _error_code_from_verify_reason(reason: str, message: str = "") -> str:
    text = f"{reason or ''} {message or ''}".lower()
    if "expired" in text:
        return ERR_CERT_EXPIRED
    if "hostname" in text or "doesn't match" in text or "does not match" in text:
        return ERR_HOSTNAME_MISMATCH
    # OpenSSL 3.0 renamed this message from "self signed certificate" to "self-signed
    # certificate"; matching only the old spelling silently downgraded every self-signed endpoint
    # to a generic verification failure.
    if "self signed" in text or "self-signed" in text:
        return ERR_SELF_SIGNED
    return ERR_TLS_VERIFY_FAILED


def _error_code_from_exception(exc: Exception) -> str:
    text = str(exc or "").lower()
    if isinstance(exc, socket.gaierror):
        return ERR_DNS
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return ERR_TIMEOUT
    if isinstance(exc, ConnectionRefusedError):
        return ERR_CONNECTION_ERROR
    if "protocol version" in text or "tlsv1 alert" in text:
        return ERR_TLS_VERSION_TOO_LOW
    if isinstance(exc, _SSLCertVerificationError):
        return _error_code_from_verify_reason(getattr(exc, "verify_reason", ""), text)
    if isinstance(exc, ssl.SSLError):
        return ERR_TLS_ERROR
    return ERR_CONNECTION_ERROR

# A small probe set: fast + useful signal
TLS12_CIPHER_PROBES = [
    # Modern-ish
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    # Weak (we want to detect acceptance)
    "ECDHE-RSA-AES128-SHA",
    "ECDHE-RSA-AES256-SHA",
    "ECDHE-ECDSA-AES128-SHA",
    "ECDHE-ECDSA-AES256-SHA",
    "AES128-SHA",
    "AES256-SHA",
]

_SSLCertVerificationError = getattr(ssl, "SSLCertVerificationError", ssl.SSLError)

def _classify_verify_error(err: Exception) -> Dict[str, Any]:
    # Best-effort classification of TLS certificate verification failures.
    # SSLCertVerificationError often exposes verify_code/verify_message.
    code = getattr(err, "verify_code", None)
    msg = getattr(err, "verify_message", None) or str(err)
    msg_l = (msg or "").lower()

    reason = "other"
    if "hostname" in msg_l or "does not match" in msg_l or "wrong host" in msg_l:
        reason = "hostname_mismatch"
    elif "certificate has expired" in msg_l or "expired" in msg_l:
        reason = "expired"
    elif "revoked" in msg_l:
        reason = "revoked"
    elif "unable to get local issuer" in msg_l or "unknown ca" in msg_l:
        reason = "untrusted_root"
    elif "self signed" in msg_l or "self-signed" in msg_l:
        reason = "untrusted_issuer"
    elif "unable to get issuer certificate" in msg_l or "unable to verify the first certificate" in msg_l:
        reason = "missing_intermediate"
    elif "certificate chain too long" in msg_l:
        reason = "chain_too_long"

    return {"verify_code": code, "verify_message": msg, "verify_reason": reason}


def _refine_verify_reason(facts: Dict[str, Any]) -> None:
    if str(facts.get("verify_reason") or "") != "untrusted_root":
        return
    try:
        chain_length = int(facts.get("chain_length") or 0)
    except Exception:
        chain_length = 0
    if chain_length <= 1 and facts.get("ca_issuers_urls"):
        facts["verify_reason"] = "missing_intermediate"


def _parse_openssl_ocsp_output(text: str) -> Dict[str, Any]:
    raw = str(text or "")
    low = raw.lower()
    out: Dict[str, Any] = {
        "ocsp_stapling_supported": "ocsp response" in low or "ocsp response status" in low or "cert status" in low,
        "ocsp_stapled": False,
        "ocsp_stapled_status": "",
    }
    if "no response sent" in low:
        out["ocsp_stapling_supported"] = True
        out["ocsp_stapled"] = False
        return out
    if "cert status:" in low:
        out["ocsp_stapled"] = True
        if "cert status: good" in low:
            out["ocsp_stapled_status"] = "good"
        elif "cert status: revoked" in low:
            out["ocsp_stapled_status"] = "revoked"
        elif "cert status: unknown" in low:
            out["ocsp_stapled_status"] = "unknown"
    return out


def parse_target(target: str) -> Tuple[str, int]:
    """
    Public helper (some app.py versions import it).
    Accepts:
      - example.com
      - example.com:443
      - https://example.com
      - https://example.com:8443/path
    Returns (host, port).
    """
    return _parse_target(target)


def _parse_target(target: str) -> Tuple[str, int]:
    t = (target or "").strip()
    if not t:
        return ("", 0)

    # strip scheme
    if "://" in t:
        t = t.split("://", 1)[1]

    # strip path
    if "/" in t:
        t = t.split("/", 1)[0]

    # host:port
    if ":" in t:
        host, port_s = t.rsplit(":", 1)
        host = host.strip()
        try:
            port = int(port_s.strip())
        except Exception:
            port = 443
        return (host, port)

    return (t, 443)


def _utc_iso(dt: Optional[datetime]) -> str:
    if not dt:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _cert_not_before(cert: x509.Certificate) -> Optional[datetime]:
    return getattr(cert, "not_valid_before_utc", None) or getattr(cert, "not_valid_before", None)


def _cert_not_after(cert: x509.Certificate) -> Optional[datetime]:
    return getattr(cert, "not_valid_after_utc", None) or getattr(cert, "not_valid_after", None)


def _days_until(dt: Optional[datetime]) -> Optional[int]:
    if not dt:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    return (dt - now).days


def _new_ssl_context(protocol_const: int) -> ssl.SSLContext:
    # Legacy protocol probes intentionally exercise deprecated TLS versions.
    # Keep the signal without leaking noisy deprecation warnings into test/runtime logs.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        return ssl.SSLContext(protocol_const)


def _make_context_for_protocol(protocol_const: int, verify: bool, alpn: Optional[List[str]] = None) -> ssl.SSLContext:
    ctx = _new_ssl_context(protocol_const)

    # reasonable defaults
    ctx.check_hostname = bool(verify)
    ctx.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE

    if verify:
        ctx.load_default_certs()

    if alpn:
        try:
            ctx.set_alpn_protocols(alpn)
        except Exception:
            pass

    # Do not force min/max here; let protocol_const drive it.
    return ctx


def _connect_handshake(
    host: str,
    port: int,
    protocol_const: int,
    verify: bool = False,
    cipher: Optional[str] = None,
    alpn: Optional[List[str]] = None,
    sni: bool = True,
    timeout: int = DEFAULT_TIMEOUT,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "success": False,
        "tls_version": "",
        "cipher_name": "",
        "cipher_bits": None,
        "alpn": "",
        "verify_error": "",
        "verify_code": None,
        "verify_message": "",
        "verify_reason": "",
        "unverified_fallback": False,
    }

    ctx = _make_context_for_protocol(protocol_const, verify=verify, alpn=alpn)

    if cipher:
        try:
            ctx.set_ciphers(cipher)
        except Exception as e:
            out["verify_error"] = f"set_ciphers failed: {e}"
            return out

    try:
        with socket.create_connection((_scan_address(host), port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host if sni else None) as ssock:
                out["success"] = True
                out["tls_version"] = ssock.version() or ""
                c = ssock.cipher()
                if c:
                    out["cipher_name"] = c[0] or ""
                    out["cipher_bits"] = c[2] if len(c) > 2 else None
                try:
                    out["alpn"] = ssock.selected_alpn_protocol() or ""
                except Exception:
                    out["alpn"] = ""
    except _SSLCertVerificationError as e:
        out["verify_error"] = str(e)
    except ssl.SSLError as e:
        out["verify_error"] = str(e)
    except Exception as e:
        out["verify_error"] = str(e)

    return out


#: Cipher string for the per-version probes. The question a version probe asks is "does the server
#: speak TLS 1.x at all", so the client must not refuse on its own policy first. Python's default
#: string (SECLEVEL=2, ECDHE/DHE only) made two answers impossible: under OpenSSL 3 every TLS 1.0 and
#: 1.1 handshake failed locally with "internal error" before a byte was sent (no cipher or signature
#: is permitted for those versions above security level 0), so no legacy-protocol endpoint was ever
#: reported; and a TLS 1.2 server offering only RSA key exchange was reported as not speaking TLS 1.2.
#: Found by the public-endpoint accuracy suite (docs/ACCURACY.md).
_VERSION_PROBE_CIPHERS = "ALL:@SECLEVEL=0"


def _probe_tls_versions(host: str, port: int) -> Dict[str, Any]:
    supported: Dict[str, bool] = {"TLSv1.0": False, "TLSv1.1": False, "TLSv1.2": False, "TLSv1.3": False}
    errors: Dict[str, str] = {}

    for label, proto in [
        ("TLSv1.0", getattr(ssl, "PROTOCOL_TLSv1", None)),
        ("TLSv1.1", getattr(ssl, "PROTOCOL_TLSv1_1", None)),
        ("TLSv1.2", getattr(ssl, "PROTOCOL_TLSv1_2", None)),
    ]:
        if proto is None:
            continue
        r = _connect_handshake(host, port, protocol_const=proto, verify=False,
                               cipher=_VERSION_PROBE_CIPHERS, alpn=["h2", "http/1.1"])
        if r["success"]:
            supported[label] = True
        else:
            errors[label] = r.get("verify_error", "") or ""

    # TLS 1.3 best-effort
    r = _connect_handshake(host, port, protocol_const=ssl.PROTOCOL_TLS, verify=False, alpn=["h2", "http/1.1"])
    if r["success"] and (r.get("tls_version") == "TLSv1.3"):
        supported["TLSv1.3"] = True
    elif not r["success"]:
        errors["TLSv1.3"] = r.get("verify_error", "") or ""

    return {
        "tls_supported_versions": [k for k, v in supported.items() if v],
        "tls_support_map": supported,
        "tls_probe_errors": errors,
    }


def _is_weak_cipher(name: str) -> bool:
    n = (name or "").upper()
    # This is intentionally conservative for "baseline hardening"
    if "NULL" in n or "EXPORT" in n or "RC4" in n or "3DES" in n or "MD5" in n:
        return True
    if n.endswith("-SHA") and ("GCM" not in n) and ("CHACHA20" not in n):
        return True
    return False


def _probe_tls12_accepted_ciphers(host: str, port: int) -> Dict[str, Any]:
    accepted: List[str] = []
    weak_accepted: List[str] = []
    any_fs = False

    proto = getattr(ssl, "PROTOCOL_TLSv1_2", None)
    if proto is None:
        return {"tls12_accepted_ciphers": [], "tls12_weak_accepted_ciphers": [], "forward_secrecy_possible": False}

    for c in TLS12_CIPHER_PROBES:
        r = _connect_handshake(host, port, protocol_const=proto, verify=False, cipher=c, alpn=["h2", "http/1.1"])
        if r["success"]:
            negotiated = r.get("cipher_name") or c
            accepted.append(negotiated)
            if _is_weak_cipher(negotiated):
                weak_accepted.append(negotiated)
            if "ECDHE" in (negotiated or "").upper() or "DHE" in (negotiated or "").upper():
                any_fs = True

    def dedupe(xs: List[str]) -> List[str]:
        seen = set()
        out = []
        for x in xs:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out

    return {
        "tls12_accepted_ciphers": dedupe(accepted),
        "tls12_weak_accepted_ciphers": dedupe(weak_accepted),
        "forward_secrecy_possible": any_fs,
    }


# ── Negotiated key-exchange group ─────────────────────────────────────────────
#
# For a post-quantum product this is the field that matters most: whether an endpoint has already
# enabled hybrid key exchange (X25519MLKEM768) is the whole question. Python's `ssl` module cannot
# answer it here for two independent reasons:
#
#   1. `ssl.SSLSocket.group()` needs OpenSSL 3.2+. CPython in this deployment links OpenSSL 3.0.18,
#      where the attribute does not exist at all (verified: `hasattr(ssl.SSLSocket, "group")` is
#      False).
#   2. Even on 3.2 it would not help, because the group has to be *offered* to be negotiated, and
#      X25519MLKEM768 only exists in OpenSSL 3.5+. A scan run through `ssl` physically cannot
#      propose hybrid key exchange, so it could never observe a server accepting it.
#
# So the ClientHello is built by hand and only the ServerHello is parsed. That needs no TLS
# library, no new dependency and no completed handshake: the server's answer to "here are the
# groups I support, which do you choose?" is in the clear, in the first flight. A server that
# prefers a group we did not send a key share for replies with a HelloRetryRequest that names it,
# which is exactly the case a post-quantum-enabled server hits, so both branches are covered.
#
# Everything here is advisory. Any failure leaves the field unobserved rather than guessed, and the
# probe never blocks the certificate scan.
#
# Provenance: the record and extension construction below was written from RFC 8446 (TLS 1.3) and
# the IANA Supported Groups registry for this project. It is not derived from, and shares no code
# with, sslyze, testssl.sh, nmap's ssl-enum-ciphers, or any other scanner. "Needs no TLS library"
# means no TLS stack parses or drives the handshake -- `cryptography` is still used to generate the
# X25519 key share, and `secrets` for the client random. Group code points and the fixed
# HelloRetryRequest random (RFC 8446 section 4.1.3) are registry and specification constants, so
# identical values in other tools are required by the standard, not copied. AGPL-3.0, like the rest of this
# repository.

#: IANA TLS Supported Groups, plus the hybrid code points in deployment today.
TLS_NAMED_GROUPS: Dict[int, str] = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001D: "x25519", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
    0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    # Hybrid post-quantum key exchange (RFC 9794 naming; 0x11EB-0x11ED are the standardised ML-KEM hybrids).
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    # Pre-standard drafts still widely deployed.
    0x6399: "X25519Kyber768Draft00",
    0x639A: "SecP256r1Kyber768Draft00",
    0x4588: "X25519MLKEM768Draft",
    # Pure ML-KEM (no classical component).
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
}

#: Names that identify a group as post-quantum, and as hybrid rather than pure.
_MORROW_GROUP_TOKENS = ("mlkem", "ml-kem", "kyber", "ntru", "bike", "hqc", "frodo")
_CLASSICAL_GROUP_TOKENS = ("x25519", "x448", "secp", "p256", "p384", "p521", "ffdhe")

#: Offered in preference order, post-quantum first, so a server that supports hybrid selects it.
_OFFERED_GROUPS = (0x11EC, 0x11EB, 0x11ED, 0x6399, 0x639A, 0x4588,
                   0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x0100, 0x0101)
#: TLS 1.3 suites first, then the common TLS 1.2 ECDHE suites so a 1.2-only server still answers.
_OFFERED_SUITES = (0x1301, 0x1302, 0x1303, 0xC02B, 0xC02C, 0xC02F, 0xC030,
                   0xCCA8, 0xCCA9, 0x009C, 0x009D, 0x002F, 0x0035)
#: SHA-256("HelloRetryRequest"), the fixed ServerHello.random that marks an HRR (RFC 8446 §4.1.3).
_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)


def classify_key_exchange_group(group_name: str) -> str:
    """"pq_hybrid", "pq_pure", "classical", or "" when nothing was observed."""
    g = str(group_name or "").lower().replace("-", "").replace("_", "")
    if not g:
        return ""
    if any(tok.replace("-", "") in g for tok in _MORROW_GROUP_TOKENS):
        return "pq_hybrid" if any(t in g for t in _CLASSICAL_GROUP_TOKENS) else "pq_pure"
    return "classical"


def _u16(value: int) -> bytes:
    return int(value).to_bytes(2, "big")


def _tls_extension(ext_type: int, body: bytes) -> bytes:
    return _u16(ext_type) + _u16(len(body)) + body


def _mlkem768_encapsulation_key() -> bytes:
    """An ML-KEM-768 encapsulation key (1184 bytes) for the probe's hybrid key share.

    The probe never completes the handshake, so the private half is never used. With a
    cryptography build that has ML-KEM the key is a real one; otherwise it is a well-formed key
    (every coefficient below q, as FIPS 203's modulus check requires) built from random values.
    """
    import secrets as _secrets

    try:
        from cryptography.hazmat.primitives import serialization as _ser
        from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem

        return _mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes(
            _ser.Encoding.Raw, _ser.PublicFormat.Raw)
    except Exception:
        out = bytearray()
        for _ in range(768 // 2):
            a, b = _secrets.randbelow(3329), _secrets.randbelow(3329)
            out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
        return bytes(out) + _secrets.token_bytes(32)


def _build_client_hello(host: str, groups: Optional[Sequence[int]] = None) -> bytes:
    """A TLS 1.3 ClientHello offering every hybrid group we know about.

    ``groups`` narrows supported_groups to exactly those code points (the public grade uses it to
    ask "is this one hybrid group accepted?" one group at a time). Key shares are then sent only for
    the groups this function can build a share for (X25519MLKEM768, X25519); for any other group the
    key_share list is empty and a server that supports it answers with a HelloRetryRequest naming
    it, which read_key_exchange_group already reads. Default None keeps the full offer unchanged.

    It carries key shares for X25519MLKEM768 and X25519, as current browsers send. With only an
    X25519 share, a server that accepts both groups without preferring one (OpenSSL 3.5's default
    for groups in the same tuple, e.g. nginx `ssl_ecdh_curve X25519MLKEM768:X25519`) answers with
    X25519, and the scan reported a hybrid-capable endpoint as classical.
    On the public accuracy dataset (docs/ACCURACY.md) that missed 137 of 299 hybrid-capable
    endpoints, Fastly, Akamai and Apple among them.
    """
    import secrets as _secrets

    from cryptography.hazmat.primitives import serialization as _ser
    from cryptography.hazmat.primitives.asymmetric import x25519 as _x25519

    def _x25519_pub() -> bytes:
        return _x25519.X25519PrivateKey.generate().public_key().public_bytes(
            _ser.Encoding.Raw, _ser.PublicFormat.Raw
        )

    share = _x25519_pub()
    # X25519MLKEM768 client share = ML-KEM-768 encapsulation key (1184 bytes) || X25519 key (32).
    hybrid_share = _mlkem768_encapsulation_key() + _x25519_pub()

    exts = b""
    is_ip = True
    try:
        socket.inet_aton(host)
    except OSError:
        is_ip = False
    if host and not is_ip:
        try:
            name = host.encode("idna")
        except Exception:
            name = host.encode("ascii", "ignore")
        if name:
            exts += _tls_extension(0x0000, _u16(len(name) + 3) + b"\x00" + _u16(len(name)) + name)
    exts += _tls_extension(0x000B, b"\x01\x00")                       # ec_point_formats
    offered = tuple(groups) if groups else _OFFERED_GROUPS
    group_bytes = b"".join(_u16(g) for g in offered)
    exts += _tls_extension(0x000A, _u16(len(group_bytes)) + group_bytes)  # supported_groups
    sig_algs = b"".join(_u16(x) for x in (
        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808,
        0x0401, 0x0501, 0x0601, 0x0201,
    ))
    exts += _tls_extension(0x000D, _u16(len(sig_algs)) + sig_algs)    # signature_algorithms
    exts += _tls_extension(0x002B, b"\x04" + _u16(0x0304) + _u16(0x0303))  # supported_versions
    key_share = b""
    if 0x11EC in offered:
        key_share += _u16(0x11EC) + _u16(len(hybrid_share)) + hybrid_share
    if 0x001D in offered:
        key_share += _u16(0x001D) + _u16(len(share)) + share
    exts += _tls_extension(0x0033, _u16(len(key_share)) + key_share)  # key_share
    exts += _tls_extension(0x0016, b"")                               # encrypt_then_mac
    exts += _tls_extension(0x0017, b"")                               # extended_master_secret

    body = (
        _u16(0x0303)
        + _secrets.token_bytes(32)
        + b"\x20" + _secrets.token_bytes(32)                          # legacy_session_id (compat)
        + _u16(2 * len(_OFFERED_SUITES)) + b"".join(_u16(c) for c in _OFFERED_SUITES)
        + b"\x01\x00"                                                 # compression: null
        + _u16(len(exts)) + exts
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _u16(len(handshake)) + handshake


class TLSParseError(ValueError):
    """The server sent bytes that are not a well-formed TLS message of the kind expected."""


#: RFC 8446 section 5.2 / RFC 5246 section 6.2.3: no record is longer than 2^14 + 2048 bytes.
_TLS_MAX_RECORD = 2 ** 14 + 2048
#: Bytes read from the server while looking for the key-exchange group. A ServerHello arrives in
#: the first record; a TLS 1.2 ServerKeyExchange follows the certificate chain, which is rarely
#: more than 16 KB. Anything larger is not read, so a server cannot make the probe buffer more.
_TLS_MAX_FIRST_FLIGHT = 256 * 1024
#: Records read while looking for the group. Bounds the loop when a server sends tiny records.
_TLS_MAX_FLIGHT_RECORDS = 64
_TLS_RECORD_TYPES = frozenset({0x14, 0x15, 0x16, 0x17})


def parse_tls_record_header(header: bytes) -> Tuple[int, int]:
    """(content type, length) of a TLS record header. Raises TLSParseError."""
    if len(header) < 5:
        raise TLSParseError("truncated record header")
    rec_type = header[0]
    if rec_type not in _TLS_RECORD_TYPES or header[1] != 0x03:
        raise TLSParseError("not a TLS record (the server does not speak TLS on this port)")
    rec_len = int.from_bytes(header[3:5], "big")
    if rec_len > _TLS_MAX_RECORD:
        raise TLSParseError(f"record length {rec_len} exceeds the TLS limit of {_TLS_MAX_RECORD}")
    return rec_type, rec_len


def split_handshake_messages(data: bytes) -> Tuple[List[Tuple[int, bytes]], bytes]:
    """The complete handshake messages at the start of data, and the incomplete remainder."""
    messages: List[Tuple[int, bytes]] = []
    pos = 0
    while len(data) - pos >= 4:
        msg_len = int.from_bytes(data[pos + 1:pos + 4], "big")
        if len(data) - pos - 4 < msg_len:
            break
        messages.append((data[pos], data[pos + 4:pos + 4 + msg_len]))
        pos += 4 + msg_len
    return messages, data[pos:]


def parse_server_hello(body: bytes) -> Dict[str, Any]:
    """Parse a ServerHello (or HelloRetryRequest) body, the bytes after the 4-byte header.

    Returns hello_retry, cipher_suite, selected_version (supported_versions, or None) and
    key_share_group (or None). Every length is checked against the bytes present: a field that
    overruns the message raises TLSParseError instead of being read from the bytes that follow.
    """
    if len(body) < 38:
        raise TLSParseError("ServerHello shorter than its fixed fields")
    hello_retry = body[2:34] == _HRR_RANDOM
    sid_len = body[34]
    if sid_len > 32:
        raise TLSParseError("legacy_session_id longer than 32 bytes")
    pos = 35 + sid_len
    if len(body) < pos + 3:
        raise TLSParseError("ServerHello truncated before cipher_suite")
    out: Dict[str, Any] = {
        "hello_retry": hello_retry,
        "cipher_suite": int.from_bytes(body[pos:pos + 2], "big"),
        "selected_version": None,
        "key_share_group": None,
    }
    pos += 3                                                   # cipher_suite + compression_method
    if pos == len(body):
        return out                                             # no extensions (TLS 1.2 allows it)
    if len(body) < pos + 2:
        raise TLSParseError("ServerHello truncated in the extensions length")
    ext_end = pos + 2 + int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    if ext_end != len(body):
        raise TLSParseError("extensions length does not match the ServerHello length")
    seen = set()
    while pos < ext_end:
        if ext_end - pos < 4:
            raise TLSParseError("truncated extension header")
        ext_type = int.from_bytes(body[pos:pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2:pos + 4], "big")
        pos += 4
        if pos + ext_len > ext_end:
            raise TLSParseError(f"extension 0x{ext_type:04x} overruns the ServerHello")
        if ext_type in seen:
            raise TLSParseError(f"duplicate extension 0x{ext_type:04x}")
        seen.add(ext_type)
        ext_body = body[pos:pos + ext_len]
        pos += ext_len
        if ext_type == 0x0033:
            # key_share: {group} in a HelloRetryRequest, {group, key_exchange<1..2^16-1>} in a
            # ServerHello (RFC 8446 section 4.2.8).
            if len(ext_body) < 2:
                raise TLSParseError("key_share extension too short")
            if not hello_retry:
                if len(ext_body) < 4 or 4 + int.from_bytes(ext_body[2:4], "big") != len(ext_body):
                    raise TLSParseError("key_share entry length does not match the extension")
            out["key_share_group"] = int.from_bytes(ext_body[:2], "big")
        elif ext_type == 0x002B and len(ext_body) == 2:
            out["selected_version"] = int.from_bytes(ext_body, "big")
    return out


def server_key_exchange_named_curve(body: bytes) -> Optional[int]:
    """The NamedCurve of a TLS 1.2 ECDHE ServerKeyExchange body, or None (RFC 8422 section 5.4)."""
    if len(body) >= 3 and body[0] == 0x03:                    # ECCurveType named_curve
        return int.from_bytes(body[1:3], "big")
    return None


class _RecordReader:
    """Reads TLS records from a socket against one overall deadline and a byte budget.

    A per-recv timeout alone let a server that sends one byte just inside the timeout hold the
    probe for hours (64 KB records, one byte every few seconds); the deadline caps the whole read.
    """

    def __init__(self, sock: Any, deadline: float, budget: int = _TLS_MAX_FIRST_FLIGHT,
                 clock: Any = time.monotonic):
        self.sock = sock
        self.deadline = deadline
        self.budget = budget
        self.clock = clock
        self.buf = bytearray()
        self.received = 0

    def _fill(self, want: int) -> bool:
        while len(self.buf) < want:
            remaining = self.deadline - self.clock()
            if remaining <= 0:
                raise socket.timeout("deadline passed")
            self.sock.settimeout(remaining)
            chunk = self.sock.recv(16384)
            if not chunk:
                return False
            self.received += len(chunk)
            if self.received > self.budget:
                raise TLSParseError(f"server sent more than {self.budget} bytes before the key exchange")
            self.buf += chunk
        return True

    def next_record(self) -> Optional[Tuple[int, bytes]]:
        """(content type, payload), or None when the connection closed first."""
        if not self._fill(5):
            return None
        rec_type, rec_len = parse_tls_record_header(bytes(self.buf[:5]))
        if not self._fill(5 + rec_len):
            return None
        payload = bytes(self.buf[5:5 + rec_len])
        del self.buf[:5 + rec_len]
        return rec_type, payload


_NO_GROUP_REASON = ("the server named no key-exchange group (static RSA key exchange, or a "
                    "TLS version that does not carry one)")


def read_key_exchange_group(reader: Any) -> Tuple[Optional[int], bool, str]:
    """(group id, hello_retry, reason) from the server's first flight.

    reader.next_record() returns (type, payload) or None. The group comes from the ServerHello /
    HelloRetryRequest key_share, else from a TLS 1.2 ServerKeyExchange in the same flight. Raises
    TLSParseError for malformed records and messages.
    """
    pending = b""
    hello: Optional[Dict[str, Any]] = None
    for _ in range(_TLS_MAX_FLIGHT_RECORDS):
        record = reader.next_record()
        if record is None:
            break
        rec_type, payload = record
        if rec_type == 0x15:                                  # alert
            return None, False, ("server rejected the probe ClientHello "
                                 f"(TLS alert {payload[:2].hex() or 'unknown'})")
        if rec_type != 0x16:
            continue
        pending += payload
        messages, pending = split_handshake_messages(pending)
        for msg_type, body in messages:
            if hello is None:
                if msg_type != 0x02:
                    return None, False, "no ServerHello in the first flight"
                hello = parse_server_hello(body)
                if hello["key_share_group"] is not None:
                    return hello["key_share_group"], hello["hello_retry"], ""
                if hello["hello_retry"] or hello["selected_version"] == 0x0304:
                    # TLS 1.3 without a key share (PSK-only); no ServerKeyExchange will follow.
                    return None, hello["hello_retry"], _NO_GROUP_REASON
            elif msg_type == 12:                              # ServerKeyExchange
                group = server_key_exchange_named_curve(body)
                return group, False, "" if group is not None else _NO_GROUP_REASON
            elif msg_type == 14:                              # ServerHelloDone: no SKE (static RSA)
                return None, False, _NO_GROUP_REASON
    if hello is None:
        return None, False, "no ServerHello in the first flight"
    return None, False, _NO_GROUP_REASON


def _probe_key_exchange_group(host: str, port: int, timeout: float = DEFAULT_TIMEOUT,
                              address: str = "", groups: Optional[Sequence[int]] = None) -> Dict[str, Any]:
    """Observe the key-exchange group the server selects, by reading its ServerHello.

    Returns ``key_exchange_observed`` False with a reason whenever the group could not be read, so
    a consumer can say "not observed" instead of "no hybrid key exchange found" -- the two are very
    different statements and only one of them is supported by evidence.

    ``address`` pins the connection to an address the caller already resolved and vetted, while the
    SNI and the ClientHello still name ``host``. The public checker (services/public_check.py)
    needs this: it resolves the target, refuses every non-public answer, and must then connect to
    the address it checked rather than re-resolving, or DNS rebinding could point the second
    lookup inward. Default "" keeps the internal scanner's behaviour unchanged.

    The whole read is bounded by one deadline (twice ``timeout``) and _TLS_MAX_FIRST_FLIGHT bytes.
    """
    out: Dict[str, Any] = {
        "key_exchange": "",
        "key_exchange_group_id": None,
        "key_exchange_family": "",
        "key_exchange_observed": False,
        "key_exchange_observation_method": "tls_client_hello_probe",
        "key_exchange_unobservable_reason": "",
        "key_exchange_hello_retry": False,
    }
    try:
        hello = _build_client_hello(host, groups)
    except Exception as exc:
        out["key_exchange_unobservable_reason"] = f"could not build ClientHello: {exc}"
        return out

    try:
        with socket.create_connection((address or _scan_address(host), port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(hello)
            reader = _RecordReader(sock, time.monotonic() + 2 * timeout)
            group_id, hello_retry, reason = read_key_exchange_group(reader)
            out["key_exchange_hello_retry"] = hello_retry
            if group_id is None:
                out["key_exchange_unobservable_reason"] = reason
                return out
            name = TLS_NAMED_GROUPS.get(group_id, f"unknown-group-0x{group_id:04x}")
            out["key_exchange"] = name
            out["key_exchange_group_id"] = group_id
            out["key_exchange_family"] = classify_key_exchange_group(name)
            out["key_exchange_observed"] = True
            return out
    except socket.timeout:
        out["key_exchange_unobservable_reason"] = "timed out before the ServerHello arrived"
    except TLSParseError as exc:
        out["key_exchange_unobservable_reason"] = f"malformed server response: {exc}"
    except OSError as exc:
        out["key_exchange_unobservable_reason"] = f"connection failed: {exc}"
    except Exception as exc:                                          # never fail the whole scan
        out["key_exchange_unobservable_reason"] = f"{type(exc).__name__}: {exc}"
    return out


# Public-key algorithms the scanner can name, and the bit strength to report when the key object
# does not carry one. Ed25519/Ed448/X25519/X448 are fixed-size by definition.
_FIXED_KEY_BITS = {"ED25519": 256, "X25519": 256, "ED448": 448, "X448": 448}


def _pk_details(cert: x509.Certificate) -> Dict[str, Any]:
    """Name the certificate's public key algorithm, its size in bits, and its curve.

    The fall-through used to return ``pk.__class__.__name__`` -- so an Ed25519 certificate was
    reported with key_type "Ed25519PublicKey", which matches no algorithm table in the product.
    Every consumer therefore classified it "unknown", and "unknown" reads downstream as *not*
    quantum-vulnerable: the endpoint scored crypto_agility 90, harvest-now-decrypt-later "unknown",
    pq_relevance LOW. EdDSA over Curve25519 is broken by Shor exactly like ECDSA, so that was the
    most dangerous answer the scanner could give. Named algorithms now come back named.

    key_bits is reported as an integer because everything downstream (HNDL Q-Day buckets, the CBOM
    algorithm resolver, blast radius) reads ``key_bits``; the old key_detail string held the size
    for RSA and a curve name for EC, and nothing read it.
    """
    out: Dict[str, Any] = {"key_type": "", "key_detail": "", "key_bits": 0, "key_curve": ""}
    try:
        pk = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        # A key algorithm this cryptography build cannot load (or a malformed key). The whole
        # scan used to fail on it; report the algorithm by OID instead.
        out["key_type"] = "UNKNOWN"
        try:
            oid = cert.public_key_algorithm_oid
            out["key_detail"] = str(oid._name if oid._name != "Unknown OID" else oid.dotted_string)
        except Exception:
            out["key_detail"] = ""
        return out
    cls = pk.__class__.__name__.upper()

    # ML-DSA (FIPS 204) before the DSA check below: "MLDSA65PUBLICKEY" contains "DSA", and a
    # post-quantum certificate was reported as classical, Shor-breakable DSA.
    if cls.startswith("MLDSA"):
        level = "".join(ch for ch in cls[5:7] if ch.isdigit())
        name = f"ML-DSA-{level}" if level else "ML-DSA"
        return {"key_type": "ML-DSA", "key_detail": name, "key_bits": 0, "key_curve": ""}

    def _bits(default: int = 0) -> int:
        try:
            return int(getattr(pk, "key_size", 0) or default)
        except Exception:
            return default

    if "RSA" in cls:
        bits = _bits()
        return {"key_type": "RSA", "key_detail": str(bits or ""), "key_bits": bits, "key_curve": ""}

    # EC keys in cryptography are usually EllipticCurvePublicKey
    if "ELLIPTIC" in cls or cls.startswith("EC"):
        curve = getattr(pk, "curve", None)
        name = str(getattr(curve, "name", "") or "") if curve is not None else ""
        try:
            bits = int(getattr(curve, "key_size", 0) or 0)
        except Exception:
            bits = 0
        return {"key_type": "EC", "key_detail": name, "key_bits": bits, "key_curve": name}

    for name in ("ED25519", "ED448", "X25519", "X448"):
        if name in cls:
            pretty = {"ED25519": "Ed25519", "ED448": "Ed448", "X25519": "X25519", "X448": "X448"}[name]
            bits = _FIXED_KEY_BITS[name]
            return {"key_type": pretty, "key_detail": pretty, "key_bits": bits, "key_curve": pretty}

    if "DSA" in cls:
        bits = _bits()
        return {"key_type": "DSA", "key_detail": str(bits or ""), "key_bits": bits, "key_curve": ""}

    if "DH" in cls:
        bits = _bits()
        return {"key_type": "DH", "key_detail": str(bits or ""), "key_bits": bits, "key_curve": ""}

    # Genuinely unrecognised: say so, and keep the raw class name as evidence rather than passing
    # it off as an algorithm name.
    out["key_type"] = "UNKNOWN"
    out["key_detail"] = pk.__class__.__name__
    return out


def _pk_info(cert: x509.Certificate) -> Tuple[str, str]:
    d = _pk_details(cert)
    return (d["key_type"], d["key_detail"])


def _name_string(cert: x509.Certificate, which: str) -> str:
    """RFC 4514 subject or issuer, or "" when the name does not parse.

    cryptography parses names lazily, so a certificate that loads can still raise here: ValueError
    for a malformed name, TypeError for an attribute whose ASN.1 type does not fit its OID (a BIT
    STRING anywhere but x500UniqueIdentifier, found by the nightly x509 fuzz job). Either failed the
    whole scan of an endpoint presenting such a certificate.
    """
    try:
        return getattr(cert, which).rfc4514_string()
    except (ValueError, TypeError):
        return ""


def _leaf_cert_facts(cert: x509.Certificate) -> Dict[str, Any]:
    """Every fact read off the leaf certificate, for both the verified and unverified paths.

    These two paths each parsed the leaf separately and drifted: the unverified one never set
    sig_algorithm. Verification fails for self-signed certificates, private/internal CAs, expired
    certificates and hostname mismatches -- so on precisely the internal estates where a SHA-1
    signature is most likely to still be in use, the signature algorithm came back empty. A weak
    signature could not be flagged, and the CBOM had no signatureAlgorithmRef to emit. One function
    now, so the two paths cannot disagree about what a certificate says.
    """
    facts: Dict[str, Any] = {
        "subject": _name_string(cert, "subject"),
        "issuer": _name_string(cert, "issuer"),
        "not_before": _utc_iso(_cert_not_before(cert)),
        "not_after": _utc_iso(_cert_not_after(cert)),
        "days_until_expiry": _days_until(_cert_not_after(cert)),
    }
    # Fingerprints of the DER leaf, so a certificate seen on the wire can be matched to the same
    # certificate reported by a certificate manager (services/cert_inventory), which identify
    # certificates by SHA-1 thumbprint.
    try:
        from cryptography.hazmat.primitives import hashes as _hashes
        facts["cert_sha256"] = cert.fingerprint(_hashes.SHA256()).hex().upper()
        facts["cert_sha1"] = cert.fingerprint(_hashes.SHA1()).hex().upper()  # nosec B303  # SHA-1 thumbprint only to match certificate managers that index by it; not a security check
    except Exception:
        pass
    try:
        facts["sig_algorithm"] = (
            cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string
        )
    except Exception:
        facts["sig_algorithm"] = ""
    facts.update(_pk_details(cert))
    facts.update(_extract_leaf_extensions(cert))
    return facts


def _extract_leaf_extensions(cert: x509.Certificate) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "san_dns": [],
        "san_ip": [],
        "san_other": [],
        "key_usage": {},
        "eku": [],
        "basic_constraints": {},
        "ocsp_urls": [],
        "ca_issuers_urls": [],
        "crl_urls": [],
    }

    # SAN
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns, ip, other = [], [], []
        for gn in san:
            if isinstance(gn, x509.DNSName):
                dns.append(str(gn.value).lower())
            elif isinstance(gn, x509.IPAddress):
                ip.append(str(gn.value))
            else:
                other.append(str(getattr(gn, "value", gn)))
        out["san_dns"] = dns
        out["san_ip"] = ip
        out["san_other"] = other
    except Exception:
        pass

    # KeyUsage
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        out["key_usage"] = {
            "digital_signature": bool(ku.digital_signature),
            "content_commitment": bool(ku.content_commitment),
            "key_encipherment": bool(ku.key_encipherment),
            "data_encipherment": bool(ku.data_encipherment),
            "key_agreement": bool(ku.key_agreement),
            "key_cert_sign": bool(ku.key_cert_sign),
            "crl_sign": bool(ku.crl_sign),
            "encipher_only": bool(getattr(ku, "encipher_only", False)) if ku.key_agreement else False,
            "decipher_only": bool(getattr(ku, "decipher_only", False)) if ku.key_agreement else False,
        }
    except Exception:
        pass

    # EKU
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        ekus: List[str] = []
        for oid in eku:
            name = getattr(oid, "_name", None)
            ekus.append(str(name) if name else str(oid.dotted_string))
        out["eku"] = ekus
    except Exception:
        pass

    # BasicConstraints
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        out["basic_constraints"] = {"ca": bool(bc.ca), "path_length": bc.path_length}
    except Exception:
        pass

    # AIA (OCSP + CA Issuers)
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
        ocsp_urls: List[str] = []
        ca_issuers: List[str] = []
        for ad in aia:
            if ad.access_method == AuthorityInformationAccessOID.OCSP:
                ocsp_urls.append(str(ad.access_location.value))
            elif ad.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                ca_issuers.append(str(ad.access_location.value))
        out["ocsp_urls"] = ocsp_urls
        out["ca_issuers_urls"] = ca_issuers
    except Exception:
        pass

    # CRL distribution points
    try:
        crldp = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        urls: List[str] = []
        for dp in crldp:
            if not dp.full_name:
                continue
            for n in dp.full_name:
                try:
                    if isinstance(n, x509.UniformResourceIdentifier):
                        urls.append(str(n.value))
                except Exception:
                    continue
        out["crl_urls"] = urls
    except Exception:
        pass

    return out


def _probe_http_endpoint(url: str, timeout: float = 3.0, max_read: int = 4096) -> Dict[str, Any]:
    """Best-effort reachability probe for OCSP/CRL endpoints (NOT a full OCSP request).

    Notes:
      - Many OCSP responders expect POST requests; this probe only checks basic HTTP reachability.
      - Any HTTP response code (including 4xx/5xx) still proves the endpoint is reachable at the network level.
    """
    start = time.time()
    out: Dict[str, Any] = {
        "url": url,
        "reachable": False,
        "status_code": None,
        "elapsed_ms": None,
        "method": "",
        "error": "",
    }

    def _mark_reachable(method: str, status: Optional[int] = None):
        out["reachable"] = True
        out["method"] = method
        out["status_code"] = status

    # The URL comes from the scanned certificate's AIA/CRL extensions, i.e. from the remote server.
    # Only probe http(s): a file:// or other scheme must never be opened on the scanner host.
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        out["error"] = f"unsupported URL scheme: {scheme or '(none)'}"
        out["elapsed_ms"] = 0
        return out

    try:
        # HEAD first (fast). Some responders reject HEAD (405), which still proves reachability.
        # Any answer counts, a redirect included; a redirect is recorded, never followed.
        head = _revocation_fetch("HEAD", url, timeout, 0)
        if head.get("http_status") is not None:
            _mark_reachable("HEAD", head["http_status"])
        else:
            # Fallback GET with Range to limit bytes.
            got = _revocation_fetch("GET", url, timeout, max_read, {"Range": f"bytes=0-{max_read-1}"})
            if got.get("http_status") is not None:
                _mark_reachable("GET", got["http_status"])
            else:
                out["error"] = str(got.get("error") or head.get("error") or "no answer")
    except Exception as exc:
        out["error"] = exc.__class__.__name__
    finally:
        out["elapsed_ms"] = int((time.time() - start) * 1000)

    return out


def _revocation_fetch(method: str, url: str, timeout: float, max_read: int,
                      headers: Optional[Dict[str, str]] = None, body: Optional[bytes] = None) -> Dict[str, Any]:
    """One request to an OCSP or CRL address named in a scanned certificate. Never raises.

    The address is written by whoever issued the certificate the scanned server presents, so it is
    not ours and not the customer's: it goes through the shared destination guard
    (services/alert_routing.fetch). http or https on the standard port, a host that resolves only
    to public addresses, connected to as checked, no redirect followed, a bounded read. An
    installation inside a company network, whose own CA publishes its responder internally, sets
    MORROW_ALLOW_PRIVATE_DESTINATIONS=1. Returns {http_status, error}; nothing of the answer is kept.
    """
    from services import alert_routing

    got = alert_routing.fetch(method, url, headers=headers, body=body, timeout=timeout, max_bytes=max(0, int(max_read)),
                              ports=(80, 443), schemes=("http", "https"))
    return {"http_status": got.get("http_status"), "error": got.get("error") or ""}


def _probe_ocsp_post_endpoint(url: str, timeout: float = 2.0, max_read: int = 4096) -> Dict[str, Any]:
    """Sprint 9.7: Best-effort OCSP AIA reachability via POST.

    Requirements:
      - POST with a strict 2s timeout, through the same guard as every other revocation probe
        (_revocation_fetch).
      - Soft fail on timeout: log warning, do not fail scan.

    Notes:
      - We do not construct a real OCSP request body here; we only test network/HTTP reachability.
      - Any HTTP response (including 4xx/5xx) still proves the endpoint is reachable.
    """
    start = time.time()
    out: Dict[str, Any] = {
        "url": url,
        "reachable": False,
        "status_code": None,
        "elapsed_ms": None,
        "method": "POST",
        "error": "",
    }

    try:
        got = _revocation_fetch("POST", url, timeout, max_read, {"Content-Type": "application/ocsp-request"}, b"")
        if got.get("http_status") is not None:
            out["reachable"] = True
            out["status_code"] = got["http_status"]
        elif got.get("error") == "Timed out.":
            out["error"] = "timeout"
            logger.warning("OCSP POST reachability probe timed out for %s (%.1fs)", url, timeout)
        else:
            out["error"] = str(got.get("error") or "no answer")
    except Exception as e:
        out["error"] = e.__class__.__name__
    finally:
        out["elapsed_ms"] = int((time.time() - start) * 1000)

    return out



def _probe_revocation_endpoints(
    ocsp_urls: List[str],
    crl_urls: List[str],
    max_urls: int = 2,
    ocsp_post: bool = False,
) -> Dict[str, Any]:
    """Probe advertised OCSP/CRL URLs for basic network/HTTP reachability.

    Sprint 9.7:
      - If stapling is missing, probe OCSP AIA URL using POST with 2s timeout.
      - Soft fail on timeout.
    """
    ocsp_results: List[Dict[str, Any]] = []
    crl_results: List[Dict[str, Any]] = []

    for u in [x for x in (ocsp_urls or []) if str(x).strip()][:max_urls]:
        try:
            if ocsp_post:
                ocsp_results.append(_probe_ocsp_post_endpoint(str(u), timeout=2.0))
            else:
                ocsp_results.append(_probe_http_endpoint(str(u)))
        except Exception as e:
            ocsp_results.append({"url": str(u), "reachable": False, "status_code": None, "elapsed_ms": None, "method": "POST" if ocsp_post else "", "error": str(e)})

    for u in [x for x in (crl_urls or []) if str(x).strip()][:max_urls]:
        try:
            crl_results.append(_probe_http_endpoint(str(u)))
        except Exception as e:
            crl_results.append({"url": str(u), "reachable": False, "status_code": None, "elapsed_ms": None, "method": "", "error": str(e)})

    return {"ocsp_reachability": ocsp_results, "crl_reachability": crl_results}


def _parse_stapled_ocsp(der_bytes: bytes) -> Dict[str, Any]:
    """Parse a stapled OCSP response (if present) into status + timestamps."""
    out: Dict[str, Any] = {
        "ocsp_stapled_status": "",
        "ocsp_stapled_this_update": "",
        "ocsp_stapled_next_update": "",
        "ocsp_stapled_produced_at": "",
        "ocsp_stapled_is_stale": False,
        "ocsp_stapled_stale_by_days": None,
    }
    try:
        resp = x509_ocsp.load_der_ocsp_response(der_bytes)
        # Cryptography uses OCSPResponseStatus + OCSPCertStatus enums
        out["ocsp_stapled_produced_at"] = _utc_iso(getattr(resp, "produced_at", None))
        if getattr(resp, "response_status", None) is not None:
            out["ocsp_response_status"] = str(resp.response_status).split(".")[-1]
        # Only successful responses have single_response
        single = getattr(resp, "responses", None)
        if single:
            r0 = single[0]
            out["ocsp_stapled_status"] = str(getattr(r0, "cert_status", "")).split(".")[-1].lower()
            out["ocsp_stapled_this_update"] = _utc_iso(getattr(r0, "this_update", None))
            out["ocsp_stapled_next_update"] = _utc_iso(getattr(r0, "next_update", None))
            try:
                nu = getattr(r0, "next_update", None)
                if nu is not None:
                    if nu.tzinfo is None:
                        nu = nu.replace(tzinfo=timezone.utc)
                    now = datetime.now(timezone.utc)
                    out["ocsp_stapled_is_stale"] = nu < now
                    out["ocsp_stapled_stale_by_days"] = int((now - nu).days) if nu < now else 0
            except Exception:
                pass
    except Exception:
        pass
    return out

def _try_get_ocsp_staple(ssock: ssl.SSLSocket) -> Dict[str, Any]:
    """
    Best-effort OCSP stapling detection + parsing.

    NOTE: Python/OpenSSL exposure varies by platform/build. This function must never raise.
    """
    out = {
        "ocsp_stapling_supported": False,
        "ocsp_stapled": False,
        "ocsp_stapled_len": 0,
        "ocsp_stapled_sha256": "",

        # parsed fields (may remain empty)
        "ocsp_response_status": "",
        "ocsp_stapled_status": "",
        "ocsp_stapled_this_update": "",
        "ocsp_stapled_next_update": "",
        "ocsp_stapled_produced_at": "",
        "ocsp_stapled_is_stale": False,
        "ocsp_stapled_stale_by_days": None,

        "ocsp_reachability": [],
        "crl_reachability": [],
    }

    try:
        resp = None

        # Different Python/OpenSSL builds expose this differently.
        candidates = ["ocsp_response", "get_ocsp_response", "_ocsp_response"]
        for name in candidates:
            if hasattr(ssock, name):
                attr = getattr(ssock, name)
                out["ocsp_stapling_supported"] = True
                resp = attr() if callable(attr) else attr
                break

        if isinstance(resp, (bytes, bytearray)) and len(resp) > 0:
            resp_b = bytes(resp)
            out["ocsp_stapled"] = True
            out["ocsp_stapled_len"] = len(resp_b)
            out["ocsp_stapled_sha256"] = hashlib.sha256(resp_b).hexdigest()

            # Parse response into status/timestamps where possible
            try:
                out.update(_parse_stapled_ocsp(resp_b))
            except Exception:
                pass
    except Exception:
        pass

    return out


def _get_cert_chain_der_with_source(ssock: ssl.SSLSocket) -> Tuple[List[bytes], str, str, str]:
    """
    Returns (chain_der_list, chain_source, confidence, confidence_reason)

    We try multiple mechanisms because Python/OpenSSL differs by platform/version.
    """
    # Preferred: verified chain
    for name in ("get_verified_chain", "getpeercertchain"):
        try:
            fn = getattr(ssock, name, None)
            if callable(fn):
                chain = fn()
                if chain:
                    # May already be DER bytes or cert objects; normalize to DER bytes.
                    out: List[bytes] = []
                    for item in chain:
                        if isinstance(item, (bytes, bytearray)):
                            out.append(bytes(item))
                        elif hasattr(item, "public_bytes"):
                            out.append(item.public_bytes())
                    return (out, "get_verified_chain", "high", "Chain comes from get_verified_chain (client-side verified path).")
        except Exception:
            pass

    # Fallback: unverified handshake (we at least have leaf)
    try:
        leaf = ssock.getpeercert(binary_form=True)
        if leaf:
            return ([leaf], "unverified_handshake", "medium", "Chain collected from handshake; may be incomplete.")
    except Exception:
        pass

    return ([], "unverified_handshake", "medium", "No chain details returned.")


def _analyze_cert_chain(chain_der: List[bytes]) -> Dict[str, Any]:
    parsed: List[Dict[str, Any]] = []
    issues: List[str] = []

    for i, der in enumerate(chain_der or []):
        try:
            cert = x509.load_der_x509_certificate(der, default_backend())
            kt, kd = _pk_info(cert)
            try:
                sig = cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string
            except Exception:
                sig = ""
            parsed.append(
                {
                    "index": i,
                    "subject": _name_string(cert, "subject"),
                    "issuer": _name_string(cert, "issuer"),
                    "not_before": _utc_iso(_cert_not_before(cert)),
                    "not_after": _utc_iso(_cert_not_after(cert)),
                    "key": f"{kt} / {kd}".strip(" /"),
                    "sig": sig,
                }
            )
        except Exception:
            continue

    if len(parsed) <= 1:
        issues.append("chain_short_or_unavailable")

    return {
        "cert_chain": parsed,
        "chain_length": len(parsed),
        "chain_issues": issues,
    }


def _finalise_scan_status(facts: Dict[str, Any]) -> None:
    """Record whether this scan actually observed the endpoint's cryptography.

    A failed scan used to be indistinguishable from a clean one. With no certificate, no TLS
    version and no key, the rule set still fired "No CRL distribution points advertised", "No OCSP
    responder advertised" and "Certificate chain short or unavailable" -- three assertions about a
    certificate that was never retrieved -- and the endpoint came out at quantum_risk_level "low",
    pq_relevance "LOW". An unreachable host therefore looked *safer* than a scanned RSA one.

    scan_status distinguishes the two, and the rules and scoring below consult it.
    """
    if facts.get("subject") or facts.get("key_type"):
        facts["scan_status"] = "ok"
        return
    code = str(facts.get("error_code") or "")
    if not code and str(facts.get("error") or "").strip():
        code = ERR_CONNECTION_ERROR
    if code == ERR_NOT_PERMITTED:
        facts["scan_status"] = "not_permitted"
    elif code in (ERR_TIMEOUT,):
        facts["scan_status"] = "timeout"
    elif code in (ERR_DNS,):
        facts["scan_status"] = "dns_error"
    elif code in (ERR_TLS_ERROR, ERR_TLS_VERSION_TOO_LOW):
        facts["scan_status"] = "tls_error"
    elif code:
        facts["scan_status"] = "unreachable"
    else:
        # Handshake succeeded but no certificate could be parsed.
        facts["scan_status"] = "no_certificate"


def _ca_p256_check(host: str, port: int) -> Dict[str, Any]:
    """The served chain judged against the March 2027 P-256 CA deadline (services/ca_p256.py).

    One more handshake to the host already in scope, read with pyOpenSSL because Python's ssl
    module only exposes the served chain from 3.13. Best effort: a failure is recorded, never raised.
    """
    try:
        from services import ca_p256
    except Exception as exc:
        return {"checked": False, "reason": f"chain check unavailable: {type(exc).__name__}"}
    try:
        address = _scan_address(host)
    except OSError as exc:
        return {"checked": False, "reason": f"the chain could not be read: {type(exc).__name__}"}
    return ca_p256.check(address, host, port, DEFAULT_TIMEOUT)


def _scope_refusal(host: str) -> str:
    """Why the current organization may not scan host, or "" (services/domain_verification).

    Two rules, both only where organizations are limited to domains they proved they own
    (MORROW_SCAN_REQUIRE_VERIFIED_DOMAINS=1, the shared hosted service): the host is under a
    verified domain, and the name does not resolve to an address inside this server's own network
    (_scan_address). Proving a domain says who controls its DNS, and that person can point a name
    in it anywhere.
    """
    try:
        from services import domain_verification
    except Exception:
        return ""
    if not domain_verification.enforcement_enabled():
        return ""
    try:
        refusal = domain_verification.refusal_for_current_org(host)
    except Exception as exc:
        # Fail closed: with enforcement on, a check that cannot run is a refusal, not a pass.
        return f"Scan permission could not be checked ({exc.__class__.__name__})."
    if refusal:
        return refusal
    _SCAN_ADDRESSES.set({})  # one lookup per scan: every later connection reuses its answer
    try:
        _scan_address(host)
    except ScanAddressRefused as exc:
        return str(exc)
    except OSError:
        return ""  # a name that does not resolve is the scan's own DNS error, as before
    return ""


class ScanAddressRefused(PermissionError):
    """The scan target resolves to an address a hosted scan does not connect to."""


#: host -> the address checked for it, for the scan running in this context (set by _scope_refusal).
_SCAN_ADDRESSES: "contextvars.ContextVar[Optional[Dict[str, str]]]" = contextvars.ContextVar("scan_addresses", default=None)


def _address_check_applies() -> bool:
    try:
        from services import alert_routing, domain_verification
    except Exception:
        return False
    return bool(domain_verification.enforcement_enabled()) and not alert_routing.private_destinations_allowed()


def _scan_address(host: str) -> str:
    """What a scan connects to for ``host``: the name itself, or the one address that was checked.

    Where organizations scan only their verified domains, the name is resolved once, every address
    in the answer must be a public one (services/alert_routing.pinned_address: no loopback,
    private, link-local, carrier NAT, multicast, reserved or mapped form, and not this server's
    own addresses), and the TLS, SSH and IKE scanners all connect to that address while still
    naming the host in SNI. An installation that scans inside its own network either does not
    limit organizations to verified domains or sets MORROW_ALLOW_PRIVATE_DESTINATIONS=1; both
    connect by name, as before.

    Raises ScanAddressRefused for an internal address and socket.gaierror for a name that does
    not resolve, so a caller's existing DNS handling still applies.
    """
    if not _address_check_applies():
        return host
    from services import alert_routing

    key = str(host or "").strip().strip("[]").lower()
    cache = _SCAN_ADDRESSES.get()
    if cache is not None and key in cache:
        return cache[key]
    try:
        address = alert_routing.pinned_address(key, 0)
    except alert_routing.DestinationRefused as refused:
        if refused.kind == "unresolvable":
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known") from None
        raise ScanAddressRefused(
            "Not scanned: this name resolves to an address that is not on the public internet, and this "
            "service only connects to public addresses. " + alert_routing._SWITCH_HINT + ".") from None
    if cache is not None:
        cache[key] = address
    return address


def _legacy_cipher_cert_fallback(host: str, port: int, facts: Dict[str, Any]) -> None:
    """Read the certificate from a server the default client context cannot handshake with.

    The primary handshake uses ssl.create_default_context(), whose cipher list has no static-RSA
    key exchange and sits at SECLEVEL 2. A server offering only RSA key transport (or only
    pre-TLS-1.2) failed that handshake with an alert, and the scan came back tls_error with no
    certificate at all -- so exactly the legacy estates most in need of migration were reported
    "unknown". Found by the public accuracy suite (static-rsa.badssl.com, docs/ACCURACY.md).
    The certificate is read with a permissive, unverified handshake and marked as such.
    """
    try:
        ctx = _new_ssl_context(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.set_ciphers(_VERSION_PROBE_CIPHERS)
        with socket.create_connection((_scan_address(host), port), timeout=DEFAULT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    return
                facts["primary_handshake_error"] = facts.get("error") or ""
                facts["tls_version"] = ssock.version() or ""
                c = ssock.cipher()
                if c:
                    facts["cipher_name"] = c[0] or ""
                    facts["cipher_bits"] = c[2] if len(c) > 2 else None
                facts.update(_leaf_cert_facts(x509.load_der_x509_certificate(der, default_backend())))
                chain_der, chain_source, conf, conf_reason = _get_cert_chain_der_with_source(ssock)
                facts["chain_source"] = chain_source
                facts["chain_confidence"] = conf
                facts["chain_confidence_reason"] = conf_reason
                facts.update(_analyze_cert_chain(chain_der))
                facts["unverified_fallback"] = True
                facts["error"] = ""
                facts["error_code"] = ""
    except Exception:
        return


def scan_host(host: str, port: int = 443) -> Dict[str, Any]:
    facts: Dict[str, Any] = {
        "host": host,
        "port": port,
        "scanner_version": SCANNER_VERSION,

        "error": "",
        "error_code": "",
        # "ok" once a certificate has actually been read off the wire. Anything else means the
        # scan did not observe this endpoint's cryptography, and no report may describe it as if
        # it had. See _finalise_scan_status below.
        "scan_status": "ok",
        "verify_mode": "CERT_REQUIRED",
        "verify_error": "",
        "verify_code": None,
        "verify_message": "",
        "verify_reason": "",
        "unverified_fallback": False,

        "tls_version": "",
        "cipher_name": "",
        "cipher_bits": None,
        "alpn": None,

        # The negotiated key-exchange group -- the field that says whether an endpoint has
        # already enabled hybrid post-quantum key exchange. key_exchange_observed is what every
        # consumer must check: "" with observed False means "not observed here", which is not the
        # same claim as "no post-quantum key exchange in use".
        "key_exchange": "",
        "key_exchange_group_id": None,
        "key_exchange_family": "",
        "key_exchange_observed": False,
        "key_exchange_observation_method": "",
        "key_exchange_unobservable_reason": "",
        "key_exchange_hello_retry": False,

        "subject": "",
        "issuer": "",
        "not_before": "",
        "not_after": "",
        "days_until_expiry": None,

        "key_type": "",
        "key_detail": "",
        "key_bits": 0,
        "key_curve": "",
        "sig_algorithm": "",

        "san_dns": [],
        "key_usage": {},
        "eku": [],
        "basic_constraints": {},
        "ocsp_urls": [],
        "ca_issuers_urls": [],
        "crl_urls": [],

        "ocsp_stapling_supported": False,
        "ocsp_stapled": False,
        "ocsp_stapled_len": 0,
        "ocsp_stapled_sha256": "",

        "ocsp_stapled_status": "",
        "ocsp_stapled_this_update": "",
        "ocsp_stapled_next_update": "",
        "ocsp_stapled_produced_at": "",

        "ocsp_reachability": [],
        "crl_reachability": [],

        "cert_chain": [],
        "chain_length": 0,
        "chain_issues": [],
        "chain_source": "",
        "chain_confidence": "",
        "chain_confidence_reason": "",

        "tls_supported_versions": [],
        "tls12_accepted_ciphers": [],
        "tls12_weak_accepted_ciphers": [],
        "forward_secrecy_possible": False,

        "findings": [],
        "risk_level": "low",
        "risk": "low",
        "quantum_risk_score": 0,
        "quantum_risk_level": "low",
        "pq_relevance": "LOW",
        "pq_recommendation": "",
    }

    # On a hosted deployment an organization scans only its verified domains
    # (services/domain_verification). Refused before any connection is opened.
    refusal = _scope_refusal(host)
    if refusal:
        facts["error"] = refusal
        facts["error_code"] = ERR_NOT_PERMITTED
        facts["key_exchange_unobservable_reason"] = "not scanned: " + refusal
    else:
        # Primary handshake (verified)
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            try:
                ctx.set_alpn_protocols(["h2", "http/1.1"])
            except Exception:
                pass

            with socket.create_connection((_scan_address(host), port), timeout=DEFAULT_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    facts["tls_version"] = ssock.version() or ""
                    c = ssock.cipher()
                    if c:
                        facts["cipher_name"] = c[0] or ""
                        facts["cipher_bits"] = c[2] if len(c) > 2 else None
                    try:
                        facts["alpn"] = ssock.selected_alpn_protocol()
                    except Exception:
                        facts["alpn"] = None

                    # OCSP stapling (best-effort)
                    facts.update(_try_get_ocsp_staple(ssock))

                    # Leaf cert
                    cert_der = ssock.getpeercert(binary_form=True)
                    if cert_der:
                        cert = x509.load_der_x509_certificate(cert_der, default_backend())
                        facts.update(_leaf_cert_facts(cert))

                        # Revocation endpoint reachability (best-effort)
                        try:
                            probes = _probe_revocation_endpoints(
                                facts.get("ocsp_urls", []),
                                facts.get("crl_urls", []),
                                max_urls=2,
                                ocsp_post=(not bool(facts.get("ocsp_stapled"))),
                            )
                            facts.update(probes)
                        except Exception:
                            pass

                    # Chain (best-effort)
                    chain_der, chain_source, conf, conf_reason = _get_cert_chain_der_with_source(ssock)
                    facts["chain_source"] = chain_source
                    facts["chain_confidence"] = conf
                    facts["chain_confidence_reason"] = conf_reason
                    facts.update(_analyze_cert_chain(chain_der))

        except _SSLCertVerificationError as e:
            facts["verify_error"] = str(e)
            facts.update(_classify_verify_error(e))
            facts["unverified_fallback"] = True
            # Best-effort fallback: collect cert/chain details without verification so we can still produce actionable findings.
            try:
                ctx = _new_ssl_context(ssl.PROTOCOL_TLS)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                try:
                    ctx.set_alpn_protocols(["h2", "http/1.1"])
                except Exception:
                    pass
                with socket.create_connection((_scan_address(host), port), timeout=DEFAULT_TIMEOUT) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        # Populate best-effort facts (do not overwrite verify_error)
                        if not facts.get("tls_version"):
                            facts["tls_version"] = ssock.version() or ""
                        c = ssock.cipher()
                        if c and not facts.get("cipher_name"):
                            facts["cipher_name"] = c[0] or ""
                            facts["cipher_bits"] = c[2] if len(c) > 2 else None
                        try:
                            if facts.get("alpn") is None:
                                facts["alpn"] = ssock.selected_alpn_protocol()
                        except Exception:
                            pass

                        # OCSP stapling (best-effort)
                        facts.update(_try_get_ocsp_staple(ssock))

                        der = ssock.getpeercert(binary_form=True)
                        if der:
                            cert = x509.load_der_x509_certificate(der, default_backend())
                            facts.update(_leaf_cert_facts(cert))

                            # Revocation endpoint reachability (best-effort)
                            try:
                                probes = _probe_revocation_endpoints(
                                    facts.get("ocsp_urls", []),
                                    facts.get("crl_urls", []),
                                    max_urls=2,
                                    ocsp_post=(not bool(facts.get("ocsp_stapled"))),
                                )
                                facts.update(probes)
                            except Exception:
                                pass

                        # Chain (best-effort)
                        chain_der, chain_source, conf, conf_reason = _get_cert_chain_der_with_source(ssock)
                        facts["chain_source"] = chain_source
                        facts["chain_confidence"] = conf
                        facts["chain_confidence_reason"] = conf_reason
                        facts.update(_analyze_cert_chain(chain_der))
            except Exception:
                pass
        except Exception as e:
            facts["error"] = str(e)
            facts["error_code"] = _error_code_from_exception(e)
            if isinstance(e, ssl.SSLError):
                _legacy_cipher_cert_fallback(host, port, facts)

        # Probes (do not require verification)
        try:
            facts.update(_probe_tls_versions(host, port))
        except Exception:
            pass

        try:
            facts.update(_probe_tls12_accepted_ciphers(host, port))
        except Exception:
            pass

        # Only worth a round trip if something answered on this port at all.
        if facts.get("tls_supported_versions") or facts.get("tls_version"):
            try:
                facts.update(_probe_key_exchange_group(host, port))
            except Exception as exc:
                facts["key_exchange_unobservable_reason"] = f"probe failed: {exc}"
            facts["ca_p256"] = _ca_p256_check(host, port)
        else:
            facts["key_exchange_unobservable_reason"] = "no TLS handshake completed on this endpoint"

    _finalise_scan_status(facts)

    # Findings + scoring
    findings = evaluate_tls_findings(facts)
    scoring = derive_risk_and_score(findings)
    pq = derive_pq_relevance(findings)
    quantum_readiness = derive_quantum_readiness(facts, findings)

    facts["findings"] = findings
    facts["risk_level"] = scoring["risk_level"]
    facts["risk"] = scoring["risk_label"]
    facts["quantum_risk_score"] = scoring["quantum_risk_score"]
    facts["quantum_risk_level"] = scoring["quantum_risk_level"]
    facts["pq_relevance"] = pq["pq_relevance"]
    facts["pq_recommendation"] = pq["pq_recommendation"]
    facts.update(quantum_readiness)

    return facts


def run_scan(targets: List[str]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for t in targets:
        host, port = _parse_target(t)
        if not host:
            continue
        results.append(scan_host(host, port))
    return results
