"""The mail probe relay, seen from the main service: where port 25 is measured when this server cannot.

Many hosts block outbound port 25 (services/domain_check.py says which and why), so the mail row of
the Web, mail and DNS check could not say which key exchange a domain's mail servers pick. Moving the
whole service to another network for one port is the wrong trade. Instead the two SMTP connections
can be made by a second, small server on a network where port 25 is open: the mail probe relay
(mail_relay_server.py). It runs the same domain_check.measure_mx this service runs and sends back
the same answer. Everything else (DNS, the MX lookup, the opt-out list, the budgets, the cache, the
verdicts) stays here.

This module is the shared wire format and this side's client. Nothing in it opens a connection to
port 25.

The exchange
------------
  POST <MORROW_PUBLIC_MAIL_RELAY_URL>/probe
  X-Morrow-Relay-Timestamp: <unix seconds>
  X-Morrow-Relay-Signature: v1=<hex HMAC-SHA256(secret, context + "request" + timestamp + body)>
  {"address": "<the address resolved and vetted here>", "helo": "<the EHLO name>",
   "host": "<the MX host>", "nonce": "<32 hex characters>", "v": 1}

  200, X-Morrow-Relay-Signature: v1=<hex HMAC-SHA256(secret, context + "response" + the request's
  signature + body)>
  {"result": {...what domain_check.measure_mx returns...}}

The secret is never in the URL, never in a log line and never in an answer. The request's signature
covers the time and the whole body, so a recorded request is useless after ``WINDOW`` seconds and the
relay refuses to act on the same one twice. The answer's signature covers the request's, so an answer
cannot be replayed for another question or made up by anyone without the secret.

Safety on this side
-------------------
  * https only. http is accepted for localhost alone (tests, or a relay on the same machine).
  * No redirects are followed and no proxy is used; the certificate is verified.
  * One timeout for the whole call and at most ``MAX_RESPONSE_BYTES`` read.
  * The answer is rebuilt field by field (``bounded_result``): the host and address must be the ones
    asked about, every field must have the type and size measure_mx gives it, and a verdict that
    contradicts its own facts is refused.
  * Any failure raises RelayError, which domain_check reports as "not measured" with the reason.

Settings
--------
``MORROW_PUBLIC_MAIL_RELAY_URL``      ""   the relay's https address, for example https://relay.example.org
``MORROW_PUBLIC_MAIL_RELAY_SECRET``   ""   shared with the relay; 32 characters or more
``MORROW_PUBLIC_MAIL_RELAY_TIMEOUT``  26   seconds to wait for the answer about one MX host
With either of the first two unset or unusable the relay is not used, and nothing changes.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

URL_ENV = "MORROW_PUBLIC_MAIL_RELAY_URL"
SECRET_ENV = "MORROW_PUBLIC_MAIL_RELAY_SECRET"
TIMEOUT_ENV = "MORROW_PUBLIC_MAIL_RELAY_TIMEOUT"

VERSION = 1
CONTEXT = b"morrow-mail-relay-v1"
TIMESTAMP_HEADER = "X-Morrow-Relay-Timestamp"
SIGNATURE_HEADER = "X-Morrow-Relay-Signature"
PROBE_PATH = "/probe"
#: A secret shorter than this is refused on both sides.
MIN_SECRET_CHARS = 32
#: How far a request's time may be from the relay's clock, in seconds, either way.
WINDOW = 60
MAX_REQUEST_BYTES = 2048
MAX_RESPONSE_BYTES = 64 * 1024
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

#: What measure_mx (and the relay's own guards) can answer.
STATUSES = frozenset({"pq", "classical", "no_starttls", "unreachable", "unknown", "refused", "skipped"})

#: An MX host as domain_check.parse_mx gives it: lower case, no trailing dot, two labels or more.
_HOST_RE = re.compile(r"(?=.{1,253}\Z)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+")
_HELO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
_NONCE_RE = re.compile(r"[0-9a-f]{32}")
_SIGNATURE_RE = re.compile(r"v1=([0-9a-f]{64})")

_last: Dict[str, Any] = {"state": "unused", "at": "", "detail": ""}
_last_lock = threading.Lock()
_warned: set = set()


class RelayError(Exception):
    """The relay could not be asked, or its answer cannot be used. The text is shown to the public."""


# ── Settings ─────────────────────────────────────────────────────────────────


def relay_url() -> str:
    return str(os.getenv(URL_ENV, "") or "").strip().rstrip("/")


def relay_secret() -> str:
    return str(os.getenv(SECRET_ENV, "") or "").strip()


def relay_timeout() -> float:
    try:
        value = float(str(os.getenv(TIMEOUT_ENV, "") or 26).strip())
    except ValueError:
        value = 26.0
    return max(1.0, min(60.0, value))


def secret_problem(secret: str) -> str:
    """Why this secret may not be used, or ""."""
    if not secret:
        return f"{SECRET_ENV} is not set"
    if len(secret) < MIN_SECRET_CHARS:
        return f"{SECRET_ENV} is shorter than {MIN_SECRET_CHARS} characters"
    return ""


def url_problem(url: str) -> str:
    """Why this relay address may not be used, or ""."""
    if not url:
        return f"{URL_ENV} is not set"
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        _ = parts.port            # raises ValueError on a port that is not a number
    except ValueError:
        return f"{URL_ENV} is not a URL"
    if not host or parts.username or parts.password or parts.query or parts.fragment:
        return f"{URL_ENV} must be a plain address: no credentials, query or fragment"
    if parts.scheme == "https":
        return ""
    if parts.scheme == "http" and host in LOCAL_HOSTS:
        return ""
    return f"{URL_ENV} must start with https:// (http is accepted for localhost only)"


def problem() -> str:
    """Why the configured relay cannot be used, or "" (also "" when nothing is configured)."""
    url, secret = relay_url(), relay_secret()
    if not url and not secret:
        return ""
    return url_problem(url) or secret_problem(secret)


def usable() -> bool:
    """True when both settings are present and acceptable. A half or badly configured relay is not
    used: the mail check then behaves as it does with no relay at all, and health says why."""
    url, secret = relay_url(), relay_secret()
    if not url and not secret:
        return False
    why = url_problem(url) or secret_problem(secret)
    if why:
        if why not in _warned:
            _warned.add(why)
            logger.warning("mail relay: not used: %s", why)
        return False
    return True


def status() -> Dict[str, Any]:
    """For /api/public/domain-health. {} when no relay setting is present at all."""
    url, secret = relay_url(), relay_secret()
    if not url and not secret:
        return {}
    why = url_problem(url) or secret_problem(secret)
    try:
        host = (urlsplit(url).hostname or "") if url else ""
    except ValueError:
        host = ""
    with _last_lock:
        last = dict(_last)
    return {"usable": not why, "problem": why, "host": host, "last_call": last}


def _note(state: str, detail: str = "") -> None:
    with _last_lock:
        _last.update(state=state, detail=detail,
                     at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))


# ── Signatures ───────────────────────────────────────────────────────────────


def _mac(secret: str, *parts: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), b"\n".join((CONTEXT,) + parts), hashlib.sha256).hexdigest()


def sign_request(secret: str, timestamp: str, body: bytes) -> str:
    return _mac(secret, b"request", str(timestamp).encode("ascii", "replace"), bytes(body))


def sign_response(secret: str, request_signature: str, body: bytes) -> str:
    return _mac(secret, b"response", str(request_signature).encode("ascii", "replace"), bytes(body))


def signature_value(header: Any) -> str:
    """The hex digest inside a ``v1=<hex>`` header, or "" when it is not one."""
    match = _SIGNATURE_RE.fullmatch(str(header or "").strip())
    return match.group(1) if match else ""


def same(a: str, b: str) -> bool:
    """Constant-time comparison of two hex digests."""
    return hmac.compare_digest(str(a).encode("ascii", "replace"), str(b).encode("ascii", "replace"))


# ── The request, as both sides read it ───────────────────────────────────────


def build_request(host: str, address: str, helo: str) -> bytes:
    return json.dumps({"v": VERSION, "host": host, "address": address, "helo": helo,
                       "nonce": secrets.token_hex(16)}, separators=(",", ":"), sort_keys=True).encode("ascii")


def parse_request(body: bytes) -> Dict[str, str]:
    """The relay's reading of a request body: exactly the five fields, each in its strict form.

    There is no port field and no way to add one: an unknown field is a refusal. Raises RelayError.
    """
    try:
        data = json.loads(bytes(body).decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        raise RelayError("the request is not JSON") from None
    if not isinstance(data, dict) or set(data) != {"v", "host", "address", "helo", "nonce"}:
        raise RelayError("the request must hold exactly v, host, address, helo and nonce")
    if data["v"] != VERSION or isinstance(data["v"], bool):
        raise RelayError("unknown request version")
    host, address, helo, nonce = (data[k] for k in ("host", "address", "helo", "nonce"))
    if not all(isinstance(v, str) for v in (host, address, helo, nonce)):
        raise RelayError("host, address, helo and nonce must be text")
    # fullmatch throughout: "$" would let a trailing newline through, and the EHLO name is written
    # onto an SMTP connection.
    if not _HOST_RE.fullmatch(host) or host.rsplit(".", 1)[-1].isdigit():
        raise RelayError("host is not a bare lower-case hostname")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise RelayError("address is not an IP address") from None
    if str(ip) != address or "%" in address:
        raise RelayError("address is not in its plain form")
    if not _HELO_RE.fullmatch(helo):
        raise RelayError("helo is not a hostname")
    if not _NONCE_RE.fullmatch(nonce):
        raise RelayError("nonce is not 32 hex characters")
    return {"host": host, "address": address, "helo": helo, "nonce": nonce}


# ── The answer, rebuilt field by field ───────────────────────────────────────


def _text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        raise RelayError("a text field is not text")
    return "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in value)[:limit]


def _flag(value: Any) -> bool:
    if not isinstance(value, bool):
        raise RelayError("a yes/no field is not one")
    return value


def _plain(value: Any, depth: int = 0) -> Any:
    """JSON made of small pieces only: used for the certificate chain summary."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if abs(value) > 10 ** 12:
            raise RelayError("a number is out of range")
        return value
    if isinstance(value, float):
        if value != value or abs(value) > 10 ** 12:
            raise RelayError("a number is out of range")
        return value
    if isinstance(value, str):
        # Certificate names may be written in any script; only control characters are replaced.
        return "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else "?" for ch in value)[:600]
    if depth >= 5:
        raise RelayError("the answer is nested too deeply")
    if isinstance(value, list):
        return [_plain(item, depth + 1) for item in value[:16]]
    if isinstance(value, dict):
        if len(value) > 24:
            raise RelayError("the answer has too many fields")
        return {_text(key, 64): _plain(item, depth + 1) for key, item in value.items()}
    raise RelayError("the answer holds something that is not JSON")


def _extensions(value: Any) -> List[str]:
    if not isinstance(value, list):
        raise RelayError("extensions is not a list")
    return [_text(item, 64) for item in value[:40]]


def _connections(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 2:
        raise RelayError("connections is not 0, 1 or 2")
    return value


def _starttls(value: Any) -> Optional[bool]:
    if value is not None and not isinstance(value, bool):
        raise RelayError("starttls is not yes, no or unknown")
    return value


_FIELDS: Dict[str, Callable[[Any], Any]] = {
    "connections": _connections,
    "starttls": _starttls,
    "extensions": _extensions,
    "banner": lambda v: _text(v, 160),
    "key_exchange": lambda v: _text(v, 64),
    "key_exchange_family": lambda v: _text(v, 32),
    "post_quantum": _flag,
    "key_exchange_observed": _flag,
    "reason": lambda v: _text(v, 400),
    "tls_version": lambda v: _text(v, 16),
    "cipher": lambda v: _text(v, 80),
    "chain": lambda v: _plain(v if isinstance(v, dict) else _not_a_chain()),
    "certificate_reason": lambda v: _text(v, 200),
}


def _not_a_chain() -> Any:
    raise RelayError("chain is not an object")


def bounded_result(raw: Any, host: str, address: str) -> Dict[str, Any]:
    """measure_mx's answer with nothing in it that measure_mx could not have put there.

    Both sides use it: the relay before it answers, so the answer is small; this service on what it
    receives, so an answer about another host, with unknown fields, of the wrong shape or saying
    "post-quantum" without a key exchange to show for it is refused. Raises RelayError.
    """
    if not isinstance(raw, dict):
        raise RelayError("the answer is not an object")
    if raw.get("host") != host:
        raise RelayError("the answer is about another host")
    status_value = raw.get("status")
    if not isinstance(status_value, str) or status_value not in STATUSES:
        raise RelayError("the answer has no known status")
    got_address = raw.get("address")
    if got_address not in ("", address):
        raise RelayError("the answer is about another address")
    if status_value not in ("refused", "skipped") and got_address != address:
        raise RelayError("the answer does not say which address was measured")
    out: Dict[str, Any] = {"host": host, "address": got_address, "status": status_value}
    for key, value in raw.items():
        if key in ("host", "address", "status"):
            continue
        clean = _FIELDS.get(key) if isinstance(key, str) else None
        if clean is None:
            raise RelayError("the answer has a field this service does not know")
        out[key] = clean(value)
    observed = bool(out.get("key_exchange_observed"))
    post_quantum = bool(out.get("post_quantum"))
    if status_value in ("pq", "classical"):
        # measure_mx says "pq" or "classical" only for a key exchange it read off the wire.
        if not observed or not out.get("key_exchange") or post_quantum != (status_value == "pq"):
            raise RelayError("the answer's verdict has no matching key exchange")
    elif observed or post_quantum:
        raise RelayError("the answer's status contradicts its key exchange")
    return out


# ── This side's call ─────────────────────────────────────────────────────────


def _post(url: str, headers: Mapping[str, str], body: bytes, timeout: float) -> Tuple[int, Dict[str, str], bytes]:
    """One POST with one deadline: no redirects, no proxy, a verified certificate, a bounded read."""
    parts = urlsplit(url)
    deadline = time.monotonic() + timeout
    host = parts.hostname or ""
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, parts.port or 443, timeout=timeout, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, parts.port or 80, timeout=timeout)
    try:
        conn.request("POST", parts.path or "/", body=body, headers=dict(headers))
        if conn.sock is not None:
            conn.sock.settimeout(max(0.1, deadline - time.monotonic()))
        response = conn.getresponse()
        data = b""
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout("the relay took too long")
            if conn.sock is not None:
                conn.sock.settimeout(left)
            chunk = response.read1(8192)
            if not chunk:
                break
            data += chunk
            if len(data) > MAX_RESPONSE_BYTES:
                raise RelayError("Morrow's mail probe relay sent too large an answer")
        return int(response.status), {k.lower(): v for k, v in response.getheaders()}, data
    finally:
        conn.close()


def measure(host: str, address: str, helo: str,
            post: Optional[Callable[..., Tuple[int, Mapping[str, str], bytes]]] = None,
            clock: Callable[[], float] = time.time) -> Dict[str, Any]:
    """Ask the relay to measure one MX host at one already-vetted address. Raises RelayError.

    The text of a RelayError is shown in the mail row's facts, so it says what happened in plain
    words and never names the relay's address, the secret or an exception.
    """
    url, secret = relay_url(), relay_secret()
    why = url_problem(url) or secret_problem(secret)
    if why:
        raise RelayError("Morrow's mail probe relay is not set up on this server")
    body = build_request(host, address, helo)
    timestamp = str(int(clock()))
    signature = sign_request(secret, timestamp, body)
    headers = {"Content-Type": "application/json", "Accept": "application/json",
               TIMESTAMP_HEADER: timestamp, SIGNATURE_HEADER: "v1=" + signature}
    try:
        code, got_headers, raw = (post or _post)(url + PROBE_PATH, headers, body, relay_timeout())
    except RelayError as exc:
        _note("failed", str(exc))
        raise
    except socket.timeout:
        _note("failed", "timed out")
        raise RelayError("Morrow's mail probe relay did not answer in time") from None
    except (OSError, http.client.HTTPException, ValueError) as exc:
        _note("failed", type(exc).__name__)
        raise RelayError("Morrow's mail probe relay could not be reached") from None
    try:
        if int(code) != 200:
            raise RelayError(f"Morrow's mail probe relay answered with an error ({int(code)})")
        lowered = {str(k).lower(): str(v) for k, v in dict(got_headers).items()}
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RelayError("Morrow's mail probe relay sent too large an answer")
        expected = sign_response(secret, signature, raw)
        if not same(signature_value(lowered.get(SIGNATURE_HEADER.lower())), expected):
            raise RelayError("Morrow's mail probe relay sent an answer that is not signed with the shared secret")
        try:
            data = json.loads(bytes(raw).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise RelayError("Morrow's mail probe relay sent an answer that could not be read") from None
        if not isinstance(data, dict) or set(data) != {"result"}:
            raise RelayError("Morrow's mail probe relay sent an answer that could not be read")
        try:
            result = bounded_result(data["result"], host, address)
        except RelayError as exc:
            logger.warning("mail relay: unusable answer for %s: %s", host, exc)
            raise RelayError("Morrow's mail probe relay sent an answer that could not be used") from None
    except RelayError as exc:
        _note("failed", str(exc))
        raise
    _note("ok")
    return result
