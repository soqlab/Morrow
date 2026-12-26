"""Morrow's mail probe relay: the port-25 half of the Web, mail and DNS check, on its own small server.

The main service often runs where outbound port 25 is blocked, so it cannot read which key exchange
a domain's mail servers pick. This program is the part that can: put it on any small host whose
network allows outbound port 25, give both sides the same secret, and the main service asks it to
make the two SMTP connections (services/domain_check.py: banner, EHLO, STARTTLS, a TLS handshake,
QUIT; never MAIL FROM, RCPT or a message). It runs domain_check.measure_mx, the very function the
main service runs when it can reach port 25 itself, and sends back what that returns.

Run it from this directory, with the backend's Python packages installed:

    MORROW_PUBLIC_MAIL_RELAY_SECRET=<32 characters or more> python mail_relay_server.py

It needs no database, no Redis and no other setting. docs/PUBLIC_GRADE.md ("Running the mail probe
relay") has the rest: HTTPS in front of it, and the two settings on the main service.

One thing it does, and only for a caller holding the secret
-----------------------------------------------------------
  POST /probe     measure one MX host at one address (services/mail_relay.py has the wire format)
  GET  /healthz   "ok", for the host's own health check; says nothing else

A server that opens connections on request is an open scanner unless it is held shut, so:
  * Every request must carry an HMAC-SHA256 of its time and body under the shared secret, compared in
    constant time. The time must be within 60 seconds of this clock, and a request is acted on once:
    a second copy is refused. The secret is read from the environment, must be 32 characters or more
    and is never logged, echoed or put in an answer; without it this program does not start.
  * The request names a host and an address and nothing else. There is no port to choose: the
    connection goes to port 25 (domain_check.SMTP_PORT).
  * The address is checked here again, whatever the caller checked: private, loopback, link-local,
    carrier-grade NAT, reserved, wrapped and this relay's own addresses are refused by the same
    public_grade.refusal_reason the main service uses.
  * Hosts listed in ``MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS`` here are never contacted, whatever the
    main service's own opt-out list says.
  * At most ``..._PER_MINUTE`` measurements a minute and ``..._CONCURRENCY`` at once; the rest get 429.
  * Each connection has the main check's own time and byte limits; a request body is at most 2 KB
    and an answer at most 64 KB, rebuilt field by field before it leaves.
  * It says the EHLO name the main service publishes on /about-scanner, so a mail operator reading
    their log finds who knocked. Set ``MORROW_PUBLIC_MAIL_EHLO_NAME`` here to pin it.
  * One log line per request: the host and the outcome. Never the secret, a signature or a body.

Settings
--------
``MORROW_PUBLIC_MAIL_RELAY_SECRET``       —          required; the same value as on the main service
``MORROW_PUBLIC_MAIL_RELAY_HOST``         127.0.0.1  the address to listen on (0.0.0.0 in a container)
``MORROW_PUBLIC_MAIL_RELAY_PORT``         8025       the port to listen on
``MORROW_PUBLIC_MAIL_RELAY_PER_MINUTE``   60         measurements a minute
``MORROW_PUBLIC_MAIL_RELAY_CONCURRENCY``  8          measurements at once
``MORROW_PUBLIC_MAIL_RELAY_TLS_CERT``     ""         certificate chain file, to serve https itself
``MORROW_PUBLIC_MAIL_RELAY_TLS_KEY``      ""         its private key file
Read here as on the main service: ``MORROW_PUBLIC_MAIL_TIMEOUT`` (per connection, 6 s),
``MORROW_PUBLIC_MAIL_EHLO_NAME``, ``MORROW_PUBLIC_GRADE_SELF_ADDRESSES``,
``MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS`` and ``MORROW_PUBLIC_MAIL_EGRESS_TARGET`` (the start-up test
of outbound port 25: one connection, banner, QUIT).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import threading
import time
from collections import deque
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route

from services import domain_check as _dc
from services import mail_relay as _proto
from services import public_grade as _grade

logger = logging.getLogger("mail_relay")

HOST_ENV = "MORROW_PUBLIC_MAIL_RELAY_HOST"
PORT_ENV = "MORROW_PUBLIC_MAIL_RELAY_PORT"
PER_MINUTE_ENV = "MORROW_PUBLIC_MAIL_RELAY_PER_MINUTE"
CONCURRENCY_ENV = "MORROW_PUBLIC_MAIL_RELAY_CONCURRENCY"
TLS_CERT_ENV = "MORROW_PUBLIC_MAIL_RELAY_TLS_CERT"
TLS_KEY_ENV = "MORROW_PUBLIC_MAIL_RELAY_TLS_KEY"
#: Accepted requests remembered so a copy is refused. Far above what the per-minute cap lets through.
MAX_REMEMBERED = 10_000
_DIGITS_RE = re.compile(r"[0-9]{1,12}")


class ConfigError(Exception):
    """The relay may not start with these settings."""


class Busy(Exception):
    """Every measurement slot is taken."""


def per_minute() -> int:
    return int(_grade._num(PER_MINUTE_ENV, 60, 1, 600))


def concurrency() -> int:
    return int(_grade._num(CONCURRENCY_ENV, 8, 1, 32))


def opted_out(host: str) -> str:
    """The entry of this relay's own ``MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS`` covering host, or "".

    The main service refuses opted-out hosts before it asks (its list lives in its database). This is
    the second lock, from the environment only: the relay has no database.
    """
    entries = {item.strip().lower().rstrip(".")
               for item in re.split(r"[,;\s]+", str(os.getenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "") or ""))}
    entries.discard("")
    labels = str(host or "").lower().rstrip(".").split(".")
    for index in range(len(labels) - 1):
        candidate = ".".join(labels[index:])
        if candidate in entries:
            return candidate
    return ""


class Relay:
    """The relay's state and rules, apart from HTTP: the secret, what was seen, the caps, the measurement."""

    def __init__(self, secret: str, per_minute_cap: Optional[int] = None, slots: Optional[int] = None,
                 measure: Optional[Callable[..., Dict[str, Any]]] = None,
                 clock: Callable[[], float] = time.time,
                 own: Optional[Callable[[], Iterable[str]]] = None):
        why = _proto.secret_problem(str(secret or "").strip())
        if why:
            raise ConfigError(why)
        self._secret = str(secret).strip()
        self.per_minute = int(per_minute_cap if per_minute_cap is not None else per_minute())
        self.concurrency = int(slots if slots is not None else concurrency())
        self.measure = measure or _dc.measure_mx
        self.clock = clock
        self.own = own or _grade.own_addresses
        self._slots = threading.BoundedSemaphore(self.concurrency)
        self._lock = threading.Lock()
        self._seen: Dict[str, float] = {}
        self._recent: Deque[float] = deque()
        self._refused = {"count": 0, "logged_at": float("-inf")}

    @classmethod
    def from_env(cls) -> "Relay":
        return cls(_proto.relay_secret())

    # ── who is asking ────────────────────────────────────────────────────────

    def authenticate(self, timestamp: Any, signature_header: Any, body: bytes) -> str:
        """Empty when the request is signed with the secret, recent and new; else why not (for the log)."""
        signature = _proto.signature_value(signature_header)
        stamp = str(timestamp or "").strip()
        if not signature or not _DIGITS_RE.fullmatch(stamp):
            return "no signature"
        if not _proto.same(signature, _proto.sign_request(self._secret, stamp, body)):
            return "bad signature"
        now = self.clock()
        if abs(now - int(stamp)) > _proto.WINDOW:
            return "stale timestamp"
        with self._lock:
            for old in [key for key, until in self._seen.items() if until < now]:
                self._seen.pop(old, None)
            if signature in self._seen:
                return "replayed"
            if len(self._seen) >= MAX_REMEMBERED:
                return "too many requests to remember"
            # Until the request's own time has left the window, so a copy can never be fresh again.
            self._seen[signature] = int(stamp) + _proto.WINDOW + 1
        return ""

    def sign(self, request_signature: str, body: bytes) -> str:
        return "v1=" + _proto.sign_response(self._secret, request_signature, body)

    def note_refusal(self, why: str) -> None:
        """Unsigned requests are anyone's to send: one log line every ten seconds, with a count."""
        now = time.monotonic()
        with self._lock:
            self._refused["count"] += 1
            if now - self._refused["logged_at"] < 10.0:
                return
            count, self._refused["count"], self._refused["logged_at"] = self._refused["count"], 0, now
        logger.warning("mail relay: refused %d unauthenticated request(s); the last: %s", count, why)

    # ── the caps ─────────────────────────────────────────────────────────────

    def take(self) -> float:
        """Spend one of this minute's measurements: 0.0, or the seconds to wait when there is none left."""
        now = self.clock()
        with self._lock:
            while self._recent and now - self._recent[0] >= 60.0:
                self._recent.popleft()
            if len(self._recent) >= self.per_minute:
                return max(1.0, 60.0 - (now - self._recent[0]))
            self._recent.append(now)
            return 0.0

    # ── the measurement ──────────────────────────────────────────────────────

    def helo(self, asked: str) -> str:
        """The EHLO name: this relay's own setting when it has one, else the main service's."""
        if str(os.getenv("MORROW_PUBLIC_MAIL_EHLO_NAME", "") or "").strip():
            return _dc.ehlo_name()
        return asked

    def answer(self, ask: Dict[str, str]) -> Dict[str, Any]:
        """Guard, measure, bound. Raises Busy when every slot is taken."""
        host, address = ask["host"], ask["address"]
        out: Dict[str, Any] = {"host": host, "address": "", "status": "unknown", "connections": 0}
        if opted_out(host):
            out.update(status="skipped", reason="this mail host has asked not to be checked")
            return out
        # The caller says it vetted this address. It is vetted again here, where the connection is made.
        reason = _grade.refusal_reason(address, self.own())
        if reason:
            out.update(status="refused",
                       reason=f"{address} is {reason}; this check only contacts public addresses")
            return out
        if not self._slots.acquire(blocking=False):
            raise Busy()
        try:
            raw = self.measure(host, address, _dc.mail_timeout(), self.helo(ask["helo"]))
        finally:
            self._slots.release()
        return _proto.bounded_result(raw, host, address)


# ── HTTP ─────────────────────────────────────────────────────────────────────


def _refuse(code: int, error: str, retry_after: float = 0.0) -> Response:
    headers = {"Cache-Control": "no-store"}
    if retry_after:
        headers["Retry-After"] = str(int(retry_after) + 1)
    return Response(json.dumps({"error": error}).encode("ascii"), status_code=code,
                    media_type="application/json", headers=headers)


async def _body(request: Request) -> Optional[bytes]:
    """The request body, or None when its length is missing, not a number or over the limit."""
    declared = str(request.headers.get("content-length") or "")
    if not _DIGITS_RE.fullmatch(declared) or int(declared) > _proto.MAX_REQUEST_BYTES:
        return None
    chunks: List[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > _proto.MAX_REQUEST_BYTES:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


async def _probe(request: Request) -> Response:
    relay: Relay = request.app.state.relay
    body = await _body(request)
    if body is None:
        relay.note_refusal("no body, or one over the limit")
        return _refuse(413, "too_large")
    signature_header = request.headers.get(_proto.SIGNATURE_HEADER)
    why = relay.authenticate(request.headers.get(_proto.TIMESTAMP_HEADER), signature_header, body)
    if why:
        relay.note_refusal(why)
        return _refuse(401, "unauthorized")
    try:
        ask = _proto.parse_request(body)
    except _proto.RelayError as exc:
        logger.warning("mail relay: bad request (%s)", exc)
        return _refuse(400, "bad_request")
    host = ask["host"]
    wait = relay.take()
    if wait:
        logger.warning("mail relay: %s rate_limited", host)
        return _refuse(429, "rate_limited", wait)
    try:
        result = await run_in_threadpool(relay.answer, ask)
    except Busy:
        logger.warning("mail relay: %s busy", host)
        return _refuse(429, "busy", 2.0)
    except Exception as exc:
        logger.warning("mail relay: %s failed (%s)", host, type(exc).__name__)
        return _refuse(500, "failed")
    payload = json.dumps({"result": result}, separators=(",", ":")).encode("ascii")
    if len(payload) > _proto.MAX_RESPONSE_BYTES:
        logger.warning("mail relay: %s failed (answer too large)", host)
        return _refuse(500, "failed")
    logger.info("mail relay: %s %s", host, result["status"])
    return Response(payload, media_type="application/json", headers={
        _proto.SIGNATURE_HEADER: relay.sign(_proto.signature_value(signature_header), payload),
        "Cache-Control": "no-store"})


async def _healthz(_request: Request) -> Response:
    return PlainTextResponse("ok\n", headers={"Cache-Control": "no-store"})


def create_app(relay: Optional[Relay] = None) -> Starlette:
    """The ASGI app. Raises ConfigError without a usable secret, so no server starts without one
    (also under ``uvicorn --factory mail_relay_server:create_app``)."""
    app = Starlette(routes=[Route(_proto.PROBE_PATH, _probe, methods=["POST"]),
                            Route("/healthz", _healthz, methods=["GET"])])
    app.state.relay = relay or Relay.from_env()
    return app


# ── Starting it ──────────────────────────────────────────────────────────────


def _report_egress(egress: Callable[[], Dict[str, Any]]) -> None:
    """Say once, at start, whether this host can reach port 25 at all: the one thing it is for."""
    try:
        got = egress()
    except Exception as exc:
        logger.warning("mail relay: the outbound port 25 test failed (%s)", type(exc).__name__)
        return
    if got.get("state") == "open":
        logger.info("mail relay: outbound port 25 is open from this host (%s)", got.get("detail") or "")
    else:
        logger.warning("mail relay: outbound port 25 does not look open from this host (%s). Until it is, "
                       "every mail server will be reported as unreachable.", got.get("detail") or "not tested")


def main(argv: Optional[List[str]] = None, serve: Optional[Callable[..., Any]] = None,
         egress: Optional[Callable[[], Dict[str, Any]]] = None) -> int:
    parser = argparse.ArgumentParser(description="Morrow's mail probe relay (see this file's docstring).")
    parser.add_argument("--host", default=str(os.getenv(HOST_ENV, "") or "127.0.0.1").strip())
    parser.add_argument("--port", type=int, default=int(_grade._num(PORT_ENV, 8025, 1, 65535)))
    parser.add_argument("--check-config", action="store_true", help="check the settings and exit")
    parser.add_argument("--no-port-25-test", action="store_true",
                        help="do not test outbound port 25 at start")
    options = parser.parse_args(argv)
    logging.basicConfig(format="%(asctime)s %(levelname)s %(message)s")
    logger.setLevel(logging.INFO)
    cert = str(os.getenv(TLS_CERT_ENV, "") or "").strip()
    key = str(os.getenv(TLS_KEY_ENV, "") or "").strip()
    try:
        if bool(cert) != bool(key):
            raise ConfigError(f"set both {TLS_CERT_ENV} and {TLS_KEY_ENV}, or neither")
        relay = Relay.from_env()
        app = create_app(relay)
    except ConfigError as exc:
        print(f"mail relay: not starting: {exc}", file=sys.stderr)
        return 2
    if options.check_config:
        print("mail relay: settings are usable")
        return 0
    if not options.no_port_25_test:
        threading.Thread(target=_report_egress, daemon=True,
                         args=(egress or (lambda: _dc.port25_egress(force=True)),)).start()
    logger.info("mail relay: listening on %s:%d (%s), at most %d measurements a minute and %d at once",
                options.host, options.port, "https" if cert else "http: put https in front of it",
                relay.per_minute, relay.concurrency)
    if serve is None:
        import uvicorn

        serve = uvicorn.run
    serve(app, host=options.host, port=options.port, access_log=False, server_header=False,
          proxy_headers=False, ws="none", timeout_keep_alive=5, limit_concurrency=relay.concurrency + 16,
          log_level="warning", ssl_certfile=cert or None, ssl_keyfile=key or None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
