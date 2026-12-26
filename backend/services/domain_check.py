"""The whole domain in one check: Web, Mail and DNS, each with a plain verdict and what to do.

The public grade (services/public_grade.py) answers for a domain's website on port 443. This adds
the other two places a domain's cryptography lives, without sign-in, under the same budgets:

  Web   the public grade itself, read from its store or run once (never a second copy of it).
  Mail  the domain's MX records, then, for the top ``max_mx()`` hosts and only where outbound
        port 25 works and ``MORROW_PUBLIC_MAIL_CHECK=1``: one SMTP connection that reads the
        banner, says EHLO, asks for STARTTLS and sends the web check's own post-quantum-first
        ClientHello (scanner._build_client_hello) to read the key-exchange group the server picks;
        and a second that completes the TLS handshake to read the version, cipher and the
        certificate chain the server sends, then says QUIT. No MAIL FROM, no RCPT, never a message.
        From DNS and one HTTPS fetch, whether or not port 25 works: who runs the mail, MTA-STS
        (the TXT record, and the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt when
        the record says there is one), TLS-RPT and DANE (TLSA at _25._tcp.<mx>).
        Where this server cannot reach port 25, the two SMTP connections can be made by a mail
        probe relay instead (services/mail_relay.py, mail_relay_server.py): a second small server
        on a network with port 25 open that runs the same measure_mx and returns its answer.
  DNS   DNSSEC (DS at the parent, DNSKEY in the zone, and their algorithm numbers) and CAA (which
        certificate authorities may issue for the name).

Honesty rules, the same as everywhere else in the public check:
  * Port 25: many hosts block outbound port 25 (Render, where morrow.soqlab.com runs, blocks it on
    every plan: https://render.com/docs/outbound-connections). Then the mail row says the mail
    servers' encryption was not measured from this server and why; it never guesses. A relay that
    is down, slow or answers with something unusable is the same "not measured", with that reason.
  * DNSSEC: every standardised DNSSEC algorithm (RSA, ECDSA, EdDSA, DSA, GOST) is breakable by a
    large quantum computer. No post-quantum DNSSEC algorithm is standardised: as of December 2026
    the IETF has individual Internet-Drafts only (ML-DSA, and ML-DSA/SLH-DSA in Merkle Tree Ladder
    mode), none an RFC. A signature has to resist forgery only while it is being relied on, so
    this is not a harvest-now-decrypt-later exposure; the row says both things plainly.

Safety
------
DNS questions go to this server's resolver, never to an address the caller chose. Every host the
check connects to (MX hosts on 25, the MTA-STS host on 443) is resolved once and refused if any
answer is not a public address (public_grade.refusal_reason: private, loopback, link-local, CGNAT,
reserved, wrapped, this server's own); the connection then goes to that one pinned address. Opted-out
domains are refused before anything is resolved, and an opted-out MX host is skipped. Every read is
bounded in bytes and time: SMTP replies at most 2 KB a line, 64 lines and 16 KB a connection; the
TLS first flight by scanner._RecordReader; the MTA-STS policy at 64 KB (RFC 8461's own limit).

Settings
--------
``MORROW_PUBLIC_MAIL_CHECK``            0     1 opens SMTP connections to port 25 of the MX hosts
``MORROW_PUBLIC_MAIL_MAX_MX``           2     MX hosts given the SMTP check (lowest preference first)
``MORROW_PUBLIC_MAIL_TIMEOUT``          6     per-connection timeout on port 25, seconds
``MORROW_PUBLIC_MAIL_EHLO_NAME``        ""    the EHLO name (default: the public base URL's host)
``MORROW_PUBLIC_MAIL_EGRESS_TARGET``    gmail-smtp-in.l.google.com   the port-25 egress probe's host
``MORROW_PUBLIC_MAIL_RELAY_URL``        ""    https address of a mail probe relay; with the secret, the
                                              SMTP connections are made there instead of from here
``MORROW_PUBLIC_MAIL_RELAY_SECRET``     ""    the secret shared with that relay, 32 characters or more
``MORROW_PUBLIC_MAIL_RELAY_TIMEOUT``    26    seconds to wait for the relay's answer about one MX host
``MORROW_PUBLIC_DOMAIN_IP_PER_MINUTE``  10    whole-domain checks per client IP per minute
``MORROW_PUBLIC_DOMAIN_IP_PER_HOUR``    60    new checks (not stored answers) one client IP can start in an
                                              hour; never more than half the whole-service budget
``MORROW_PUBLIC_DOMAIN_PER_HOUR``       12    checks of one domain per hour, whoever asks
``MORROW_PUBLIC_DOMAIN_GLOBAL_PER_HOUR`` 600  checks per hour, whole service
The cache period is the public grade's (``MORROW_PUBLIC_GRADE_CACHE_SECONDS``).
"""

from __future__ import annotations

import json
import logging
import os
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from services import mail_relay as _relay
from services import public_grade as _grade

logger = logging.getLogger(__name__)

SMTP_PORT = 25
#: One SMTP reply line may be at most 512 octets (RFC 5321 section 4.5.3.1.5); real servers stay well
#: inside it. Anything past these limits is not read.
MAX_LINE = 2048
MAX_REPLY_LINES = 64
MAX_SMTP_BYTES = 16 * 1024
#: RFC 8461 section 3.2: a policy larger than 64 KB is invalid.
MAX_POLICY_BYTES = 64 * 1024
DNS_LIFETIME = 3.0
MAX_CAA_CLIMB = 5
DEADLINE = 28.0
EGRESS_TTL_OPEN = 6 * 3600
EGRESS_TTL_BLOCKED = 6 * 3600
#: Where DNSSEC's post-quantum future stands, with the date it was last checked.
PQ_DNSSEC_CHECKED = "2026-12-18"
PQ_DNSSEC_NOTE = ("No post-quantum DNSSEC algorithm is standardised yet. The IETF has Internet-Drafts "
                  "only (ML-DSA, and ML-DSA or SLH-DSA in Merkle Tree Ladder mode), none of them an RFC "
                  f"(checked {PQ_DNSSEC_CHECKED}). Every DNSSEC algorithm in use today, RSA, ECDSA and "
                  "EdDSA alike, could be forged by a large quantum computer. A signature only has to "
                  "hold while it is being relied on, so recording DNS today exposes nothing later.")
PQ_DNSSEC_SOURCES = (
    "https://datatracker.ietf.org/doc/draft-westerbaan-dnssec-mldsa/",
    "https://datatracker.ietf.org/doc/draft-kaizer-dnsop-ml-dsa-mtl-dnssec/",
    "https://www.iana.org/assignments/dns-sec-alg-numbers/",
)

#: The mail row's "Measured from" fact when the SMTP connections were made by the mail probe relay.
RELAY_FACT = "a separate Morrow server with port 25 open (the mail probe relay), not the one that serves this page"
RELAY_FAILED_FACT = "not measured: Morrow's mail probe relay did not give a usable answer"

_TABLES_LOCK = threading.Lock()
_TABLES_READY: set = set()
_inflight: Dict[str, threading.Lock] = {}
_inflight_lock = threading.Lock()
_egress: Dict[str, Any] = {"state": "untested", "checked_at": "", "detail": "", "target": "", "at": 0.0}
_egress_lock = threading.Lock()


class SmtpError(Exception):
    """The server's SMTP conversation was not what the protocol allows, or went over a limit."""


# ── Settings ─────────────────────────────────────────────────────────────────


def mail_check_enabled() -> bool:
    return str(os.getenv("MORROW_PUBLIC_MAIL_CHECK", "0") or "0").strip().lower() in {"1", "true", "yes", "on"}


def max_mx() -> int:
    return int(_grade._num("MORROW_PUBLIC_MAIL_MAX_MX", 2, 1, 5))


def mail_timeout() -> float:
    return float(_grade._num("MORROW_PUBLIC_MAIL_TIMEOUT", 6, 1, 20))


def ip_per_minute() -> int:
    return int(_grade._num("MORROW_PUBLIC_DOMAIN_IP_PER_MINUTE", 10, 1, 1000))


def ip_per_hour() -> int:
    return _grade.hourly_share(int(_grade._num("MORROW_PUBLIC_DOMAIN_IP_PER_HOUR", 60, 1, 100000)), global_per_hour())


def domain_per_hour() -> int:
    return int(_grade._num("MORROW_PUBLIC_DOMAIN_PER_HOUR", 12, 1, 10000))


def global_per_hour() -> int:
    return int(_grade._num("MORROW_PUBLIC_DOMAIN_GLOBAL_PER_HOUR", 600, 1, 1000000))


def ehlo_name() -> str:
    raw = str(os.getenv("MORROW_PUBLIC_MAIL_EHLO_NAME", "") or "").strip().lower()
    if not raw:
        from urllib.parse import urlparse

        from services.public_config import public_base_url

        raw = (urlparse(public_base_url() or "https://morrow.soqlab.com").hostname or "morrow.soqlab.com").lower()
    cleaned = "".join(ch for ch in raw if ch.isalnum() or ch in ".-")[:253]
    return cleaned or "morrow.soqlab.com"


def egress_target() -> str:
    return str(os.getenv("MORROW_PUBLIC_MAIL_EGRESS_TARGET", "") or "gmail-smtp-in.l.google.com").strip().lower()


# ── DNS ──────────────────────────────────────────────────────────────────────


class Dns:
    """The DNS questions this check asks, answered as presentation-format text (one string per record).

    ``query`` returns (status, records): status is "ok", "nxdomain", "noanswer", "timeout" or "error".
    Tests replace the whole object; nothing in the suite touches the network.
    """

    def __init__(self, lifetime: float = DNS_LIFETIME):
        self.lifetime = lifetime

    def _resolver(self) -> Any:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = self.lifetime
        resolver.timeout = min(2.0, self.lifetime)
        return resolver

    def query(self, name: str, rtype: str) -> Tuple[str, List[str]]:
        import dns.exception
        import dns.resolver

        try:
            answer = self._resolver().resolve(name, rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return "nxdomain", []
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return "noanswer", []
        except dns.exception.Timeout:
            return "timeout", []
        except Exception:
            return "error", []
        if answer.rrset is None:
            return "noanswer", []
        return "ok", [r.to_text() for r in list(answer.rrset)[:64]]

    def zone(self, name: str) -> str:
        """The zone apex that holds name (where DNSSEC keys and the DS live)."""
        import dns.resolver

        try:
            return str(dns.resolver.zone_for_name(name, resolver=self._resolver(),
                                                  lifetime=self.lifetime)).rstrip(".").lower()
        except Exception:
            return ""


#: IANA DNSSEC algorithm numbers: (name, family, classically deprecated). RFC 8624 says MUST NOT sign
#: with 1, 3, 5, 6, 7 and 12; every one of these, deprecated or not, falls to Shor's algorithm.
DNSSEC_ALGORITHMS: Dict[int, Tuple[str, str, bool]] = {
    1: ("RSA/MD5", "RSA", True),
    3: ("DSA/SHA-1", "DSA", True),
    5: ("RSA/SHA-1", "RSA", True),
    6: ("DSA-NSEC3-SHA1", "DSA", True),
    7: ("RSA/SHA-1-NSEC3", "RSA", True),
    8: ("RSA/SHA-256", "RSA", False),
    10: ("RSA/SHA-512", "RSA", False),
    12: ("GOST R 34.10-2001", "GOST", True),
    13: ("ECDSA P-256/SHA-256", "ECDSA", False),
    14: ("ECDSA P-384/SHA-384", "ECDSA", False),
    15: ("Ed25519", "EdDSA", False),
    16: ("Ed448", "EdDSA", False),
    17: ("SM2/SM3", "SM2", False),
    23: ("GOST R 34.10-2012", "GOST", False),
}
DS_DIGESTS = {1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384"}


def algorithm_info(number: int) -> Dict[str, Any]:
    name, family, deprecated = DNSSEC_ALGORITHMS.get(int(number), (f"algorithm {int(number)}", "unknown", False))
    return {"number": int(number), "name": name, "family": family, "deprecated": deprecated,
            # True for every algorithm with a number today; kept as a field so a future PQ number reads false.
            "quantum_vulnerable": family != "unknown"}


def parse_ds(records: Sequence[str]) -> List[Dict[str, int]]:
    """'2371 13 2 ABCD...' -> key tag, algorithm, digest type."""
    out = []
    for text in records:
        parts = str(text).split()
        if len(parts) >= 3 and all(p.isdigit() for p in parts[:3]):
            out.append({"key_tag": int(parts[0]), "algorithm": int(parts[1]), "digest_type": int(parts[2])})
    return out


def parse_dnskey(records: Sequence[str]) -> List[Dict[str, Any]]:
    """'257 3 13 base64...' -> flags, algorithm, and whether it is a key-signing key (SEP bit)."""
    out = []
    for text in records:
        parts = str(text).split()
        if len(parts) >= 3 and all(p.isdigit() for p in parts[:3]):
            flags = int(parts[0])
            out.append({"flags": flags, "algorithm": int(parts[2]), "ksk": bool(flags & 0x0001),
                        "zone_key": bool(flags & 0x0100)})
    return out


def _unquote(value: str) -> str:
    value = str(value).strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    return value.replace('\\"', '"')


def parse_caa(records: Sequence[str]) -> Dict[str, Any]:
    """'0 issue "letsencrypt.org"' -> the CAs allowed to issue, for wildcards, and the iodef contact."""
    out: Dict[str, Any] = {"issue": [], "issuewild": [], "iodef": [], "critical_unknown": [], "records": []}
    for text in records:
        match = re.match(r"^\s*(\d+)\s+([A-Za-z0-9]+)\s+(.*)$", str(text))
        if not match:
            continue
        flags, tag, value = int(match.group(1)), match.group(2).lower(), _unquote(match.group(3))
        out["records"].append({"flags": flags, "tag": tag, "value": value[:300]})
        if tag in ("issue", "issuewild"):
            ca = value.split(";", 1)[0].strip().lower()
            # An empty issuer (`issue ";"`) forbids issuance; keep it visible as "nobody".
            out[tag].append(ca or ";")
        elif tag == "iodef":
            out["iodef"].append(value[:200])
        elif flags & 0x80:
            out["critical_unknown"].append(tag)
    for key in ("issue", "issuewild"):
        out[key] = sorted(set(out[key]))
    return out


def parse_mx(records: Sequence[str]) -> Dict[str, Any]:
    """'10 aspmx.l.google.com.' -> hosts by preference; RFC 7505's null MX ('0 .') means no mail."""
    hosts = []
    for text in records:
        parts = str(text).split()
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        hosts.append({"preference": int(parts[0]), "host": parts[1].rstrip(".").lower()})
    hosts.sort(key=lambda h: (h["preference"], h["host"]))
    null = len(hosts) == 1 and hosts[0]["host"] == ""
    return {"hosts": [] if null else [h for h in hosts if h["host"]], "null_mx": null}


def parse_txt_tags(records: Sequence[str], version: str) -> Optional[Dict[str, str]]:
    """The first TXT record that starts with ``v=<version>``, as tag -> value. Joins split strings."""
    for text in records:
        joined = "".join(_unquote(p) for p in re.findall(r'"(?:[^"\\]|\\.)*"|\S+', str(text)))
        if not joined.replace(" ", "").lower().startswith(f"v={version.lower()}"):
            continue
        tags: Dict[str, str] = {}
        for part in joined.split(";"):
            key, sep, value = part.partition("=")
            if sep and key.strip():
                tags[key.strip().lower()] = value.strip()[:300]
        return tags
    return None


def parse_mta_sts_policy(text: str) -> Dict[str, Any]:
    """RFC 8461 section 3.2: key: value lines. mode is enforce, testing or none."""
    out: Dict[str, Any] = {"version": "", "mode": "", "mx": [], "max_age": None}
    for line in str(text or "").splitlines()[:200]:
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key == "version":
            out["version"] = value[:20]
        elif key == "mode":
            out["mode"] = value.lower()[:20]
        elif key == "mx":
            out["mx"].append(value.lower()[:253])
        elif key == "max_age" and value.isdigit():
            out["max_age"] = int(value)
    if out["mode"] not in ("enforce", "testing", "none"):
        out["mode"] = "invalid" if out["version"] or out["mode"] else ""
    return out


def parse_tlsa(records: Sequence[str]) -> List[Dict[str, int]]:
    """'3 1 1 ABCD...' -> usage, selector, matching type."""
    out = []
    for text in records:
        parts = str(text).split()
        if len(parts) >= 3 and all(p.isdigit() for p in parts[:3]):
            out.append({"usage": int(parts[0]), "selector": int(parts[1]), "matching_type": int(parts[2])})
    return out


#: Who runs the mail, from the MX host names. Only a label: what was measured is reported separately.
MAIL_PROVIDERS: Tuple[Tuple[str, str], ...] = (
    ("google.com", "Google"), ("googlemail.com", "Google"),
    ("outlook.com", "Microsoft 365"), ("protection.outlook.com", "Microsoft 365"),
    ("pphosted.com", "Proofpoint"), ("ppe-hosted.com", "Proofpoint"), ("mimecast.com", "Mimecast"),
    ("mimecast.co.za", "Mimecast"), ("barracudanetworks.com", "Barracuda"), ("iphmx.com", "Cisco Secure Email"),
    ("messagelabs.com", "Broadcom Email Security"), ("icloud.com", "Apple iCloud"), ("yahoodns.net", "Yahoo"),
    ("zoho.com", "Zoho"), ("zoho.eu", "Zoho"), ("messagingengine.com", "Fastmail"), ("protonmail.ch", "Proton"),
    ("amazonaws.com", "Amazon SES"), ("mx.cloudflare.net", "Cloudflare Email Routing"),
    ("cf-emailsecurity.net", "Cloudflare Email Security"),
    ("secureserver.net", "GoDaddy"), ("ovh.net", "OVHcloud"), ("ionos.com", "IONOS"), ("yandex.net", "Yandex"),
    ("mailgun.org", "Mailgun"), ("sendgrid.net", "SendGrid"), ("hornetsecurity.com", "Hornetsecurity"),
    ("trendmicro.com", "Trend Micro"), ("trendmicro.eu", "Trend Micro"), ("sophos.com", "Sophos"),
    ("forcepoint.net", "Forcepoint"), ("fireeyecloud.com", "Trellix"), ("arsmtp.com", "Agari"),
    ("qq.com", "Tencent"), ("163.com", "NetEase"), ("naver.com", "Naver"),
)


def mail_provider(hosts: Sequence[str]) -> str:
    names = []
    for host in hosts:
        h = str(host or "").lower().rstrip(".")
        for suffix, label in MAIL_PROVIDERS:
            if h == suffix or h.endswith("." + suffix):
                if label not in names:
                    names.append(label)
                break
    return " and ".join(names)


# ── SMTP ─────────────────────────────────────────────────────────────────────


def parse_reply(lines: Sequence[str]) -> Tuple[int, List[str]]:
    """One complete SMTP reply (RFC 5321 section 4.2) -> (code, the text of each line).

    Every line must carry the same three-digit code; all but the last use "-" after it. Raises
    SmtpError otherwise, so a server cannot slip an extra reply (or a STARTTLS injection) past it.
    """
    if not lines:
        raise SmtpError("empty reply")
    code = None
    texts: List[str] = []
    for i, line in enumerate(lines):
        if len(line) < 3 or not line[:3].isdigit():
            raise SmtpError("not an SMTP reply")
        sep = line[3:4]
        last = i == len(lines) - 1
        if (last and sep not in ("", " ")) or (not last and sep != "-"):
            raise SmtpError("malformed multi-line reply")
        if code is None:
            code = int(line[:3])
        elif int(line[:3]) != code:
            raise SmtpError("reply code changed inside a multi-line reply")
        texts.append(line[4:])
    return int(code or 0), texts


def ehlo_extensions(texts: Sequence[str]) -> List[str]:
    """The EHLO keywords (the first line is the server's greeting name, not an extension)."""
    out = []
    for text in list(texts)[1:]:
        word = str(text).strip().split(" ", 1)[0].upper()
        if word and re.match(r"^[A-Z0-9][A-Z0-9-]*$", word):
            out.append(word)
    return out


class SmtpReader:
    """Reads SMTP replies from a socket against one deadline and a byte budget."""

    def __init__(self, sock: Any, deadline: float, budget: int = MAX_SMTP_BYTES, clock: Callable[[], float] = time.monotonic):
        self.sock = sock
        self.deadline = deadline
        self.budget = budget
        self.clock = clock
        self.buf = b""
        self.received = 0

    def _line(self) -> str:
        while b"\n" not in self.buf:
            if len(self.buf) > MAX_LINE:
                raise SmtpError(f"a reply line longer than {MAX_LINE} bytes")
            remaining = self.deadline - self.clock()
            if remaining <= 0:
                raise socket.timeout("the mail server did not answer in time")
            self.sock.settimeout(remaining)
            chunk = self.sock.recv(4096)
            if not chunk:
                raise SmtpError("the mail server closed the connection")
            self.received += len(chunk)
            if self.received > self.budget:
                raise SmtpError(f"the mail server sent more than {self.budget} bytes")
            self.buf += chunk
        line, _, self.buf = self.buf.partition(b"\n")
        if len(line) > MAX_LINE:
            raise SmtpError(f"a reply line longer than {MAX_LINE} bytes")
        return line.rstrip(b"\r").decode("latin-1")

    def reply(self) -> Tuple[int, List[str]]:
        lines = []
        while True:
            line = self._line()
            lines.append(line)
            if len(lines) > MAX_REPLY_LINES:
                raise SmtpError(f"a reply longer than {MAX_REPLY_LINES} lines")
            if line[3:4] != "-":
                return parse_reply(lines)


def _clean_text(text: str, limit: int = 160) -> str:
    return "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(text))[:limit]


def smtp_to_starttls(sock: Any, deadline: float, helo: str) -> Dict[str, Any]:
    """Banner, EHLO and STARTTLS on a connected socket. Leaves the socket ready for a ClientHello.

    Returns banner, extensions and starttls (False: the server does not offer it, and QUIT was sent).
    Raises SmtpError or socket.timeout.
    """
    reader = SmtpReader(sock, deadline)
    code, texts = reader.reply()
    out: Dict[str, Any] = {"banner": _clean_text(texts[0] if texts else ""), "banner_code": code,
                           "extensions": [], "starttls": False}
    if code != 220:
        _quit(sock)
        raise SmtpError(f"the mail server refused the connection ({code} {_clean_text(texts[0] if texts else '', 80)})")
    sock.sendall(f"EHLO {helo}\r\n".encode("ascii"))
    code, texts = reader.reply()
    if code != 250:
        _quit(sock)
        raise SmtpError(f"the mail server refused EHLO ({code})")
    out["extensions"] = ehlo_extensions(texts)[:40]
    if "STARTTLS" not in out["extensions"]:
        _quit(sock)
        return out
    sock.sendall(b"STARTTLS\r\n")
    code, texts = reader.reply()
    if code != 220:
        _quit(sock)
        raise SmtpError(f"the mail server offered STARTTLS but refused it ({code})")
    if reader.buf:
        # Anything after the 220 and before our ClientHello would be read as if it came over TLS.
        raise SmtpError("the mail server sent data after agreeing to STARTTLS")
    out["starttls"] = True
    return out


def _quit(sock: Any) -> None:
    try:
        sock.sendall(b"QUIT\r\n")
    except Exception:
        pass


def _connect(address: str, timeout: float) -> socket.socket:
    return socket.create_connection((address, SMTP_PORT), timeout=timeout)


def smtp_key_exchange(address: str, mx_host: str, timeout: float, helo: str,
                      connect: Callable[[str, float], Any] = _connect) -> Dict[str, Any]:
    """Connection one: STARTTLS, then the web check's own ClientHello (post-quantum groups first)."""
    import scanner

    out: Dict[str, Any] = {"connected": False, "starttls": None, "extensions": [], "banner": "",
                           "key_exchange": "", "key_exchange_family": "", "post_quantum": False,
                           "key_exchange_observed": False, "reason": ""}
    deadline = time.monotonic() + 2 * timeout
    try:
        sock = connect(address, timeout)
    except OSError as exc:
        out["reason"] = f"no connection on port {SMTP_PORT}: {_clean_text(str(exc), 120)}"
        return out
    out["connected"] = True
    with sock:
        try:
            got = smtp_to_starttls(sock, deadline, helo)
            out.update(banner=got["banner"], extensions=got["extensions"], starttls=got["starttls"])
            if not got["starttls"]:
                out["reason"] = "the mail server does not offer STARTTLS, so mail to it travels unencrypted"
                return out
            sock.sendall(scanner._build_client_hello(mx_host))
            reader = scanner._RecordReader(sock, min(deadline, time.monotonic() + 2 * timeout))
            group_id, _retry, reason = scanner.read_key_exchange_group(reader)
        except socket.timeout:
            out["reason"] = "the mail server did not answer in time"
            return out
        except (SmtpError, scanner.TLSParseError) as exc:
            out["reason"] = _clean_text(str(exc), 200)
            return out
        except OSError as exc:
            out["reason"] = f"the connection failed: {_clean_text(str(exc), 120)}"
            return out
    if group_id is None:
        out["reason"] = _clean_text(reason, 200)
        return out
    name = scanner.TLS_NAMED_GROUPS.get(group_id, f"unknown-group-0x{group_id:04x}")
    family = scanner.classify_key_exchange_group(name)
    out.update(key_exchange=name, key_exchange_family=family, key_exchange_observed=True,
               post_quantum=family in ("pq_hybrid", "pq_pure"))
    return out


def _openssl_handshake(sock: Any, mx_host: str, deadline: float) -> Dict[str, Any]:
    """Finish a TLS handshake over an SMTP socket already past STARTTLS; read the served chain.

    pyOpenSSL, because Python's ssl module exposes the chain only from 3.13 (production runs 3.11).
    The certificate is not verified: mail servers deliver opportunistically, and what matters here
    is which keys the chain holds, not whether a browser would accept it.
    """
    import select

    from cryptography.hazmat.primitives import serialization
    from OpenSSL import SSL

    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_verify(SSL.VERIFY_NONE, lambda *a: True)
    sock.setblocking(False)
    conn = SSL.Connection(ctx, sock)
    try:
        conn.set_tlsext_host_name(mx_host.encode("idna"))
    except Exception:
        pass
    conn.set_connect_state()
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("the TLS handshake took too long")
        try:
            conn.do_handshake()
            break
        except SSL.WantReadError:
            if not select.select([sock], [], [], left)[0]:
                raise socket.timeout("the TLS handshake took too long")
        except SSL.WantWriteError:
            if not select.select([], [sock], [], left)[1]:
                raise socket.timeout("the TLS handshake took too long")
        except SSL.Error as exc:
            raise OSError(f"TLS handshake failed: {exc}") from None
    chain = []
    for item in (conn.get_peer_cert_chain() or [])[:8]:
        chain.append(item.to_cryptography().public_bytes(serialization.Encoding.DER))
    out = {"version": str(conn.get_protocol_version_name() or ""), "cipher": str(conn.get_cipher_name() or ""),
           "chain_der": chain}
    try:
        conn.send(b"QUIT\r\n")
    except Exception:
        pass
    return out


def _version_label(name: str) -> str:
    return {"TLSv1": "1.0", "TLSv1.1": "1.1", "TLSv1.2": "1.2", "TLSv1.3": "1.3"}.get(str(name or ""), str(name or ""))


def chain_summary(chain_der: Sequence[bytes]) -> Dict[str, Any]:
    """The key types in the served chain (leaf first) and, once services/ca_p256 is present, the
    March 2027 P-256 CA verdict for it."""
    import scanner

    info = scanner._analyze_cert_chain(list(chain_der or []))
    certs = [{"subject": _clean_text(c.get("subject") or "", 200), "issuer": _clean_text(c.get("issuer") or "", 200),
              "key": _clean_text(c.get("key") or "", 60), "not_after": c.get("not_after") or ""}
             for c in info.get("cert_chain") or []]
    out: Dict[str, Any] = {"certificates": certs, "leaf": _grade._cert_facts(chain_der[0]) if chain_der else {}}
    out["p256_ca"] = p256_ca_view(chain_der)
    return out


def p256_ca_view(chain_der: Sequence[bytes]) -> Optional[Dict[str, Any]]:
    """The hook for the March 2027 P-256 CA rule (services/ca_p256.py). None while it is absent."""
    try:
        from services import ca_p256  # type: ignore[attr-defined]
    except ImportError:
        return None
    try:
        view = ca_p256.view(ca_p256.inspect_der(list(chain_der or [])))
    except Exception:
        return None
    return {k: view.get(k) for k in ("state", "affected", "severity", "headline", "fix") if k in view}


def smtp_certificate(address: str, mx_host: str, timeout: float, helo: str,
                     connect: Callable[[str, float], Any] = _connect) -> Dict[str, Any]:
    """Connection two: STARTTLS, a full TLS handshake for version, cipher and chain, then QUIT."""
    out: Dict[str, Any] = {"tls_version": "", "cipher": "", "chain": {}, "reason": ""}
    deadline = time.monotonic() + 2 * timeout
    try:
        sock = connect(address, timeout)
    except OSError as exc:
        out["reason"] = f"no connection on port {SMTP_PORT}: {_clean_text(str(exc), 120)}"
        return out
    with sock:
        try:
            got = smtp_to_starttls(sock, deadline, helo)
            if not got["starttls"]:
                out["reason"] = "no STARTTLS"
                return out
            tls = _openssl_handshake(sock, mx_host, deadline)
        except ImportError:
            out["reason"] = "this server cannot read certificate chains (pyOpenSSL is missing)"
            return out
        except socket.timeout:
            out["reason"] = "the mail server did not finish the TLS handshake in time"
            return out
        except (SmtpError, OSError) as exc:
            out["reason"] = _clean_text(str(exc), 200)
            return out
    out["tls_version"] = _version_label(tls["version"])
    out["cipher"] = _clean_text(tls["cipher"], 80)
    out["chain"] = chain_summary(tls["chain_der"])
    return out


def mx_address(host: str) -> Tuple[str, str]:
    """(pinned public address, "") or ("", why the host may not be contacted)."""
    from services import alert_routing

    try:
        addresses = alert_routing.resolve_host(host, SMTP_PORT)
    except (OSError, UnicodeError):
        return "", f"{host} does not resolve"
    if not addresses:
        return "", f"{host} does not resolve"
    own = _grade.own_addresses()
    for address in addresses:
        reason = _grade.refusal_reason(address, own)
        if reason:
            return "", (f"{host} resolves to an address that is not on the public internet ({reason}); "
                        "this check only contacts public addresses")
    ipv4 = [a for a in addresses if ":" not in str(a)]
    return str((ipv4 or list(addresses))[0]), ""


def measure_mx(host: str, address: str, timeout: float, helo: str,
               connect: Callable[[str, float], Any] = _connect) -> Dict[str, Any]:
    """Both SMTP connections to one MX host, at an address the caller has already vetted.

    The one measuring function: probe_mx calls it in this process, and the mail probe relay
    (mail_relay_server.py) calls it on a host where port 25 is open.
    """
    out: Dict[str, Any] = {"host": host, "address": address, "status": "unknown", "connections": 0}
    kx = smtp_key_exchange(address, host, timeout, helo, connect)
    out["connections"] += 1
    out.update({k: kx[k] for k in ("starttls", "extensions", "banner", "key_exchange", "key_exchange_family",
                                   "post_quantum", "key_exchange_observed")})
    if not kx["connected"]:
        out.update(status="unreachable", reason=kx["reason"])
        return out
    if kx["starttls"] is False:
        out.update(status="no_starttls", reason=kx["reason"])
        return out
    if kx["key_exchange_observed"]:
        out["status"] = "pq" if kx["post_quantum"] else "classical"
    else:
        out["reason"] = kx["reason"]
    if kx["starttls"]:
        cert = smtp_certificate(address, host, timeout, helo, connect)
        out["connections"] += 1
        out.update(tls_version=cert["tls_version"], cipher=cert["cipher"], chain=cert["chain"])
        if cert["reason"]:
            out["certificate_reason"] = cert["reason"]
    return out


def probe_mx(host: str, timeout: Optional[float] = None, helo: str = "",
             connect: Callable[[str, float], Any] = _connect,
             resolve: Callable[[str], Tuple[str, str]] = mx_address,
             relay: Optional[Callable[[str, str, str], Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Both SMTP connections to one MX host, behind the SSRF guard. Never raises.

    With a mail probe relay configured (services/mail_relay.py) the connections are made there, to
    the address resolved and vetted here; the relay vets it again. A relay that fails is reported
    as ``relay_failed``: never a guess, and never an older answer passed off as this one.
    """
    from services import public_check

    t = float(timeout if timeout is not None else mail_timeout())
    out: Dict[str, Any] = {"host": host, "address": "", "status": "unknown", "connections": 0}
    if public_check.opted_out(host):
        out.update(status="skipped", reason="this mail host has asked not to be checked")
        return out
    address, refused = resolve(host)
    if refused:
        out.update(status="refused", reason=refused)
        return out
    out["address"] = address
    helo = helo or ehlo_name()
    if relay is None and _relay.usable():
        relay = _relay.measure
    if relay is not None:
        try:
            got = relay(host, address, helo)
        except _relay.RelayError as exc:
            out.update(status="relay_failed", via="relay", reason=str(exc))
            return out
        got["via"] = "relay"
        return got
    return measure_mx(host, address, t, helo, connect)


# ── Port 25 egress ───────────────────────────────────────────────────────────


def port25_egress(force: bool = False, connect: Callable[[str, float], Any] = _connect,
                  resolve: Callable[[str], Tuple[str, str]] = mx_address) -> Dict[str, Any]:
    """Can this server open a connection to port 25 at all? One TCP connection, banner, QUIT.

    Cached for hours: the answer is a property of the hosting network, not of any domain. When a test
    is already running, the last answer is returned rather than waiting for it.
    """
    now = time.monotonic()
    ttl = EGRESS_TTL_OPEN if _egress["state"] == "open" else EGRESS_TTL_BLOCKED
    if not force and _egress["state"] != "untested" and now - float(_egress["at"]) < ttl:
        return _egress_view()
    if not _egress_lock.acquire(blocking=False):
        return _egress_view()
    try:
        target = egress_target()
        address, refused = resolve(target)
        state, detail = "untested", ""
        if refused:
            detail = refused
        else:
            try:
                sock = connect(address, 4.0)
            except socket.timeout:
                state, detail = "blocked", "connecting to port 25 timed out: outbound port 25 is blocked on this network"
            except OSError as exc:
                state, detail = "blocked", f"no connection to port 25: {_clean_text(str(exc), 120)}"
            else:
                with sock:
                    try:
                        code, _texts = SmtpReader(sock, time.monotonic() + 4.0).reply()
                        state, detail = "open", f"{target} answered on port 25 ({code})"
                    except (SmtpError, OSError) as exc:
                        state, detail = "open", f"connected to port 25, but no greeting: {_clean_text(str(exc), 100)}"
                    _quit(sock)
        _egress.update(state=state, detail=detail, target=target, checked_at=_grade.iso(_grade.now_utc()),
                       at=time.monotonic())
        return _egress_view()
    finally:
        _egress_lock.release()


def _egress_view() -> Dict[str, Any]:
    return {k: _egress[k] for k in ("state", "detail", "target", "checked_at")}


def health() -> Dict[str, Any]:
    """For GET /api/public/domain-health: whether the mail check is on and whether port 25 works."""
    out = {"mail_check_enabled": mail_check_enabled(), "port_25": port25_egress(),
           "max_mx": max_mx(), "ehlo_name": ehlo_name()}
    relay = _relay.status()
    if relay:
        # Only when a relay is configured (or half configured): which host it is, whether the
        # settings are usable, and how the last call went. Never the secret.
        out["mail_relay"] = relay
    return out


# ── The three parts ──────────────────────────────────────────────────────────


def dns_part(host: str, resolver: Optional[Dns] = None) -> Dict[str, Any]:
    """DNSSEC and CAA for the zone holding host. Never raises."""
    r = resolver or Dns()
    zone = r.zone(host) or host
    ds_status, ds_records = r.query(zone, "DS")
    key_status, key_records = r.query(zone, "DNSKEY")
    ds = parse_ds(ds_records)
    keys = parse_dnskey(key_records)
    algorithms = sorted({d["algorithm"] for d in ds} | {k["algorithm"] for k in keys if k["zone_key"]})
    if ds:
        state = "signed"
    elif keys:
        state = "island"            # keys in the zone, but nothing at the parent points to them
    elif "timeout" in (ds_status, key_status) or "error" in (ds_status, key_status):
        state = "unknown"
    else:
        state = "unsigned"
    caa: Dict[str, Any] = {"found_at": "", "issue": [], "issuewild": [], "iodef": [], "records": [], "status": ""}
    name = host
    for _ in range(MAX_CAA_CLIMB):
        status, records = r.query(name, "CAA")
        if status in ("timeout", "error"):
            caa["status"] = "unknown"
            break
        parsed = parse_caa(records)
        if parsed["records"]:
            caa.update(parsed)
            caa["found_at"] = name
            caa["status"] = "set"
            break
        if name == zone or name.count(".") < 2:
            caa["status"] = "none"
            break
        name = name.split(".", 1)[1]
    else:
        caa["status"] = "none"
    return {
        "host": host,
        "zone": zone,
        "dnssec": {"state": state, "algorithms": [algorithm_info(a) for a in algorithms],
                   "ds": ds[:8], "ds_digests": sorted({DS_DIGESTS.get(d["digest_type"], str(d["digest_type"])) for d in ds}),
                   "dnskey_count": len(keys), "pq_note": PQ_DNSSEC_NOTE, "pq_sources": list(PQ_DNSSEC_SOURCES)},
        "caa": caa,
    }


def _fetch_mta_sts_policy(mail_domain: str, deadline: float) -> Dict[str, Any]:
    from services import third_party

    host = f"mta-sts.{mail_domain}"
    try:
        address = _grade.resolve_pinned(host)
    except _grade.GradeError as exc:
        return {"fetched": False, "reason": exc.detail}
    try:
        got = third_party._http_get(address, host, "/.well-known/mta-sts.txt", min(5.0, max(1.0, deadline - time.monotonic())),
                                    max_bytes=MAX_POLICY_BYTES, deadline=deadline)
    except Exception as exc:
        return {"fetched": False, "reason": f"no answer from {host}: {type(exc).__name__}"}
    if got.get("status") != 200:
        return {"fetched": False, "reason": f"{host} answered {got.get('status') or 'nothing usable'}"}
    policy = parse_mta_sts_policy(bytes(got.get("body") or b"")[:MAX_POLICY_BYTES].decode("utf-8", "replace"))
    return {"fetched": True, **policy}


def mail_part(host: str, zone: str = "", resolver: Optional[Dns] = None, deadline: Optional[float] = None,
              smtp: Optional[bool] = None, probe: Callable[..., Dict[str, Any]] = probe_mx,
              fetch_policy: Callable[[str, float], Dict[str, Any]] = _fetch_mta_sts_policy,
              egress: Callable[[], Dict[str, Any]] = port25_egress) -> Dict[str, Any]:
    """MX, provider, MTA-STS, TLS-RPT, DANE and (when allowed and possible) the SMTP probe. Never raises."""
    r = resolver or Dns()
    end = deadline or (time.monotonic() + DEADLINE)
    mail_domain = host
    status, records = r.query(host, "MX")
    mx = parse_mx(records)
    if not mx["hosts"] and not mx["null_mx"] and zone and zone != host:
        z_status, z_records = r.query(zone, "MX")
        z_mx = parse_mx(z_records)
        if z_mx["hosts"] or z_mx["null_mx"]:
            mail_domain, status, mx = zone, z_status, z_mx
    out: Dict[str, Any] = {"mail_domain": mail_domain, "mx": mx["hosts"][:10], "null_mx": mx["null_mx"],
                           "dns_status": status, "provider": mail_provider([h["host"] for h in mx["hosts"]]),
                           "mta_sts": {"published": False}, "tls_rpt": False, "dane": [], "smtp": {}}
    if not mx["hosts"]:
        return out
    sts_status, sts_records = r.query(f"_mta-sts.{mail_domain}", "TXT")
    sts = parse_txt_tags(sts_records, "STSv1")
    if sts is not None:
        out["mta_sts"] = {"published": True, "id": sts.get("id", "")[:64]}
        out["mta_sts"].update(fetch_policy(mail_domain, end))
    _s, rpt_records = r.query(f"_smtp._tls.{mail_domain}", "TXT")
    out["tls_rpt"] = parse_txt_tags(rpt_records, "TLSRPTv1") is not None
    top = [h["host"] for h in mx["hosts"][:max_mx()]]
    for mx_host in top:
        _t, tlsa = r.query(f"_25._tcp.{mx_host}", "TLSA")
        parsed = parse_tlsa(tlsa)
        if parsed:
            out["dane"].append({"host": mx_host, "records": parsed[:8]})
    if smtp is None:
        smtp = mail_check_enabled() or _relay.usable()
    if not smtp:
        port = egress()
        out["smtp"] = {"measured": False, "why": "switched_off", "port_25": port}
        return out
    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=len(top)) as pool:
        futures = [pool.submit(probe, mx_host) for mx_host in top]
        for f in futures:
            try:
                results.append(f.result(timeout=max(0.5, end - time.monotonic())))
            except Exception as exc:
                results.append({"host": "", "status": "unknown", "reason": type(exc).__name__})
    if results and all(h.get("status") == "unreachable" for h in results):
        out["smtp"] = {"measured": False, "why": "unreachable", "hosts": results}
    elif results and any(h.get("status") == "relay_failed" for h in results) and all(
            h.get("status") in ("relay_failed", "unreachable", "skipped", "refused") for h in results):
        # The relay did not answer for at least one host and nothing was measured on the others.
        out["smtp"] = {"measured": False, "why": "relay_unavailable", "hosts": results}
    else:
        out["smtp"] = {"measured": True, "hosts": results}
    if any(h.get("via") == "relay" for h in results):
        out["smtp"]["via"] = "relay"
    return out


def web_part(host: str, client_ip: str) -> Dict[str, Any]:
    """The public grade, from its store when young enough, else one guarded check (not charged twice)."""
    try:
        cached = _grade.latest(host, _grade.cache_seconds())
        result = cached if cached is not None else _grade.check(host, client_ip, charge=False)
    except _grade.GradeError as exc:
        return {"ok": False, "error": exc.error, "detail": exc.detail}
    kx = result.get("key_exchange") or {}
    return {"ok": True, "grade": result.get("grade"), "summary": result.get("summary") or "",
            "key_exchange": kx.get("group") or "", "post_quantum": bool(kx.get("post_quantum")),
            "tls": (result.get("tls") or {}).get("negotiated") or "", "scanned_at": result.get("scanned_at") or ""}


# ── Verdicts: one plain line and one thing to do, per row ────────────────────


def _row(tone: str, label: str, headline: str, todo: str, href: str = "", link: str = "") -> Dict[str, str]:
    out = {"tone": tone, "label": label, "headline": headline, "todo": todo}
    if href:
        out.update(href=href, link=link or "Show me how")
    return out


def web_verdict(domain: str, web: Dict[str, Any]) -> Dict[str, str]:
    if not web.get("ok"):
        if web.get("error") == "unreachable":
            return _row("none", "No website", f"Nothing answered on port 443 at {domain}.",
                        "Nothing to do if this name has no website.")
        return _row("unknown", "Not checked", str(web.get("detail") or "The website could not be graded."),
                    "Try again in a few minutes.")
    grade = str(web.get("grade") or "?")
    group = web.get("key_exchange") or "a classical group"
    if web.get("post_quantum"):
        tone = "good"
        headline = f"Grade {grade}: post-quantum key exchange ({group})."
        todo = "Nothing to change." if grade == "A" else "One housekeeping fix is left; see the grade."
    elif grade in ("C", "D"):
        tone = "warn"
        headline = f"Grade {grade}: classical key exchange ({group}). Traffic recorded today could be read later."
        todo = "Turn on X25519MLKEM768 where TLS ends (your server or CDN)."
    else:
        tone = "bad"
        headline = f"Grade {grade}: {web.get('summary') or 'legacy or missing encryption.'}"
        todo = "Fix the legacy settings, then turn on X25519MLKEM768."
    return _row(tone, f"Grade {grade}", headline, todo, f"/{domain}#make-safe",
                "Make it safe" if tone != "good" else "See the grade")


def _sts_todo(mail: Dict[str, Any]) -> str:
    sts = mail.get("mta_sts") or {}
    if not sts.get("published"):
        return ("Publish an MTA-STS policy in enforce mode, so other mail servers must use TLS to reach you "
                "and cannot be talked out of it.")
    mode = sts.get("mode")
    if mode == "testing":
        return "Move your MTA-STS policy from testing to enforce."
    if sts.get("fetched") is False:
        return ("Your MTA-STS record is there, but its policy could not be read (" + str(sts.get("reason") or "no answer").rstrip(".")
                + "), so other servers ignore it. Serve the policy in enforce mode.")
    if mode in ("none", "invalid"):
        return "Your MTA-STS policy is not in force (mode: " + str(mode) + "). Set it to enforce."
    return ""


def _who(mail: Dict[str, Any]) -> str:
    provider = mail.get("provider") or ""
    hosts = [h["host"] for h in mail.get("mx") or []]
    return provider or (hosts[0] if hosts else "")


def mail_verdict(mail: Dict[str, Any]) -> Dict[str, str]:
    md = mail.get("mail_domain") or ""
    if mail.get("null_mx"):
        return _row("none", "No mail", f"{md} says it accepts no mail (a null MX record).", "Nothing to do.")
    if not mail.get("mx"):
        if mail.get("dns_status") in ("timeout", "error"):
            return _row("unknown", "Not checked", "The MX lookup did not answer in time.", "Try again in a few minutes.")
        return _row("none", "No mail", f"{md} has no MX record, so other servers do not deliver mail to it.",
                    "Nothing to do if this name has no mail.")
    who = _who(mail)
    run_by = (f"Mail is handled by {who}. " if mail.get("provider") else f"Mail goes to {who}. ") if who else ""
    smtp = mail.get("smtp") or {}
    sts_todo = _sts_todo(mail)
    provider = mail.get("provider")
    change = (f"The key exchange is {provider}'s to change; ask them when their mail servers will offer "
              "X25519MLKEM768." if provider else
              "On your mail server, run OpenSSL 3.5 or later and put X25519MLKEM768 first in its TLS group list "
              "(Postfix: tls_eecdh_auto_curves; Exim: tls_eccurve).")
    if not smtp.get("measured"):
        port = smtp.get("port_25") or {}
        if smtp.get("why") == "unreachable":
            why = "none of its mail servers accepted a connection on port 25 from Morrow."
        elif smtp.get("why") == "relay_unavailable":
            why = "the separate server Morrow measures mail servers from did not give a usable answer."
        elif port.get("state") == "blocked":
            why = "this server's host blocks outbound port 25, so Morrow cannot reach any mail server from here."
        else:
            why = "the mail-server check is switched off on this server."
        return _row("unknown", "Not measured", f"{run_by}Their encryption was not measured: {why}",
                    sts_todo or "Nothing to add on the DNS side: MTA-STS is in enforce mode.")
    hosts = [h for h in smtp.get("hosts") or []
             if h.get("status") not in ("skipped", "refused", "unreachable", "relay_failed")]
    if any(h.get("status") == "no_starttls" for h in hosts):
        bad = next(h for h in hosts if h.get("status") == "no_starttls")
        return _row("bad", "Unencrypted", f"{run_by}{bad['host']} does not offer STARTTLS: mail to it travels in the clear.",
                    "Turn on STARTTLS on every MX host, then publish MTA-STS in enforce mode.")
    seen = [h for h in hosts if h.get("status") in ("pq", "classical")]
    if not seen:
        return _row("unknown", "Not measured", f"{run_by}The key exchange of its mail servers could not be read.",
                    sts_todo or "Try again later.")
    if all(h["status"] == "pq" for h in seen):
        group = seen[0].get("key_exchange") or "a hybrid group"
        return _row("good", "Post-quantum", f"{run_by}Its mail servers chose {group}: mail recorded in transit stays private.",
                    sts_todo or "Nothing to change.")
    classical = next(h for h in seen if h["status"] == "classical")
    return _row("warn", "Classical", f"{run_by}{classical['host']} chose {classical.get('key_exchange') or 'a classical group'}: "
                "mail recorded in transit today could be read later.", change + (" " + sts_todo if sts_todo else ""))


def dns_verdict(dns: Dict[str, Any]) -> Dict[str, str]:
    sec = dns.get("dnssec") or {}
    caa = dns.get("caa") or {}
    zone = dns.get("zone") or ""
    algos = sec.get("algorithms") or []
    names = ", ".join(f"{a['name']} (algorithm {a['number']})" for a in algos)
    caa_line = ""
    if caa.get("status") == "set":
        issuers = [i for i in caa.get("issue") or [] if i != ";"]
        caa_line = (" CAA: only " + ", ".join(issuers) + " may issue certificates." if issuers
                    else " CAA: no certificate authority may issue.")
    elif caa.get("status") == "none":
        caa_line = " No CAA record: any certificate authority may issue for it."
    caa_todo = " Add CAA records naming the certificate authorities you use." if caa.get("status") == "none" else ""
    state = sec.get("state")
    if state == "signed":
        if any(a.get("deprecated") for a in algos):
            return _row("bad", "Weak signing", f"{zone} is signed with {names}, which is deprecated and weak "
                        f"even without a quantum computer.{caa_line}",
                        "Roll your DNSSEC keys to ECDSA P-256 (algorithm 13) or Ed25519 (algorithm 15)." + caa_todo)
        return _row("good", "Signed", f"{zone} is signed with {names}: the strongest kind available today, though "
                    f"no DNSSEC algorithm resists a quantum computer yet and none that does is standardised.{caa_line}",
                    ("Nothing to change now; when a post-quantum algorithm is standardised, Morrow will say so here."
                     if not caa_todo else caa_todo.strip()))
    if state == "island":
        return _row("warn", "Not anchored", f"{zone} has DNSSEC keys, but the parent zone has no DS record, so no "
                    f"resolver checks its signatures.{caa_line}",
                    "Add the DS record at your registrar." + caa_todo)
    if state == "unsigned":
        return _row("warn", "Unsigned", f"{zone} is not signed with DNSSEC, so its answers can be forged today, "
                    f"no quantum computer needed.{caa_line}",
                    "Turn on DNSSEC at your DNS provider (ECDSA P-256, algorithm 13)." + caa_todo)
    return _row("unknown", "Not checked", "The DNSSEC lookups did not answer in time." + caa_line, "Try again in a few minutes.")


def web_facts(web: Dict[str, Any]) -> List[List[str]]:
    if not web.get("ok"):
        return [["Website", str(web.get("detail") or "not graded")]]
    return [["Grade", str(web.get("grade") or "")], ["Key exchange", str(web.get("key_exchange") or "not observed")],
            ["TLS", str(web.get("tls") or "")], ["Graded", str(web.get("scanned_at") or "")[:16].replace("T", " ") + " UTC"]]


def _chain_keys(chain: Dict[str, Any]) -> str:
    return ", ".join(str(c.get("key") or "?") for c in (chain or {}).get("certificates") or [])


def _host_line(h: Dict[str, Any]) -> str:
    status = h.get("status")
    if status in ("pq", "classical"):
        parts = [str(h.get("key_exchange") or "")]
        if h.get("tls_version"):
            parts.append("TLS " + str(h["tls_version"]))
        keys = _chain_keys(h.get("chain") or {})
        if keys:
            parts.append("chain keys: " + keys)
        return ", ".join(p for p in parts if p)
    if status == "no_starttls":
        return "no STARTTLS: mail arrives unencrypted"
    return str(h.get("reason") or status or "not checked")


def mail_facts(mail: Dict[str, Any]) -> List[List[str]]:
    out: List[List[str]] = []
    if not mail.get("mx"):
        return [["MX records", "null MX: accepts no mail" if mail.get("null_mx") else "none"]]
    out.append(["MX records", ", ".join(f"{h['preference']} {h['host']}" for h in mail["mx"][:3])
                + (f" and {len(mail['mx']) - 3} more" if len(mail["mx"]) > 3 else "")])
    if mail.get("provider"):
        out.append(["Run by", str(mail["provider"])])
    sts = mail.get("mta_sts") or {}
    if not sts.get("published"):
        sts_text = "not published"
    elif sts.get("fetched") is False:
        sts_text = "record published, policy unreadable"
    else:
        sts_text = f"mode {sts.get('mode') or 'unknown'}"
    out.append(["MTA-STS", sts_text])
    out.append(["TLS reporting (TLS-RPT)", "yes" if mail.get("tls_rpt") else "no"])
    dane = mail.get("dane") or []
    out.append(["DANE (TLSA)", f"on {len(dane)} of the MX hosts checked" if dane else "none"])
    smtp = mail.get("smtp") or {}
    if smtp.get("via") == "relay":
        out.append(["Measured from", RELAY_FAILED_FACT if smtp.get("why") == "relay_unavailable" else RELAY_FACT])
    if smtp.get("hosts") is not None and smtp.get("measured", True):
        for h in smtp.get("hosts") or []:
            out.append([str(h.get("host") or "MX host"), _host_line(h)])
            p256 = ((h.get("chain") or {}).get("p256_ca") or {})
            if p256.get("headline"):
                out.append(["March 2027 CA rule", str(p256["headline"])])
    else:
        if smtp.get("via") != "relay":
            port = smtp.get("port_25") or {}
            state = {"open": "open", "blocked": "blocked", "untested": "not tested"}.get(str(port.get("state")), "not tested")
            out.append(["Port 25 from Morrow", state + (f": {port['detail']}" if port.get("detail") else "")])
        if smtp.get("why") in ("unreachable", "relay_unavailable"):
            for h in smtp.get("hosts") or []:
                out.append([str(h.get("host") or "MX host"), _host_line(h)])
    return out


def dns_facts(dns: Dict[str, Any]) -> List[List[str]]:
    sec = dns.get("dnssec") or {}
    caa = dns.get("caa") or {}
    state = {"signed": "signed (DS at the parent)", "island": "keys in the zone, no DS at the parent",
             "unsigned": "not signed", "unknown": "not answered"}.get(str(sec.get("state")), "not answered")
    out = [["Zone", str(dns.get("zone") or "")], ["DNSSEC", state]]
    algos = sec.get("algorithms") or []
    if algos:
        out.append(["Signing algorithms", "; ".join(
            f"{a['name']} ({a['number']}): " + ("deprecated, and " if a.get("deprecated") else "")
            + "breakable by a quantum computer" for a in algos)])
    if sec.get("ds_digests"):
        out.append(["DS digest", ", ".join(sec["ds_digests"])])
    out.append(["Post-quantum DNSSEC", "not standardised yet: IETF drafts only (checked " + PQ_DNSSEC_CHECKED + ")"])
    if caa.get("status") == "set":
        issue = [i if i != ";" else "nobody" for i in caa.get("issue") or []]
        out.append(["CAA: may issue", ", ".join(issue) or "not restricted"])
        if caa.get("issuewild"):
            out.append(["CAA: wildcards", ", ".join(i if i != ";" else "nobody" for i in caa["issuewild"])])
        if caa.get("iodef"):
            out.append(["CAA: reports to", ", ".join(caa["iodef"][:2])])
        if caa.get("found_at") and caa.get("found_at") != dns.get("host"):
            out.append(["CAA found at", str(caa["found_at"])])
    elif caa.get("status") == "none":
        out.append(["CAA", "none: any certificate authority may issue"])
    else:
        out.append(["CAA", "not answered"])
    return out


def build(domain: str, web: Dict[str, Any], mail: Dict[str, Any], dns: Dict[str, Any], checked_at: str) -> Dict[str, Any]:
    rows = {"web": web_verdict(domain, web), "mail": mail_verdict(mail), "dns": dns_verdict(dns)}
    rows["web"]["facts"] = web_facts(web)
    rows["mail"]["facts"] = mail_facts(mail)
    rows["dns"]["facts"] = dns_facts(dns)
    return {
        "domain": domain, "checked_at": checked_at, "cached": False,
        "rows": rows,
        "web": web, "mail": mail, "dns": dns,
        "limits": ["Web is the website on port 443. Mail is what other mail servers see on port 25 of your MX "
                   "hosts, not the connection your staff's mail apps use.",
                   "DNS answers come from Morrow's resolver; DNSSEC is reported from the DS and DNSKEY records, "
                   "not by validating every signature."],
    }


# ── Storage: public_domain_checks (feature store, next to public_grade_checks) ──


def init_tables() -> None:
    identity = _grade._db_identity()
    if identity in _TABLES_READY:
        return
    with _TABLES_LOCK:
        if identity in _TABLES_READY:
            return
        from db_feature_store import feature_conn

        with feature_conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS public_domain_checks (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain      TEXT NOT NULL,
                    checked_at  TEXT NOT NULL,
                    result_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_public_domain_checks_domain
                    ON public_domain_checks (domain, checked_at);
                """
            )
            conn.commit()
        _TABLES_READY.add(identity)


def store(result: Dict[str, Any]) -> None:
    from db_feature_store import feature_conn

    init_tables()
    stored = dict(result)
    stored.pop("cached", None)
    with feature_conn() as conn:
        conn.execute("INSERT INTO public_domain_checks (domain, checked_at, result_json) VALUES (?, ?, ?)",
                     (str(result.get("domain")), str(result.get("checked_at")),
                      json.dumps(stored, separators=(",", ":"), sort_keys=True)))
        conn.commit()


def latest(domain: str, max_age_seconds: Optional[int] = None) -> Optional[Dict[str, Any]]:
    from db_feature_store import feature_conn

    init_tables()
    sql = "SELECT result_json FROM public_domain_checks WHERE domain = ?"
    params: List[Any] = [domain]
    if max_age_seconds is not None:
        sql += " AND checked_at >= ?"
        params.append(_grade.iso(_grade.now_utc() - timedelta(seconds=int(max_age_seconds))))
    sql += " ORDER BY checked_at DESC, id DESC LIMIT 1"
    with feature_conn() as conn:
        row = conn.execute(sql, tuple(params)).fetchone()
    if not row:
        return None
    try:
        result = json.loads(row["result_json"])
    except (TypeError, ValueError):
        return None
    result["cached"] = True
    return result


def stored(domain: str) -> Optional[Dict[str, Any]]:
    """The newest stored result, however old, for the record page. Never raises, never checks."""
    try:
        return latest(domain)
    except Exception:
        return None


# ── The guarded run, as the API calls it ─────────────────────────────────────


def _domain_lock(domain: str) -> threading.Lock:
    with _inflight_lock:
        if len(_inflight) > 1024:
            for key in [k for k, v in _inflight.items() if not v.locked()]:
                _inflight.pop(key, None)
        return _inflight.setdefault(domain, threading.Lock())


def run(host: str, client_ip: str = "", resolver: Optional[Dns] = None) -> Dict[str, Any]:
    """Web, mail and DNS side by side for an already-validated host. No rate limits here."""
    end = time.monotonic() + DEADLINE
    r = resolver or Dns()
    with ThreadPoolExecutor(max_workers=3) as pool:
        web_f = pool.submit(web_part, host, client_ip)
        dns_f = pool.submit(dns_part, host, r)
        dns = dns_f.result()
        mail_f = pool.submit(mail_part, host, dns.get("zone") or "", r, end)
        mail = mail_f.result()
        web = web_f.result()
    return build(host, web, mail, dns, _grade.iso(_grade.now_utc()))


def check(domain: Any, client_ip: str = "", fresh: bool = False) -> Dict[str, Any]:
    """Validate, rate limit, serve the cache or run once, store and return. Raises public_grade.GradeError."""
    from services import public_check

    if not _grade.enabled():
        raise _grade.GradeError(503, "disabled", "The public check is switched off on this server.")
    host = _grade.normalize(domain)
    covered = public_check.opted_out(host)
    if covered:
        raise _grade.GradeError(403, "refused_optout", f"{covered} has asked not to be checked by this service.")
    ip_hash = public_check.hash_ip(client_ip)
    _grade._limit("public_domain_ip", ip_hash, ip_per_minute(), 60.0,
                  f"More than {ip_per_minute()} whole-domain checks a minute from your address. Wait a moment.")
    if fresh:
        _grade._limit("public_domain_fresh_ip", ip_hash, _grade.fresh_per_minute(), 60.0,
                      f"More than {_grade.fresh_per_minute()} fresh re-checks a minute from your address.")
    if not fresh:
        cached = latest(host, _grade.cache_seconds())
        if cached is not None:
            return cached
    with _domain_lock(host):
        if not fresh:
            cached = latest(host, _grade.cache_seconds())
            if cached is not None:
                return cached
        _grade._limit("public_domain_domain", host, domain_per_hour(), 3600.0,
                      f"{host} has been checked {domain_per_hour()} times this hour; the stored answer is the same.")
        _grade._limit("public_domain_ip_hour", ip_hash, ip_per_hour(), 3600.0,
                      f"More than {ip_per_hour()} new whole-domain checks an hour from your address. "
                      "Stored answers still open.")
        # Spent last: a bad name, an opted-out name, a stored answer and a client over its own
        # allowance have all been answered above without touching the budget everyone shares.
        _grade._limit("public_domain_global", "all", global_per_hour(), 3600.0,
                      "The whole-domain check is at its hourly limit for everyone. Try again shortly.")
        started = time.monotonic()
        result = run(host, client_ip)
        rows = result["rows"]
        public_check.log_check(host, ip_hash, "domain_ok",
                               f"web {rows['web']['tone']}, mail {rows['mail']['tone']}, dns {rows['dns']['tone']}",
                               int((time.monotonic() - started) * 1000))
        try:
            store(result)
        except Exception:
            logger.warning("domain check: could not store the result for %s", host)
        return result
