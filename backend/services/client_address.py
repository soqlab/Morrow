"""The address a request came from, when the server sits behind a reverse proxy.

Request limits, the sign-up budget, the security journal and the traffic monitor all count by client
address. Behind a proxy the socket peer is the proxy, so the address has to come from a header, and a
header is only worth reading when the proxy is known to write it itself. Three settings say so:

  MORROW_TRUST_PROXY_HEADERS=1   the server is behind a proxy at all. Off: the socket peer, always.
  MORROW_CLIENT_IP_HEADER=name   the one header the proxy sets on every request (x-real-ip,
                                 cf-connecting-ip, true-client-ip ...). Only that header is read.
  MORROW_TRUSTED_PROXY_HOPS=n    no such header: count n entries from the right of X-Forwarded-For.
                                 Each proxy appends the address it received the request from, so the
                                 right-most entry was written by the proxy nearest the server, the one
                                 before it by the next proxy out, and anything further left is whatever
                                 the client chose to send.

With the first setting on and neither of the other two, the older reading order still applies
(cf-connecting-ip, then x-real-ip, then the left-most X-Forwarded-For entry) so an installation that
upgrades keeps the addresses it had, and the server says at start-up that the order should be replaced
by one of the two explicit settings: a proxy that passes one of those headers through unchanged lets
the client name its own address.

A value that is not an IP address is never returned by the explicit settings; the socket peer is.
"""

from __future__ import annotations

import ipaddress
from typing import Any, List

LEGACY_HEADERS = ("cf-connecting-ip", "x-real-ip")
MAX_HOPS = 16


def clean(value: Any, limit: int = 120) -> str:
    return str(value or "").replace("\r", " ").replace("\n", " ").strip()[:limit]


def header_name(raw: Any) -> str:
    """A configured header name, lower-cased; "" when it is not a plausible header name."""
    name = str(raw or "").strip().lower()
    if not name or len(name) > 64 or not all(ch.isalnum() or ch == "-" for ch in name):
        return ""
    return name


def hop_count(raw: Any) -> int:
    """A configured hop count; 0 (not configured) for anything that is not a number from 1 to 16."""
    try:
        hops = int(str(raw or "").strip() or "0")
    except ValueError:
        return 0
    return hops if 1 <= hops <= MAX_HOPS else 0


def as_ip(value: Any) -> str:
    """``value`` as an IP address in its usual spelling, or "". Accepts "[v6]", "[v6]:port" and "v4:port"."""
    text = clean(value, 80)
    if not text:
        return ""
    if text.startswith("["):
        text = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def _all_values(headers: Any, name: str) -> List[str]:
    getlist = getattr(headers, "getlist", None)
    if callable(getlist):
        return [str(v) for v in getlist(name)]
    value = headers.get(name) if headers is not None else None
    return [str(value)] if value else []


def forwarded_chain(headers: Any) -> List[str]:
    """Every X-Forwarded-For entry in the order written, across repeated header lines."""
    entries: List[str] = []
    for line in _all_values(headers, "x-forwarded-for"):
        entries.extend(part.strip() for part in line[:2000].split(",") if part.strip())
    return entries


def resolve(headers: Any, peer: Any, *, trust: bool, header: str = "", hops: int = 0) -> str:
    """The client address for a request with these headers, received from ``peer``."""
    fallback = clean(peer) or "unknown"
    if not trust:
        return fallback
    if header:
        values = _all_values(headers, header)
        # The proxy writes this header once. Two copies mean one of them is not the proxy's.
        return (as_ip(values[0]) if len(values) == 1 else "") or fallback
    if hops:
        chain = forwarded_chain(headers)
        return (as_ip(chain[-hops]) if len(chain) >= hops else "") or fallback
    for name in LEGACY_HEADERS:
        value = clean(headers.get(name))
        if value:
            return value
    first = clean(headers.get("x-forwarded-for"), 300).split(",", 1)[0].strip()
    return first[:120] or fallback


def explicit(trust: bool, header: str, hops: int) -> bool:
    """True when nothing is left to the older reading order."""
    return (not trust) or bool(header) or bool(hops)


def warning(trust: bool, header: str, hops: int) -> str:
    if explicit(trust, header, hops):
        return ""
    return (
        "MORROW_TRUST_PROXY_HEADERS=1 without MORROW_CLIENT_IP_HEADER or MORROW_TRUSTED_PROXY_HOPS: the "
        "client address is read from cf-connecting-ip, x-real-ip and the first X-Forwarded-For entry, "
        "whichever is present. Name the one header your proxy sets (MORROW_CLIENT_IP_HEADER), or the "
        "number of proxies in front of the server (MORROW_TRUSTED_PROXY_HOPS)."
    )
