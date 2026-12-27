"""The browser's refresh token, kept in a cookie no script can read.

A page served by this server marks its requests with `X-Morrow-Session: cookie`. A sign-in answered
to such a request carries the refresh token in a Set-Cookie header and leaves it out of the JSON, so
the token never reaches the page's scripts or the browser's storage. The access token stays in the
JSON: the page keeps it in memory and sends it as `Authorization: Bearer`, as every client does.
A request without the marker is answered exactly as before: API clients and scripts are untouched.

Only POST /auth/refresh and POST /auth/logout ever read the cookie, and only when the request is
marked and comes from this server's own pages (same_origin). Nothing else authenticates by it.

The cookie
    HttpOnly, SameSite=Strict, Path=/, no Domain (host-only), Max-Age = what is left of the refresh
    token's lifetime. Over https it is also Secure and named `__Host-morrow_refresh`: a browser
    accepts that name only from a secure origin, without a Domain and with Path=/, so a page on a
    sibling subdomain cannot plant one. Over plain http (the quick start on localhost) it is
    `morrow_refresh`, not Secure. Each case reads only its own name.

Which case a request is in (secure)
    MORROW_SESSION_COOKIE_SECURE=1 or =0 decides it outright. Left unset:
      1. the request arrived over https, or a proxy in front says so (X-Forwarded-Proto: https): https;
      2. the request is addressed to localhost, 127.0.0.1 or ::1: plain;
      3. MORROW_PUBLIC_BASE_URL starts with https://: https;
      4. otherwise: plain.
    X-Forwarded-Proto is read whether or not proxy headers are trusted for addresses, as the HSTS
    header already does: a client that forges it only gets a Secure cookie for itself. A server
    reached by a public name is never treated as plain once it has an https public address, so a
    proxy that forwards no scheme cannot quietly weaken the cookie.

Other sites (same_origin)
    SameSite does not separate this host from its sibling subdomains: they are the same site. So a
    marked request must also come from this origin. When the browser sends Sec-Fetch-Site (every
    current browser does, to https and to localhost) it must say same-origin. When it does not, the
    Origin header must be present and equal this server's own origin: the Host header with the
    scheme of the case above, or the origin of MORROW_PUBLIC_BASE_URL. The marker is not among the
    CORS allowed headers, so a page on another origin cannot send it in the first place.
"""
import os
from typing import Any, Optional, Set
from urllib.parse import urlsplit

HEADER = "x-morrow-session"
HEADER_VALUE = "cookie"
SECURE_NAME = "__Host-morrow_refresh"
PLAIN_NAME = "morrow_refresh"
MAX_TOKEN_LENGTH = 512

_ON = {"1", "true", "yes", "on"}
_OFF = {"0", "false", "no", "off"}
_LOOPBACK = {"localhost", "127.0.0.1", "::1", "[::1]"}
_DEFAULT_PORTS = {"http": 80, "https": 443}


def requested(request: Any) -> bool:
    """Whether the request is marked as coming from a browser page that wants the cookie."""
    return str(request.headers.get(HEADER) or "").strip().lower() == HEADER_VALUE


def secure(request: Any) -> bool:
    """True in the https case (Secure, `__Host-` name), False in the plain http case."""
    setting = str(os.getenv("MORROW_SESSION_COOKIE_SECURE") or "").strip().lower()
    if setting in _ON:
        return True
    if setting in _OFF:
        return False
    if str(getattr(request.url, "scheme", "") or "").lower() == "https":
        return True
    forwarded = str(request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if forwarded == "https":
        return True
    if str(getattr(request.url, "hostname", "") or "").lower() in _LOOPBACK:
        return False
    return str(os.getenv("MORROW_PUBLIC_BASE_URL") or "").strip().lower().startswith("https://")


def name(request: Any) -> str:
    return SECURE_NAME if secure(request) else PLAIN_NAME


def _origin(value: str) -> str:
    """scheme://host[:port] in one spelling (lower case, default port dropped), or "" if it isn't one."""
    try:
        parts = urlsplit(str(value or "").strip())
        scheme, host, port = parts.scheme.lower(), (parts.hostname or "").lower(), parts.port
    except ValueError:
        return ""
    if scheme not in _DEFAULT_PORTS or not host:
        return ""
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}" if port in (None, _DEFAULT_PORTS[scheme]) else f"{scheme}://{host}:{port}"


def own_origins(request: Any) -> Set[str]:
    """The origins this server's own pages are served from, as far as this request and the configuration say."""
    origins = set()
    host = str(request.headers.get("host") or "").strip()
    if host:
        origins.add(_origin(("https://" if secure(request) else "http://") + host))
    origins.add(_origin(os.getenv("MORROW_PUBLIC_BASE_URL") or ""))
    origins.discard("")
    return origins


def same_origin(request: Any) -> bool:
    """Whether a marked request comes from one of this server's own pages."""
    site = request.headers.get("sec-fetch-site")
    if site is not None:
        return str(site).strip().lower() == "same-origin"
    origin = request.headers.get("origin")
    if origin is None:
        return False
    return _origin(origin) in own_origins(request)


def read(request: Any) -> str:
    """The refresh token in this case's cookie, or ""."""
    value = str(request.cookies.get(name(request)) or "")
    return value if 0 < len(value) <= MAX_TOKEN_LENGTH else ""


def set_cookie(response: Any, request: Any, token: str, max_age: int) -> None:
    is_secure = secure(request)
    response.set_cookie(SECURE_NAME if is_secure else PLAIN_NAME, token, max_age=max(1, int(max_age)), path="/",
                        secure=is_secure, httponly=True, samesite="strict")


def clear(response: Any, request: Any) -> None:
    """Remove the cookie. Over https the plain name is removed too, in case one is left from before."""
    is_secure = secure(request)
    if is_secure:
        response.delete_cookie(SECURE_NAME, path="/", secure=True, httponly=True, samesite="strict")
    response.delete_cookie(PLAIN_NAME, path="/", secure=False, httponly=True, samesite="strict")


def refusal(request: Any) -> Optional[str]:
    """Why a marked request is refused, or None when it may use the cookie."""
    if not requested(request):
        return None
    if not same_origin(request):
        return "This request was not sent by this server's own page."
    return None
