"""One canonical form for a request path, for every route guard in the process.

Why this module exists
----------------------
The API-key denylist, the support-session allow-list and the ``/v1`` alias middleware each used to
normalise the path themselves, and each of them stripped exactly one ``/v1`` prefix. The app
registers ``/v1/admin/...`` aliases next to ``/admin/...``, so ``/v1/v1/admin/audit-log`` passed the
denylist as the unblocked-looking ``/v1/admin/audit-log`` and was then routed by the middleware to
the real handler. An organization API key -- the one credential the design says can never reach
``/admin/*`` -- reached all of it.

A guard is only as good as the string it compares, so the string is produced here, once:

  * percent-encoded separators are decoded (``/%2e%2e/``, ``%2f``), repeatedly and boundedly, so an
    encoded separator cannot hide a segment from a prefix test;
  * backslashes become slashes and NUL/control bytes are dropped;
  * empty segments (``//``) and ``.`` segments are removed and ``..`` segments are resolved, so
    ``/ui/../admin`` and ``/./admin`` and ``//admin`` are all ``/admin``;
  * a trailing slash is removed (``/admin/`` is ``/admin``);
  * **every** leading ``/v1`` version prefix is stripped, not just the first, so any number of them
    collapses to the same route.

:func:`canonical_path` keeps the original case, because the route table is case-sensitive and the
support allow-list matches route templates against it. :func:`guard_path` lowercases on top of that
and is what a prefix, deny-list or allow-list comparison should use, so ``/ADMIN/orgs`` cannot slip
past a check written in lower case.

Normalising here never *widens* what the router accepts: the router still matches the path Starlette
was given. It only makes the guards see every spelling that could reach a protected handler.

Refusing and allowing are not the same question
-----------------------------------------------
The router does none of this normalising. It matches the path as written, so a path whose canonical
form is ``/r/y`` can still be dispatched to ``/assets/{key}`` with the odd spelling as the key. The
canonical form therefore answers "could this be aimed at X?", which is the right question for a rule
that *refuses*, and the wrong one for a rule that *lets a request through*:

  * a rule that refuses uses :func:`has_prefix`, which looks at the canonical form **and** at the
    path as written, so neither spelling gets past it;
  * a rule that allows uses :func:`under` (or checks :func:`is_exact` first), which only says yes to a
    path the router will dispatch exactly as it is written, compared literally and case-sensitively.
"""

from __future__ import annotations

from urllib.parse import unquote

#: Version prefixes collapsed by the guards (and by app.api_version_prefix).
VERSION_PREFIX = "/v1"

#: Bound on percent-decoding so a deeply nested encoding cannot spin here.
_MAX_DECODE_ROUNDS = 4
#: Bound on version-prefix stripping; far above anything a route table could use.
_MAX_VERSION_PREFIXES = 16


def _decode(path: str) -> str:
    """Percent-decode until the value stops changing (bounded)."""
    seen = path
    for _ in range(_MAX_DECODE_ROUNDS):
        decoded = unquote(seen)
        if decoded == seen:
            return seen
        seen = decoded
    return seen


def strip_version_prefixes(path: str) -> str:
    """Remove every leading ``/v1`` from an already-shaped path. Case-insensitive."""
    route = str(path or "/")
    for _ in range(_MAX_VERSION_PREFIXES):
        lowered = route.lower()
        if lowered == VERSION_PREFIX:
            route = "/"
        elif lowered.startswith(VERSION_PREFIX + "/"):
            route = route[len(VERSION_PREFIX):]
        else:
            break
    return route or "/"


def _shape(path: str) -> str:
    """Decode, unify separators and resolve dot segments. Version prefixes are left where they are."""
    route = str(path or "/")
    route = route.split("#", 1)[0].split("?", 1)[0]
    route = _decode(route)
    route = route.replace("\\", "/")
    route = "".join(ch for ch in route if ch >= " " and ch != "\x7f")
    segments: list[str] = []
    for part in route.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if segments:
                segments.pop()
            continue
        segments.append(part)
    return "/" + "/".join(segments)


def canonical_path(path: str) -> str:
    """The canonical spelling of a request path, with case preserved."""
    return strip_version_prefixes(_shape(path))


def guard_path(path: str) -> str:
    """:func:`canonical_path` lowercased: what a rule that refuses compares against."""
    return canonical_path(path).lower()


def is_exact(path: str) -> bool:
    """True when the router will dispatch ``path`` exactly as it is written.

    That is: nothing left to percent-decode, no backslash, control byte, ``?`` or ``#``, no empty,
    ``.`` or ``..`` segment. One trailing slash is accepted (the router answers it with a redirect to
    the same path without it). Version prefixes are not this function's business.
    """
    raw = str(path or "")
    if not raw.startswith("/"):
        return False
    shaped = _shape(raw)
    return raw == shaped or (shaped != "/" and raw == shaped + "/")


def _prefixed(route: str, prefixes) -> bool:
    for prefix in prefixes:
        if prefix and (route == prefix or route.startswith(prefix + "/")):
            return True
    return False


def as_written(path: str) -> str:
    """The path as the router sees it once the version prefixes are gone, lowercased; nothing decoded."""
    return strip_version_prefixes(str(path or "/")).lower()


def has_prefix(path: str, prefixes) -> bool:
    """For a rule that refuses: True when ``path`` is, or sits under, one of ``prefixes``.

    Both the canonical form and the path as written are compared (lowercased), because the router
    dispatches the path as written: ``/admin/x%2f..%2f..%2fassets`` is canonically ``/assets`` and is
    still routed to ``/admin/{...}``.
    """
    wanted = [str(raw or "").lower().rstrip("/") for raw in prefixes]
    return _prefixed(guard_path(path), wanted) or _prefixed(as_written(path), wanted)


def under(path: str, prefixes) -> bool:
    """For a rule that allows: True only when ``path``, exactly as written, sits under a prefix.

    Literal and case-sensitive, like the route table, and False for any path that is not
    :func:`is_exact`. Version prefixes are not stripped here: pass the path the router dispatches.
    """
    route = str(path or "")
    if not is_exact(route):
        return False
    return _prefixed(route, [str(raw or "").rstrip("/") for raw in prefixes])
