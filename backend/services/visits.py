"""Anonymous daily counts of how the public site is used, and the read-only answer the owner's own page reads.

What is counted, per UTC day, as plain numbers (table visit_daily):
  views      page loads, by page template: a result page is "/{domain}", never the domain looked up
  visitors   different browsers that day; checkers: those that ran a check
  checks     checks started from Morrow's own pages, and by other programs (api_checks)
  referrers  the site a visitor came from: its host name only
  clicks     the label of a button or link, with web and email addresses and digits masked
  devices    phone or computer; bots are counted apart and in nothing else

How a visitor is told from another: a keyed hash of the day, the address and the browser name. The key
includes the day, so the same person tomorrow is a different, unrelated value, and the hashes of a day
(table visit_seen) are deleted once the day is over. No cookie, no identifier in the browser, no address
stored here. A browser that sends Do Not Track or Global Privacy Control adds to page views only.

Weekly and monthly visitor numbers are therefore daily visitors added together. They cannot be
"different people this month": that would need to recognise someone from one day to the next.

Counting never fails or slows a page: numbers are added up in memory and written every few seconds by a
background thread. MORROW_VISIT_COUNTS=0 turns it off.

GET /api/owner/numbers answers the counts plus accounts and sign-ins to the holder of MORROW_MONITOR_KEY
(32 characters or more, sent as X-Monitor-Key). Without that setting the address answers 404.
"""

from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

import db_feature_store as store

logger = logging.getLogger(__name__)
UTC = timezone.utc

CLICK_PATH = "/api/public/click"
FLUSH_SECONDS = 5.0
KEEP_DAYS = 400
MAX_NAMES = 300          # different page/referrer/click names kept per day; the rest count as "(other)"
MAX_BUFFER = 20000       # different counters held in memory between two writes
CLICKS_PER_MINUTE = 60   # per visitor
MAX_CLICK_BYTES = 600
MIN_KEY = 32

SCHEMA = """
    CREATE TABLE IF NOT EXISTS visit_daily (
        day TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day, kind, name)
    );
    CREATE TABLE IF NOT EXISTS visit_seen (
        day TEXT NOT NULL, kind TEXT NOT NULL, visitor TEXT NOT NULL,
        PRIMARY KEY (day, kind, visitor)
    );
"""

_BOT = re.compile(r"bot|crawl|spider|slurp|preview|monitor|uptime|headless|lighthouse|curl|wget|python|httpx|aiohttp|"
                  r"go-http|java/|okhttp|axios|node-fetch|facebookexternalhit|embed|scan|probe|check", re.I)
_PHONE = re.compile(r"mobi|android|iphone|ipad", re.I)
_EMAIL = re.compile(r"\S+@\S+")
_SITE = re.compile(r"(?:https?://)?\b[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b\S*", re.I)
_HOST = re.compile(r"^(?=.{4,253}$)[a-z0-9-]+(?:\.[a-z0-9-]+)+$")
#: Pages whose buttons can carry a customer's own names. The script does not report clicks there, and
#: the server refuses them as well.
PRIVATE_PAGES = ("/estate", "/watching", "/vendors", "/ui", "/vendor-admin")

_lock = threading.RLock()
_flush_lock = threading.Lock()
_ready: Set[str] = set()
_counts: Counter = Counter()
_seen: Set[Tuple[str, str, str]] = set()
_timer: List[Optional[threading.Timer]] = [None]
_clicks: Dict[str, Any] = {"minute": 0, "by": Counter()}
_process_key = secrets.token_hex(32)


def enabled() -> bool:
    return str(os.getenv("MORROW_VISIT_COUNTS", "1") or "1").strip().lower() in {"1", "true", "yes", "on"}


def today() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


def _store_key() -> str:
    value = store._feature_dsn() if store.postgres_enabled() else store._sqlite_path()
    return store.dialect() + ":" + hashlib.sha256(str(value).encode()).hexdigest()


def init_tables(*_: Any) -> None:
    key = _store_key()
    with _lock:
        if key in _ready:
            return
        with store.feature_conn() as conn:
            present = False
            if store.postgres_enabled():
                present = all(conn.execute("SELECT to_regclass('public.visit_daily'), to_regclass('public.visit_seen')").fetchone())
            if not present:
                conn.executescript(SCHEMA)
                conn.commit()
        _ready.add(key)


# ── What is counted ──────────────────────────────────────────────────────────


def visitor_hash(day: str, address: str, agent: str) -> str:
    secret = os.getenv("MORROW_VAULT_MASTER_KEY") or os.getenv("MORROW_AUTH_JWT_SECRET") or _process_key
    return hmac.new(secret.encode(), f"visit:{day}:{address}:{agent}".encode(), hashlib.sha256).hexdigest()[:32]


def page_name(path: str) -> str:
    """A page's template for a path a browser reported: the site that was looked up is never kept."""
    parts = [p for p in str(path or "").split("?")[0].split("#")[0].lower().split("/") if p]
    if not parts:
        return "/"
    if "." in parts[0]:
        return "/{domain}"
    if parts[0] == "r":
        return "/r/{domain}"
    # Digits are allowed after the first letter (/march-2027); a first segment is never an id.
    return "/" + parts[0] if re.fullmatch(r"[a-z][a-z0-9-]{0,30}", parts[0]) else "(other)"


def click_label(text: str) -> str:
    text = " ".join(str(text or "")[:200].split())
    text = _SITE.sub("[site]", _EMAIL.sub("[email]", text))
    text = re.sub(r"\d+", "#", "".join(c for c in text if c.isprintable()))
    return text[:60].strip()


def referrer(value: str, own_host: str) -> str:
    try:
        host = (urlsplit(value).hostname or "").lower()
    except ValueError:
        return ""
    host = host.removeprefix("www.")
    return host if _HOST.match(host) and host != own_host.removeprefix("www.") else ""


def _add(day: str, kind: str, name: str = "") -> None:
    with _lock:
        if len(_counts) < MAX_BUFFER or (day, kind, name) in _counts:
            _counts[(day, kind, name)] += 1
        if _timer[0] is None:
            _timer[0] = threading.Timer(FLUSH_SECONDS, flush)
            _timer[0].daemon = True
            _timer[0].start()


def _see(day: str, kind: str, visitor: str) -> None:
    with _lock:
        if len(_seen) < MAX_BUFFER:
            _seen.add((day, kind, visitor))


def count_response(path: str, template: str, method: str, status: int, content_type: str,
                   headers: Dict[str, str], address: str) -> None:
    """Called once per answered request; decides whether it was a page view, a check, or nothing."""
    if method != "GET" or status != 200:
        return
    is_check = template == "/api/public/grade/{domain}"
    is_page = (content_type.startswith("text/html") and headers.get("sec-fetch-dest", "document") == "document"
               and not path.startswith("/vendor-admin")
               and "prefetch" not in headers.get("sec-purpose", "") + headers.get("purpose", ""))
    if not is_check and not is_page:
        return
    day, agent = today(), headers.get("user-agent", "")
    if not agent or _BOT.search(agent):
        _add(day, "api_checks" if is_check else "bots")
        return
    private = headers.get("dnt") == "1" or headers.get("sec-gpc") == "1"
    visitor = "" if private else visitor_hash(day, address, agent)
    if is_check:
        # A result page reads its grade this way too, so "same-origin" is a person looking at a result.
        if headers.get("sec-fetch-site") != "same-origin":
            _add(day, "api_checks")
            return
        _add(day, "checks")
        if visitor:
            _see(day, "checker", visitor)
        return
    _add(day, "views", "/ui/" if path.startswith("/ui") else page_name(path))
    if visitor:
        _see(day, "visitor", visitor)
        _add(day, "devices", "phone" if _PHONE.search(agent) else "computer")
        came_from = referrer(headers.get("referer", ""), headers.get("host", "").split(":")[0].lower())
        if came_from:
            _add(day, "referrers", came_from)


def count_click(body: bytes, headers: Dict[str, str], address: str) -> bool:
    agent = headers.get("user-agent", "")
    if (len(body) > MAX_CLICK_BYTES or not agent or _BOT.search(agent)
            or headers.get("dnt") == "1" or headers.get("sec-gpc") == "1"):
        return False
    try:
        if (urlsplit(headers.get("origin", "")).netloc or "").lower() != headers.get("host", "").lower():
            return False
        data = json.loads(body)
        page, label = page_name(data["p"]), click_label(data["c"])
    except (ValueError, TypeError, KeyError, UnicodeDecodeError):
        return False
    if not label or page.startswith(PRIVATE_PAGES):
        return False
    day = today()
    visitor, minute = visitor_hash(day, address, agent), int(time.time() // 60)
    with _lock:
        if _clicks["minute"] != minute:
            _clicks["minute"], _clicks["by"] = minute, Counter()
        if len(_clicks["by"]) >= MAX_BUFFER or _clicks["by"][visitor] >= CLICKS_PER_MINUTE:
            return False
        _clicks["by"][visitor] += 1
    _add(day, "clicks", f"{page} · {label}")
    return True


# ── Storage ──────────────────────────────────────────────────────────────────


def flush() -> None:
    """Write what is in memory. A failed write is put back and tried again with the next one."""
    with _flush_lock:
        with _lock:
            _timer[0] = None
            counts, seen = Counter(_counts), set(_seen)
            _counts.clear()
            _seen.clear()
        if not counts and not seen:
            return
        try:
            init_tables()
            with store.feature_conn() as conn:
                names: Dict[Tuple[str, str], Set[str]] = {}
                for (day, kind, name), n in sorted(counts.items(), key=lambda item: -item[1]):
                    if name:
                        known = names.get((day, kind))
                        if known is None:
                            known = {str(r[0]) for r in conn.execute(
                                "SELECT name FROM visit_daily WHERE day=? AND kind=?", (day, kind)).fetchall()}
                            names[(day, kind)] = known
                        if name not in known:
                            if len(known) >= MAX_NAMES:
                                name = "(other)"
                            known.add(name)
                    conn.execute("INSERT INTO visit_daily (day, kind, name, n) VALUES (?, ?, ?, ?) "
                                 "ON CONFLICT(day, kind, name) DO UPDATE SET n = visit_daily.n + excluded.n", (day, kind, name, n))
                for row in sorted(seen):
                    conn.execute("INSERT INTO visit_seen (day, kind, visitor) VALUES (?, ?, ?) "
                                 "ON CONFLICT(day, kind, visitor) DO NOTHING", row)
                _close_days(conn)
                conn.commit()
        except Exception as exc:
            logger.warning("visit counts could not be written (%s); keeping them in memory", exc.__class__.__name__)
            with _lock:
                if len(_counts) < MAX_BUFFER:
                    _counts.update(counts)
                    _seen.update(seen)


def _close_days(conn: Any) -> None:
    """Turn a finished day's visitor hashes into two numbers and delete them; drop counts past KEEP_DAYS."""
    now = today()
    for day, kind, n in [tuple(r) for r in conn.execute(
            "SELECT day, kind, COUNT(*) FROM visit_seen WHERE day < ? GROUP BY day, kind", (now,)).fetchall()]:
        conn.execute("INSERT INTO visit_daily (day, kind, name, n) VALUES (?, ?, '', ?) "
                     "ON CONFLICT(day, kind, name) DO UPDATE SET n = visit_daily.n + excluded.n", (day, kind + "s", int(n)))
    conn.execute("DELETE FROM visit_seen WHERE day < ?", (now,))
    oldest = (datetime.now(UTC) - timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
    conn.execute("DELETE FROM visit_daily WHERE day < ?", (oldest,))


atexit.register(flush)


# ── The owner's numbers ──────────────────────────────────────────────────────


def monitor_key() -> str:
    key = str(os.getenv("MORROW_MONITOR_KEY") or "").strip()
    return key if len(key) >= MIN_KEY else ""


def key_matches(given: str) -> bool:
    expected = monitor_key()
    return bool(expected) and hmac.compare_digest(hashlib.sha256(expected.encode()).digest(),
                                                  hashlib.sha256(str(given or "").encode()).digest())


def _epoch_iso(value: Any) -> Optional[str]:
    return datetime.fromtimestamp(int(value), UTC).isoformat().replace("+00:00", "Z") if value else None


def numbers(days: int, issuer_db: Callable[[], Any], organizations: Callable[[], Dict[str, str]]) -> Dict[str, Any]:
    from services import security_journal, usage_rollups
    from services.tenant_scope import platform_scope

    flush()
    init_tables()
    security_journal.flush_pending()
    security_journal.init_tables()
    usage_rollups.init_tables()
    now = datetime.now(UTC)
    wanted = [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(days - 1, -1, -1)]
    first, current = wanted[0], wanted[-1]
    with platform_scope("owner's monitor page: site-wide counts, accounts and sign-ins"):
        with store.feature_conn() as conn:
            _close_days(conn)
            conn.commit()
            rows = [tuple(r) for r in conn.execute("SELECT day, kind, name, n FROM visit_daily WHERE day >= ?", (first,)).fetchall()]
            rows += [(r[0], str(r[1]) + "s", "", r[2]) for r in conn.execute(
                "SELECT day, kind, COUNT(*) FROM visit_seen WHERE day = ? GROUP BY day, kind", (current,)).fetchall()]
            since = conn.execute("SELECT MIN(day) FROM visit_daily").fetchone()[0]
            traffic = {str(r[0]): (int(r[1] or 0), int(r[2] or 0)) for r in conn.execute(
                "SELECT day, SUM(requests), SUM(server_errors) FROM platform_usage_daily WHERE day >= ? GROUP BY day", (first,)).fetchall()}
            for r in conn.execute("SELECT substr(created_at, 1, 10) AS d, COUNT(*), SUM(CASE WHEN status_code >= 500 THEN 1 ELSE 0 END) "
                                  "FROM platform_request_events WHERE created_at >= ? GROUP BY substr(created_at, 1, 10)", (first,)).fetchall():
                traffic.setdefault(str(r[0]), (int(r[1] or 0), int(r[2] or 0)))
            signins = [tuple(r) for r in conn.execute(
                "SELECT created_at, user_id, event_type, login_method, user_agent FROM platform_auth_events "
                "WHERE created_at >= ? AND event_type IN ('login.success','saml.success','login.failure','saml.failure') "
                "ORDER BY created_at DESC LIMIT 20000", (first,)).fetchall()]
        with issuer_db() as db:
            accounts = [tuple(r) for r in db.execute(
                "SELECT id, email, full_name, role, org_id, is_active, created_at, last_login_at FROM morrow_users "
                "ORDER BY created_at DESC LIMIT 5000").fetchall()]
        names = organizations()

    per_day = {d: Counter() for d in wanted}
    tops: Dict[str, Counter] = {k: Counter() for k in ("views", "referrers", "clicks", "devices")}
    for day, kind, name, n in rows:
        if day in per_day:
            per_day[day][kind] += int(n)
            if kind in tops:
                tops[kind][name] += int(n)
    ok = [s for s in signins if s[2].endswith("success")]
    signin_days: Dict[str, Set[str]] = {}
    signin_count: Counter = Counter()
    for at, user_id, *_rest in ok:
        signin_days.setdefault(user_id, set()).add(at[:10])
        signin_count[user_id] += 1
        if at[:10] in per_day:
            per_day[at[:10]]["signins"] += 1
    for account in accounts:
        created = (_epoch_iso(account[6]) or "")[:10]
        if created in per_day:
            per_day[created]["signups"] += 1
    who = {a[0]: a[2] or a[1] or a[0] for a in accounts}
    series = []
    for day in wanted:
        counted = bool(since) and day >= since
        entry: Dict[str, Any] = {"day": day, "signups": per_day[day]["signups"], "signins": per_day[day]["signins"]}
        for kind in ("visitors", "views", "checkers", "checks", "api_checks", "clicks", "bots"):
            entry[kind] = per_day[day][kind] if counted else None  # before counting began: unknown, not zero
        entry["requests"], entry["errors"] = traffic.get(day, (None, None))
        series.append(entry)
    return {
        "api_version": "v1", "generated_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "counting_since": since, "days": series,
        "pages": tops["views"].most_common(50), "referrers": tops["referrers"].most_common(50),
        "clicks": tops["clicks"].most_common(100), "devices": tops["devices"].most_common(),
        "accounts_total": len(accounts),
        "accounts": [{"name": a[2] or "", "email": a[1] or "", "role": a[3], "organization": names.get(a[4], a[4]),
                      "active": bool(a[5]), "created_at": _epoch_iso(a[6]), "last_login_at": _epoch_iso(a[7]),
                      "signins": signin_count[a[0]], "days_signed_in": len(signin_days.get(a[0], ()))} for a in accounts[:500]],
        "signins": [{"at": s[0], "who": who.get(s[1], "" if not s[1] else "(deleted account)"),
                     "ok": s[2].endswith("success"), "method": s[3], "browser": s[4]} for s in signins[:100]],
    }


# ── In front of the application ──────────────────────────────────────────────


class VisitCounter:
    """Pure ASGI: notes page views as answers go out, and answers POST /api/public/click by itself.

    A click is answered here (always 204, nothing said) so that it never reaches the traffic monitor,
    which keeps addresses, and never uses up the visitor's own request allowance.
    """

    def __init__(self, app: Any, address: Callable[[Any], str]):
        self.app, self.address = app, address

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or not enabled():
            return await self.app(scope, receive, send)
        path = str(scope.get("path") or "")
        if path == CLICK_PATH and scope.get("method") == "POST":
            return await self._click(scope, receive, send)
        # The parts of a page are never page views; skip the header work for them.
        if scope.get("method") != "GET" or path.startswith(("/ui/", "/health")) and path != "/ui/":
            return await self.app(scope, receive, send)

        async def watch(message):
            if message["type"] == "http.response.start":
                try:
                    kind = next((v.decode("latin-1") for k, v in message.get("headers") or () if k.lower() == b"content-type"), "")
                    template = str(getattr(scope.get("route"), "path", "") or "")
                    count_response(path, template, "GET", int(message["status"]), kind, self._headers(scope), self.address(scope))
                except Exception:
                    logger.debug("a page view was not counted", exc_info=True)
            await send(message)

        return await self.app(scope, receive, watch)

    @staticmethod
    def _headers(scope) -> Dict[str, str]:
        return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or ()}

    async def _click(self, scope, receive, send):
        body = b""
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return None
            if len(body) <= MAX_CLICK_BYTES:
                body += message.get("body") or b""
            if not message.get("more_body"):
                break
        try:
            count_click(body, self._headers(scope), self.address(scope))
        except Exception:
            logger.debug("a click was not counted", exc_info=True)
        await send({"type": "http.response.start", "status": 204, "headers": [
            (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")]})
        await send({"type": "http.response.body", "body": b""})
