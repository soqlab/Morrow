"""The public list "Not yet post-quantum": large public sites whose newest check is below B.

Who can be on it: only domains from the stored Tranco top list (services/tranco.py), graded by
the weekly league tick. Never a domain someone typed into the checker, never a private
individual's site, never a domain that opted out (services/public_check.opted_out). A domain
leaves the list on its first check that grades it A or B, and can then opt into the ready list.

How it is worded: measured facts with their date and source, never a label. Each entry reads
like "acme.com: traffic recorded today could be decrypted around 2035-2040 (checked 2026-11-13).
Key exchange: x25519 only." Entries are sorted by sector then name and are not ranked against
each other; the grade is shown as measured.

Right of reply: an organisation that has verified the domain (DNS TXT) can attach one plain-text
statement of at most 280 characters, shown with the entry and dated. Moderation is by length and
characters only. Table ``not_ready_replies`` is org-scoped and in the Postgres RLS plan; reading
replies for the public list crosses tenants and runs in a named ``tenant_scope.platform_scope``.

Corrections: anyone can ask for a correction (domain, reason, contact). Requests are stored in
``public_correction_requests``, rate limited per address, and written to the checker's abuse log.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from db_feature_store import feature_conn

logger = logging.getLogger(__name__)

READY = ("A", "B")
REPLY_MAX = 280
REASON_MAX = 1000
CONTACT_MAX = 200
#: Words the list never uses about anyone. Tests hold every generated sentence to this.
BANNED_WORDS = ("unsafe", "insecure", "fail", "shame", "vulnerable", "dangerous", "bad")

SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS not_ready_replies (
        org_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        text TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_by TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (org_id, domain)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS public_correction_requests (
        id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        reason TEXT NOT NULL,
        contact TEXT NOT NULL,
        created_at TEXT NOT NULL,
        requester_hash TEXT NOT NULL DEFAULT ''
    )
    """,
)
_ready = ""
_lock = threading.Lock()


class ReplyError(Exception):
    def __init__(self, status_code: int, detail: str, code: str = ""):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.code = code


def _identity() -> str:
    return f"{os.getenv('MORROW_FEATURE_STORE_BACKEND', '')}|{os.getenv('MORROW_SCANNER_DB', '')}|{os.getenv('DATABASE_URL', '')[:12]}"


def init_tables() -> None:
    global _ready
    identity = _identity()
    if _ready == identity:
        return
    with _lock:
        with feature_conn() as conn:
            for ddl in SCHEMA:
                conn.execute(ddl)
            conn.commit()
        _ready = identity


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean_text(value: Any, limit: int) -> str:
    """Plain text: control and formatting characters removed, whitespace collapsed, at most ``limit``."""
    text = "".join(ch for ch in str(value or "") if unicodedata.category(ch)[0] != "C")
    return re.sub(r"\s+", " ", text).strip()[:limit]


def statement(result: Dict[str, Any]) -> str:
    """One measured sentence for an entry: what was seen, with the date. No labels."""
    domain = str(result.get("domain") or "")
    day = str(result.get("scanned_at") or "")[:10]
    kx = result.get("key_exchange") or {}
    ex = result.get("exposure") or {}
    group = kx.get("group") or ""
    parts = []
    if ex.get("decrypt_year_low"):
        parts.append(f"{domain}: traffic recorded today could be decrypted around {ex['decrypt_year_low']}-"
                     f"{ex['decrypt_year_high']} (checked {day}).")
    else:
        parts.append(f"{domain}: checked {day}.")
    if group and not kx.get("post_quantum"):
        parts.append(f"Key exchange: {group} only.")
    elif not group:
        parts.append("Key exchange: not observed.")
    cert = result.get("certificate") or {}
    if cert.get("verified") is False:
        parts.append("The certificate did not verify in this check.")
    versions = (result.get("tls") or {}).get("versions") or {}
    if versions.get("1.0") or versions.get("1.1"):
        parts.append("TLS 1.0 or 1.1 was accepted.")
    return " ".join(parts)


def _replies() -> Dict[str, Dict[str, str]]:
    from services import tenant_scope

    init_tables()
    with tenant_scope.platform_scope("not-yet-post-quantum list: owners' replies shown with their entries"):
        with feature_conn() as conn:
            rows = conn.execute("SELECT domain, text, created_at FROM not_ready_replies ORDER BY created_at").fetchall()
    out: Dict[str, Dict[str, str]] = {}
    for r in rows:
        out[str(r["domain"])] = {"text": str(r["text"]), "at": str(r["created_at"])}
    return out


# ── The lists, built once and kept (services/built_cache.py) ──────────────────────────────────
#
# Every list here is one pass over the popular-sites list (10,000 names by default). Nothing below
# makes that pass inside a request once the first one has been made:
#
#   _named     every listed site's newest grade, split at B. Rebuilt by one thread when a grade is
#              stored or removed, the popular-sites list or the sectors change, or PAGE_CACHE_SECONDS
#              pass; never more than once every built_cache.rebuild_seconds(); readers get the copy
#              in hand meanwhile. The rebuild reads the opt-outs, the list and the newest grade of
#              every site in one query each, then the stored detail of the sites below B a few
#              hundred at a time.
#   _events    the joins and leaves behind the Atom feed, built the same way.
#   _View      _named with the opt-outs applied and its three orders sorted, made again only when
#              _named or the set of opt-outs changes.
#   selections for one (kind, sector, order, days, hide_infra): the rows it matches, as references
#              into the view. At most SELECTIONS_MAX are kept, least recently asked first out.
#
# Opt-outs: applied when a list is served, never only when it is built. The set of opted-out names
# is read from storage at most OPTOUT_SECONDS apart (services/public_check.optout_entries) and at
# once after an opt-out is added or removed in this process, so an opted-out site is gone from every
# list within seconds, on every worker, without any rebuild. Owners' replies are read the same way.
# All of this is per process: each API worker keeps its own copy.

PAGE_CACHE_SECONDS = 300.0
PAGE_MAX = 500
#: The longest a served list can lag an opt-out or a reply written by another process.
OPTOUT_SECONDS = 5.0
SELECTIONS_MAX = 64
CHANGES_MAX = 200
_DETAIL_CHUNK = 200

_replies_cache: Dict[str, Any] = {}
_entries_json: Dict[str, Any] = {}
_view_cache: Dict[str, Any] = {}
_spec_hash: Dict[str, Any] = {}
_view_lock = threading.Lock()


def _fresh_for() -> float:
    """How old the cached opt-outs and replies may be: 0 when rebuilds are inline (the test suite)."""
    from services import built_cache

    return min(OPTOUT_SECONDS, built_cache.rebuild_seconds())


def _optouts() -> frozenset:
    from services import public_check

    return public_check.optout_entries(_fresh_for())


def _replies_now() -> Dict[str, Dict[str, str]]:
    from services import built_cache

    identity = built_cache.store_identity()
    hit = _replies_cache.get("hit")
    now = time.monotonic()
    if hit and hit[0] == identity and now - hit[1] < _fresh_for():
        return hit[2]
    rows = _replies()
    _replies_cache["hit"] = (identity, now, rows)
    return rows


def _spec_version(spec: Dict[str, Any]) -> str:
    """A hash of the sectors, computed once per loaded spec (league.load_spec returns the same object)."""
    hit = _spec_hash.get("hit")
    if hit and hit[0] is spec:
        return hit[1]
    digest = hashlib.sha256(json.dumps(spec, sort_keys=True, default=str).encode()).hexdigest()
    _spec_hash["hit"] = (spec, digest)
    return digest


def _page_version() -> str:
    """What the computed lists depend on: the store, the stored checks, the Tranco list, the sectors."""
    from services import league, public_grade, tranco

    return "|".join([str(public_grade.store_version()), public_grade.RUBRIC_VERSION, str(tranco.size()),
                     str(tranco.version()), json.dumps(tranco.meta(), sort_keys=True, default=str),
                     _spec_version(league.load_spec())])


def _newest_grades() -> Dict[str, Dict[str, Any]]:
    """Every graded domain's newest check under the current rubric, without its stored detail: one query."""
    from services import public_grade

    public_grade.init_tables()
    with feature_conn() as conn:
        rows = conn.execute(
            "SELECT c.id AS id, c.domain AS domain, c.scanned_at AS scanned_at, c.grade AS grade, "
            "c.key_exchange_group AS grp, c.post_quantum AS pq FROM public_grade_checks c "
            "JOIN (SELECT domain, MAX(scanned_at) AS last FROM public_grade_checks WHERE rubric_version = ? "
            "GROUP BY domain) n ON c.domain = n.domain AND c.scanned_at = n.last WHERE c.rubric_version = ?",
            (public_grade.RUBRIC_VERSION, public_grade.RUBRIC_VERSION)).fetchall()
    out: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        d = str(r["domain"])
        seen = out.get(d)
        if seen is None or int(r["id"]) > seen["id"]:
            out[d] = {"id": int(r["id"]), "scanned_at": str(r["scanned_at"]), "grade": str(r["grade"]),
                      "group": str(r["grp"] or ""), "post_quantum": bool(r["pq"])}
    return out


def _stored_details(ids: List[int]) -> Dict[int, Dict[str, Any]]:
    """The stored result of these checks, a few hundred at a time so a rebuild never holds them all."""
    out: Dict[int, Dict[str, Any]] = {}
    for i in range(0, len(ids), _DETAIL_CHUNK):
        chunk = ids[i:i + _DETAIL_CHUNK]
        marks = ",".join("?" for _ in chunk)
        with feature_conn() as conn:
            rows = conn.execute(f"SELECT id, result_json FROM public_grade_checks WHERE id IN ({marks})",  # nosec B608  # placeholders only
                                tuple(chunk)).fetchall()
        for r in rows:
            try:
                result = json.loads(r["result_json"])
            except (TypeError, ValueError):
                continue
            if not isinstance(result, dict):
                continue
            # Only what an entry is worded from is kept; the rest of the stored result is dropped here.
            ex = result.get("exposure") or {}
            out[int(r["id"])] = {
                "domain": result.get("domain"), "scanned_at": result.get("scanned_at"), "grade": result.get("grade"),
                "key_exchange": result.get("key_exchange") or {}, "certificate": {"verified": (result.get("certificate") or {}).get("verified")},
                "tls": {"versions": (result.get("tls") or {}).get("versions") or {}},
                "exposure": {k: ex.get(k) for k in ("decrypt_year_low", "decrypt_year_high", "source_url")},
            }
    return out


def _build_named() -> Dict[str, Any]:
    """Every Tranco site's newest grade, in one pass, split at B: below B (this list) and A or B (the
    front page's "checked this week: quantum-safe"). Each keeps its Tranco position, so the front page
    can show the best-known sites first; the position is popularity, never a judgement of the site."""
    from services import decrypt_window, infra_hosts, league, public_grade, tranco

    spec = league.load_spec()
    classifier = league.Classifier(spec)
    names = {s["id"]: s["name"] for s in spec["sectors"]}
    names[league.UNCLASSIFIED] = "Other popular sites"
    optouts = _optouts()
    newest = _newest_grades()
    below: List[Dict[str, Any]] = []
    ready: List[Dict[str, Any]] = []
    for position, d in enumerate(tranco.domains()):
        seen = newest.get(d)
        if seen is None or seen["grade"] not in public_grade.GRADES or league._covered(d, optouts):
            continue
        sid = classifier.classify(d)
        row = {"domain": d, "sector": sid, "sector_name": names.get(sid, sid), "grade": seen["grade"],
               "checked_at": seen["scanned_at"], "key_exchange": seen["group"] or None, "_position": position,
               "_infra": infra_hosts.is_infrastructure(d)}
        if seen["grade"] in READY:
            row["post_quantum"] = seen["post_quantum"]
            ready.append(row)
        else:
            row["_id"] = seen["id"]
            below.append(row)
    newest.clear()
    details = _stored_details([row["_id"] for row in below])
    kept: List[Dict[str, Any]] = []
    for row in below:
        latest = details.pop(row.pop("_id"), None)
        if latest is None:
            continue        # the check was removed while this list was being built; the next build has it
        ex = latest.get("exposure") or {}
        row.update({"statement": statement(latest), "decrypt_year_low": ex.get("decrypt_year_low"),
                    "decrypt_year_high": ex.get("decrypt_year_high"),
                    "source_url": ex.get("source_url") or decrypt_window.EXPOSURE_SOURCE_URL})
        kept.append(row)
    for rows in (kept, ready):
        rows.sort(key=lambda e: (e["sector_name"], e["domain"]))
    return {"not_ready": kept, "ready": ready, "methodology": methodology(tranco.meta())}


class _View:
    """The named lists with the opt-outs applied, in each order the page offers."""

    def __init__(self, named: Dict[str, Any], optouts: frozenset):
        from services import league

        self.named = named
        self.optouts = optouts
        self.methodology = named["methodology"]
        self.lists: Dict[Any, List[Dict[str, Any]]] = {}
        self.sector_ids: Dict[str, set] = {}
        for kind in ("not_ready", "ready"):
            rows = named[kind]
            if optouts:
                rows = [e for e in rows if not league._covered(e["domain"], optouts)]
            self.lists[(kind, "name")] = rows
            self.lists[(kind, "checked")] = sorted(sorted(rows, key=lambda e: e["domain"]),
                                                   key=lambda e: str(e.get("checked_at") or ""), reverse=True)
            self.lists[(kind, "popular")] = sorted(rows, key=lambda e: e["_position"])
            self.sector_ids[kind] = {e["sector"] for e in rows}
        self.selections: "Dict[Any, Dict[str, Any]]" = {}
        self.lock = threading.Lock()

    def selection(self, kind: str, sector: str, order: str, since: str, hide_infra: bool) -> Dict[str, Any]:
        """The rows one request matches before any search: references into this view, kept for the next
        request that asks the same. ``since`` is cut to the minute, so a window slides once a minute."""
        if sector and sector not in self.sector_ids[kind]:
            # A sector nobody is in (or a made-up one): nothing to keep, and no new key.
            return {"count": 0, "rows": [], "sectors": self.selection(kind, "", order, since, hide_infra)["sectors"]}
        key = (kind, sector, order, since[:16], hide_infra)
        with self.lock:
            hit = self.selections.pop(key, None)
            if hit is not None:
                self.selections[key] = hit      # most recently asked last
                return hit
        rows = self.lists[(kind, order)]
        if since:
            rows = [e for e in rows if str(e.get("checked_at") or "") >= since]
        sectors = sorted({(e["sector"], e["sector_name"]) for e in rows}, key=lambda x: x[1])
        in_sector = [e for e in rows if e["sector"] == sector] if sector else rows
        matched = [e for e in in_sector if not e["_infra"]] if hide_infra else in_sector
        hit = {"count": len(in_sector), "rows": matched, "sectors": sectors}
        with self.lock:
            self.selections[key] = hit
            while len(self.selections) > SELECTIONS_MAX:
                self.selections.pop(next(iter(self.selections)))
        return hit


def _view() -> _View:
    named = _named.get()
    optouts = _optouts()
    hit = _view_cache.get("hit")
    if hit is not None and hit.named is named and (hit.optouts is optouts or hit.optouts == optouts):
        return hit
    with _view_lock:
        hit = _view_cache.get("hit")
        if hit is None or hit.named is not named or hit.optouts != optouts:
            hit = _View(named, optouts)
            _view_cache["hit"] = hit
    return hit


def _public_row(e: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in e.items() if not k.startswith("_")}


def entries(sector: str = "") -> Dict[str, Any]:
    """The whole list, by sector then name, each entry with its owner's reply."""
    sector = str(sector or "")
    view = _view()
    chosen = view.selection("not_ready", sector, "name", "", False)
    replies = _replies_now()
    out = []
    for e in chosen["rows"]:
        out.append({
            "domain": e["domain"], "sector": e["sector"], "sector_name": e["sector_name"], "grade": e["grade"],
            "checked_at": e["checked_at"], "statement": e["statement"], "key_exchange": e["key_exchange"],
            "decrypt_year_low": e["decrypt_year_low"], "decrypt_year_high": e["decrypt_year_high"],
            "source_url": e["source_url"], "reply": replies.get(e["domain"]),
        })
    sectors = chosen["sectors"] if not sector else [s for s in chosen["sectors"] if s[0] == sector and out]
    return {
        "title": "Not yet post-quantum",
        "entries": out, "count": len(out), "sector": sector or None,
        "sectors": sectors,
        "methodology": view.methodology,
    }


def entries_json(sector: str = "") -> bytes:
    """:func:`entries` as the JSON the API sends. The whole list is a few megabytes, so it is encoded
    once and kept until the list, the opt-outs or the owners' replies change: at most one body per
    sector that has an entry, plus the one for every sector."""
    sector = str(sector or "")
    view = _view()
    replies = _replies_now()
    hit = _entries_json.get("hit")
    if hit is None or hit["view"] is not view or hit["replies"] != replies:
        hit = {"view": view, "replies": replies, "bodies": {}}
        _entries_json["hit"] = hit
    body = hit["bodies"].get(sector)
    if body is None:
        body = json.dumps(entries(sector), ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        if not sector or sector in view.sector_ids["not_ready"]:
            hit["bodies"][sector] = body
    return body


def page(sector: str = "", q: str = "", order: str = "name", limit: int = 0, kind: str = "not_ready",
         days: int = 0, hide_infra: bool = False) -> Dict[str, Any]:
    """A slice for the front page: one sector, a domain search, by name, newest check or best-known first.

    ``kind`` is ``not_ready`` (this list) or ``ready`` (well-known sites whose newest check is A or B).
    ``order``: ``name``; ``checked`` (newest check first); ``popular`` (Tranco position first: the
    best-known sites, a popularity order, never a ranking by grade). ``days`` keeps checks from the last
    N days. The pass over every Tranco site is made once and kept (see "The lists, built once and kept"
    above); opt-outs and owners' replies are applied when the slice is served, so an opted-out domain
    disappears within seconds. ``count`` is the whole list for the sector (and days), ``matched`` the
    entries matching ``q``.
    ``hide_infra`` (the front page's rows of names only) leaves out CDN, API, ad and tracking hosts
    (services/infra_hosts.py) from the entries and ``matched``; ``count`` stays the whole list.
    """
    from services import public_grade

    sector = str(sector or "").strip().lower()[:40]
    needle = str(q or "").strip().lower()[:80]
    order = order if order in ("checked", "popular") else "name"
    kind = "ready" if kind == "ready" else "not_ready"
    limit = max(0, min(PAGE_MAX, int(limit or 0)))
    days = max(0, min(400, int(days or 0)))
    view = _view()
    since = public_grade.iso(public_grade.now_utc() - timedelta(days=days)) if days else ""
    chosen = view.selection(kind, sector, order, since, bool(hide_infra))
    matched = [e for e in chosen["rows"] if needle in e["domain"]] if needle else chosen["rows"]
    shown = matched[:limit] if limit else matched
    replies = _replies_now() if kind == "not_ready" else {}
    out_rows = []
    for e in shown:
        row = _public_row(e)
        if kind == "not_ready":
            row["reply"] = replies.get(e["domain"])
        out_rows.append(row)
    return {
        "title": "Not yet post-quantum" if kind == "not_ready" else "Quantum-safe, well-known sites",
        "kind": kind, "entries": out_rows, "count": chosen["count"],
        "matched": len(matched), "sector": sector or None, "query": needle or None, "order": order, "days": days or None,
        "hide_infra": bool(hide_infra),
        "sectors": chosen["sectors"],
        "methodology": view.methodology,
    }


def note_change() -> None:
    """A grade was stored or removed in this process, or the popular-sites list was replaced."""
    _named.mark_dirty()
    _events.mark_dirty()


def warm() -> Dict[str, Any]:
    """Build what the front page reads before a visitor asks for it (the server calls this once as it
    starts). Without it the first visitor after a restart waits for the pass over every listed site;
    after it, nobody does: a list that is out of date is rebuilt behind whoever is reading it."""
    from services import public_grade

    done: Dict[str, Any] = {}
    for name, read in (("lists", lambda: page(order="popular", limit=1, kind="ready", hide_infra=True)["count"]),
                       ("feed", lambda: len(changes(limit=1))),
                       ("counts", lambda: len(public_grade.stats()))):
        try:
            done[name] = read()
        except Exception:
            done[name] = None
            logger.warning("public lists: %s could not be built at start; the first reader builds it", name)
    return done


def clear_cache() -> None:
    """Forget every list kept in this process: the named lists, the feed's events, the cached
    opt-outs and replies. The next reader builds them again."""
    from services import public_check

    _named.clear()
    _events.clear()
    _view_cache.clear()
    _entries_json.clear()
    _replies_cache.clear()
    _spec_hash.clear()
    public_check.forget_optouts()


def methodology(meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from services import decrypt_window, public_grade, tranco

    return {
        "rubric_version": public_grade.RUBRIC_VERSION,
        "measured": "One set of TLS handshakes to port 443 per site, at most once a week: the key exchange "
                    "the server chooses when post-quantum groups are offered, the TLS versions it accepts, "
                    "and whether its certificate verifies. Nothing else is fetched.",
        "who": "Only sites from the Tranco list of popular sites (" + tranco.CITATION + "), top "
               + str(tranco.size()) + ". Never a domain typed into the checker, never a domain that opted out.",
        "leaves": "A site leaves the list on its first check graded A or B.",
        "decrypt_window": {"low": decrypt_window.DECRYPT_YEAR_LOW, "high": decrypt_window.DECRYPT_YEAR_HIGH,
                           "source": decrypt_window.EXPOSURE_SOURCE_LABEL, "source_url": decrypt_window.EXPOSURE_SOURCE_URL},
        "list": meta,
        "not_a_ranking": "Sorted by sector, then name. Entries are not ranked against each other.",
    }


def set_reply(org_id: str, domain: str, text: str, actor: str = "") -> Dict[str, Any]:
    from services import domain_verification

    name = domain_verification.normalize_domain(domain)
    if name not in domain_verification.verified_domains(org_id):
        raise ReplyError(403, f"{name} is not verified for your organisation. Verify it by DNS to reply.", "not_verified")
    body = clean_text(text, REPLY_MAX + 1)
    if not body:
        raise ReplyError(400, "The reply is empty.", "empty")
    if len(body) > REPLY_MAX:
        raise ReplyError(400, f"A reply is at most {REPLY_MAX} characters.", "too_long")
    init_tables()
    now = _now()
    with feature_conn() as conn:
        conn.execute("DELETE FROM not_ready_replies WHERE org_id = ? AND domain = ?", (org_id, name))
        conn.execute("INSERT INTO not_ready_replies (org_id, domain, text, created_at, updated_by) VALUES (?, ?, ?, ?, ?)",
                     (org_id, name, body, now, str(actor or "")))
        conn.commit()
    _replies_cache.clear()
    return {"domain": name, "text": body, "at": now}


def delete_reply(org_id: str, domain: str) -> bool:
    from services import domain_verification

    name = domain_verification.normalize_domain(domain)
    init_tables()
    with feature_conn() as conn:
        cur = conn.execute("DELETE FROM not_ready_replies WHERE org_id = ? AND domain = ?", (org_id, name))
        conn.commit()
    _replies_cache.clear()
    return bool(getattr(cur, "rowcount", 0))


def my_replies(org_id: str) -> Dict[str, Dict[str, str]]:
    init_tables()
    with feature_conn() as conn:
        rows = conn.execute("SELECT domain, text, created_at FROM not_ready_replies WHERE org_id = ?", (org_id,)).fetchall()
    return {str(r["domain"]): {"text": str(r["text"]), "at": str(r["created_at"])} for r in rows}


def request_correction(domain: Any, reason: Any, contact: Any, client_ip: str = "") -> Dict[str, Any]:
    from services import org_rate_limits, public_check

    name = str(domain or "").strip().lower().rstrip(".")[:253]
    why = clean_text(reason, REASON_MAX)
    who = clean_text(contact, CONTACT_MAX)
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,63}$", name):
        raise ReplyError(400, "Name the domain the correction is about, for example example.com.", "bad_domain")
    if len(why) < 10:
        raise ReplyError(400, "Say what is wrong in a sentence or two.", "no_reason")
    if not who:
        raise ReplyError(400, "Leave an email address or another way to reach you.", "no_contact")
    ip_hash = public_check.hash_ip(client_ip)
    hit = org_rate_limits.hit("correction_request_ip", ip_hash, 5, 3600.0)
    if not hit.get("allowed"):
        raise ReplyError(429, "Five correction requests an hour from one address; try again later.", "rate_limited")
    init_tables()
    rid = str(uuid.uuid4())
    with feature_conn() as conn:
        conn.execute("INSERT INTO public_correction_requests (id, domain, reason, contact, created_at, requester_hash) "
                     "VALUES (?, ?, ?, ?, ?, ?)", (rid, name, why, who, _now(), ip_hash))
        conn.commit()
    public_check.log_check(name, ip_hash, "correction_request", why[:200])
    return {"id": rid, "domain": name, "received": True}


def _build_events() -> Dict[str, List[Dict[str, Any]]]:
    """Joins and leaves of every listed site, newest first, for all sectors ("") and for each sector:
    the newest CHANGES_MAX of each and a few to spare, so an opt-out applied later still leaves a
    full page. The grade history is read a few hundred sites at a time and dropped as it goes."""
    from services import league, tranco

    classifier = league.Classifier(league.load_spec())
    optouts = _optouts()
    domains = [d for d in tranco.domains() if not league._covered(d, optouts)]
    events: List[Dict[str, Any]] = []
    for chunk in league.iter_grade_rows(domains, every_rubric=True):
        for d, history in chunk.items():
            previous_grade: Optional[str] = None
            previous_ready: Optional[bool] = None
            for h in history:                      # oldest first
                if h["grade"] == previous_grade:
                    continue                       # the same grade again is not a change
                previous_grade = h["grade"]
                ready = h["grade"] in READY
                if previous_ready is None:
                    if not ready:
                        events.append({"domain": d, "event": "joined", "grade": h["grade"], "at": h["scanned_at"]})
                elif ready != previous_ready:
                    events.append({"domain": d, "event": "left" if ready else "joined", "grade": h["grade"],
                                   "at": h["scanned_at"]})
                previous_ready = ready
    events.sort(key=lambda e: e["at"], reverse=True)
    keep = CHANGES_MAX + 50
    out: Dict[str, List[Dict[str, Any]]] = {"": events[:keep]}
    for e in events:
        rows = out.setdefault(classifier.classify(e["domain"]), [])
        if len(rows) < keep:
            rows.append(e)
    return out


def changes(sector: str = "", limit: int = 200) -> List[Dict[str, Any]]:
    """Joins and leaves, newest first: a Tranco domain joins when a check grades it below B after it
    was A, B or ungraded, and leaves when a check grades it A or B after it was below. At most
    CHANGES_MAX; built once and kept like the lists above, with opt-outs applied as it is served."""
    from services import league

    events = _events.get().get(str(sector or ""), [])
    optouts = _optouts()
    if optouts:
        events = [e for e in events if not league._covered(e["domain"], optouts)]
    return [dict(e) for e in events[:max(0, min(CHANGES_MAX, int(limit)))]]


from services import built_cache as _built_cache  # noqa: E402  (after the functions it is given)

_named = _built_cache.Built("not-ready-lists", _build_named, ttl=PAGE_CACHE_SECONDS, version=_page_version)
_events = _built_cache.Built("not-ready-feed", _build_events, ttl=PAGE_CACHE_SECONDS, version=_page_version)


def atom(base_url: str, sector: str = "") -> str:
    from xml.sax.saxutils import escape

    base = base_url.rstrip("/")
    items = []
    events = changes(sector)
    for e in events:
        title = (f"{e['domain']} joined the list (grade {e['grade']})" if e["event"] == "joined"
                 else f"{e['domain']} left the list (grade {e['grade']})")
        items.append("<entry><id>urn:morrow:not-ready:" + escape(e["domain"]) + ":" + escape(e["at"]) + "</id>"
                     "<title>" + escape(title) + "</title><updated>" + escape(e["at"]) + "</updated>"
                     '<link href="' + escape(base + "/" + e["domain"]) + '"/></entry>')
    updated = events[0]["at"] if events else "1970-01-01T00:00:00Z"
    return ('<?xml version="1.0" encoding="utf-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom">'
            "<id>urn:morrow:not-ready" + (":" + escape(sector) if sector else "") + "</id>"
            "<title>Not yet post-quantum" + (" (" + escape(sector) + ")" if sector else "") + ": joining and leaving</title>"
            "<updated>" + escape(updated) + "</updated>"
            '<link rel="alternate" href="' + escape(base + "/league") + '"/>' + "".join(items) + "</feed>\n")
