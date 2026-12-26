"""Server-rendered pages and badges for the public registry at ``/r/{domain}``.

Why this is rendered on the server
----------------------------------
``static/check.html`` is a tool: a form, and JavaScript that fetches a result. That is right for
somebody running a check and useless for a record. A record has to survive being shared, which
means it has to be readable by things that do not run JavaScript -- a search crawler, a link
unfurler in Slack or LinkedIn, a reader with scripting blocked, an archiver. So the record page
is complete HTML in the first response, built from stored data, and touches no network at all.

What it may not do
------------------
``/r`` is on the strict CSP list (``script-src 'self'``, no ``unsafe-inline``), so nothing here
emits an inline ``<script>``, an inline event handler or a ``style=`` attribute. There is no
JavaScript on this page in the first place: every control is a link or a form. The one exception
is the JSON-LD block in ``<head>``, which is a data block rather than executable script -- CSP
does not stop it, and the crawlers it exists for parse the HTML without enforcing CSP anyway.

The badge
---------
Hand-built SVG, as ``services/qr_svg.py`` already does, with no new dependency and no font
metrics library: the width comes from a per-character table, which is what shields.io does.
Rules that matter more than the drawing are in ``badge_svg``.
"""

from __future__ import annotations

import html
import json
from typing import Any, Dict, Iterable, List, Optional, Tuple  # noqa: F401

from services import domain_check as _domain_check
from services import domain_check_page as _dc_page
from services import public_check as _check
from services import site_chrome as _chrome

#: The chrome every public page on this site shares (services/site_chrome.py), so a record page does
#: not look like it came from somewhere else: the instrument's tokens and the front page's header and
#: footer, in both themes. registry.css is this page's own sheet, on those tokens. The one script,
#: static/feel.js, only adds to a page that is already complete: the theme switch, numbers and rows
#: that arrive, a "Copied" answer and what changed since your last visit. Without it nothing is lost.
_STYLES = (
    "/ui/registry.css?v=20261118-feel",
    "/ui/chain-deadline.css?v=20261218",
)

#: Bumped whenever the page's markup changes, and part of the record's ETag (routers/public_check.py):
#: a browser holding the old page must not be answered 304 and keep it.
PAGE_VERSION = "2026-12-18-whole-domain-p256"

#: "Your connection, right now", after the footer so its arrival moves nothing on the page.
_CONN_SCRIPT = "/ui/conn-line.js?v=20261116"
#: Done, on a record that is not quantum-safe (services/make_safe_done.py).
DONE_STYLE = "/ui/make-safe-done.css?v=20261119-shield"
DONE_SCRIPT = "/ui/make-safe-done.js?v=20261119-shield"
#: Before you switch: pre-flight (services/preflight.py, static/preflight.js), next to Make it safe.
PREFLIGHT_STYLE = "/ui/preflight.css?v=20261119"
PREFLIGHT_SCRIPT = "/ui/preflight.js?v=20261119"

#: posture -> (badge fill, page accent class). Green for both post-quantum outcomes, amber for
#: classical, grey for the two cases where nothing was established.
_POSTURE_STYLE = {
    _check.POSTURE_MORROW_READY: ("#1a7f37", "ok"),
    _check.POSTURE_HYBRID: ("#2ea043", "part"),
    _check.POSTURE_CLASSICAL: ("#bf8700", "warn"),
    _check.POSTURE_UNREACHABLE: ("#6e7681", "none"),
    _check.POSTURE_UNKNOWN: ("#6e7681", "none"),
}

_RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def esc(value: Any) -> str:
    """Escape for HTML text and for quoted attributes alike."""
    return html.escape("" if value is None else str(value), quote=True)


# ── Badge ────────────────────────────────────────────────────────────────────

#: Widths at an 11px sans font, in units of 1/10 px, for the characters that can appear in a
#: badge label. Measured text would need a font metrics library the image does not carry; this is
#: the same approximation shields.io ships, and the badge only has to not clip.
_CHAR_WIDTH = {
    " ": 35, "-": 41, ".": 35, "/": 46, ":": 35,
    "0": 63, "1": 63, "2": 63, "3": 63, "4": 63, "5": 63, "6": 63, "7": 63, "8": 63, "9": 63,
    "a": 61, "b": 63, "c": 55, "d": 63, "e": 60, "f": 36, "g": 63, "h": 63, "i": 27, "j": 27,
    "k": 57, "l": 27, "m": 97, "n": 63, "o": 62, "p": 63, "q": 63, "r": 41, "s": 53, "t": 38,
    "u": 63, "v": 57, "w": 83, "x": 57, "y": 57, "z": 53,
}
_CHAR_WIDTH_DEFAULT = 70

_BADGE_LABEL = "post-quantum"
_BADGE_HEIGHT = 20
_BADGE_PAD = 6


def _text_width(text: str) -> int:
    """Approximate rendered width in px, rounded up."""
    total = sum(_CHAR_WIDTH.get(ch, _CHAR_WIDTH.get(ch.lower(), _CHAR_WIDTH_DEFAULT))
                for ch in text)
    return (total + 9) // 10


def badge_svg(posture: Optional[str]) -> str:
    """The badge for a posture, or the neutral one when there is nothing to report.

    Three rules, each of which has a reason that is not aesthetic:

    1. No cookies, no ``Vary``, no auth. GitHub serves README images through its Camo proxy;
       anything that varies per viewer is cached wrongly or not cached at all.
    2. ``None`` -- an opted-out domain *and* a domain nobody has ever checked -- renders the same
       grey ``unknown`` badge. A 403 would break the README it sits in and would confirm that the
       domain asked to be left out; identical output leaks neither the posture nor the opt-out.
    3. It renders from the argument only. Nothing here can start a check, so a popular README
       cannot turn into traffic against somebody's endpoint.
    """
    key = posture if posture in _POSTURE_STYLE else _check.POSTURE_UNKNOWN
    value = _check.POSTURE_LABEL.get(key, "unknown")
    fill = _POSTURE_STYLE[key][0]

    label_w = _text_width(_BADGE_LABEL) + _BADGE_PAD * 2
    value_w = _text_width(value) + _BADGE_PAD * 2
    total = label_w + value_w
    # Text is placed at 10x scale and scaled down, which is how shields keeps sub-pixel centring
    # stable across renderers.
    label_x = label_w * 5
    value_x = (label_w + value_w / 2) * 10
    alt = f"post-quantum: {value}"
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="{_BADGE_HEIGHT}" '
        f'role="img" aria-label="{esc(alt)}">'
        f"<title>{esc(alt)}</title>"
        f'<linearGradient id="s" x2="0" y2="100%">'
        f'<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        f'<stop offset="1" stop-opacity=".1"/></linearGradient>'
        f'<clipPath id="r"><rect width="{total}" height="{_BADGE_HEIGHT}" rx="3" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{label_w}" height="{_BADGE_HEIGHT}" fill="#30363d"/>'
        f'<rect x="{label_w}" width="{value_w}" height="{_BADGE_HEIGHT}" fill="{fill}"/>'
        f'<rect width="{total}" height="{_BADGE_HEIGHT}" fill="url(#s)"/></g>'
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,Geneva,sans-serif" '
        f'font-size="110" transform="scale(.1)">'
        f'<text x="{label_x}" y="140" fill="#010101" fill-opacity=".3">{esc(_BADGE_LABEL)}</text>'
        f'<text x="{label_x}" y="130">{esc(_BADGE_LABEL)}</text>'
        f'<text x="{value_x:.0f}" y="140" fill="#010101" fill-opacity=".3">{esc(value)}</text>'
        f'<text x="{value_x:.0f}" y="130">{esc(value)}</text>'
        f"</g></svg>"
    )


def badge_size(posture: Optional[str]) -> Tuple[int, int]:
    """The badge's (width, height), so an <img> can reserve the right box and not reflow."""
    key = posture if posture in _POSTURE_STYLE else _check.POSTURE_UNKNOWN
    value = _check.POSTURE_LABEL.get(key, "unknown")
    width = (_text_width(_BADGE_LABEL) + _BADGE_PAD * 2) + (_text_width(value) + _BADGE_PAD * 2)
    return width, _BADGE_HEIGHT


def badge_markdown(domain: str, origin: str) -> str:
    """The snippet somebody pastes into a README."""
    base = origin.rstrip("/")
    return f"[![post-quantum]({base}/r/{domain}/badge.svg)]({base}/r/{domain})"


# ── Page ─────────────────────────────────────────────────────────────────────


def _head(title: str, description: str, canonical: str, *,
          noindex: bool = False, json_ld: Optional[Dict[str, Any]] = None) -> str:
    tags = [
        "<!DOCTYPE html>", '<html lang="en">', "<head>",
        '<meta charset="UTF-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
        f"<title>{esc(title)}</title>",
        '<link rel="icon" href="/favicon.svg" type="image/svg+xml">',
        f'<meta name="description" content="{esc(description)}">',
        f'<link rel="canonical" href="{esc(canonical)}">',
        # An unfurl shows the title and the description; there is no og:image because generating
        # a per-domain card needs a TTF and static/fonts/ ships woff2, which Pillow cannot read.
        # A five-way static card would add nothing the title does not already say.
        '<meta property="og:type" content="article">',
        f'<meta property="og:title" content="{esc(title)}">',
        f'<meta property="og:description" content="{esc(description)}">',
        f'<meta property="og:url" content="{esc(canonical)}">',
        '<meta name="twitter:card" content="summary">',
    ]
    if noindex:
        # /r/{anything} is unbounded crawl space: any string is a URL. A page with no record must
        # never be indexable, or a crawler will mine the namespace forever.
        tags.append('<meta name="robots" content="noindex, follow">')
    tags.append(_chrome.head_assets().rstrip("\n"))
    for href in _STYLES:
        tags.append(f'<link rel="stylesheet" href="{href}">')
    # Fills #conn-line with this browser's own key exchange (Cloudflare's /cdn-cgi/trace); empty
    # where that path does not exist. A file on this origin, so the strict CSP allows it.
    tags.append(f'<script src="{_CONN_SCRIPT}" defer></script>')
    if json_ld is not None:
        # A data block, not a script: CSP does not execute it, and the crawlers it is for read the
        # HTML without enforcing CSP. json.dumps escapes "<" as < via ensure_ascii, so this
        # cannot close the element early.
        payload = json.dumps(json_ld, ensure_ascii=True, separators=(",", ":"))
        tags.append('<script type="application/ld+json">' + payload.replace("<", "\\u003c")
                    + "</script>")
    tags.append("</head>")
    return "\n".join(tags)


def _chrome_open() -> str:
    return (
        '<body class="ins registry-page">\n'
        '<a class="skip" href="#record">Skip to the record</a>\n'
        + _chrome.HEADER +
        '<main class="i-main rec" id="main">\n'
    )


def _chrome_close() -> str:
    # The connection line stays after the footer: its arrival must move nothing on the page.
    return (
        "</main>\n"
        + _chrome.FOOTER +
        '<p class="conn-line" id="conn-line"></p>\n'
        "</body>\n</html>\n"
    )


def _row(label: str, value: Any, note: str = "") -> str:
    # Only None and "" count as absent. A zero is a fact: "0 certificates seen" is worth printing,
    # and `value in (None, "", 0)` would also swallow False.
    if (value is None or value == "") and not note:
        return ""
    extra = f'<span class="note">{esc(note)}</span>' if note else ""
    return f'<tr><td>{esc(label)}</td><td class="value">{esc(value)}{extra}</td></tr>'


def _algorithm_cards(algorithms: Iterable[Dict[str, Any]]) -> str:
    cards: List[str] = []
    ordered = sorted(algorithms or [],
                     key=lambda a: _RISK_ORDER.get(str(a.get("risk") or "").lower(), 4))
    for algo in ordered:
        status = str(algo.get("status") or "unknown")
        name = str(algo.get("algorithm") or algo.get("resolved_as") or "unknown")
        observed_as = str(algo.get("observed_as") or "")
        standards = ", ".join(str(s) for s in (algo.get("standards") or []))
        action = str(algo.get("action") or "")
        cards.append(
            f'<article class="algo algo-{esc(status)}">'
            f'<h3>{esc(name)}</h3>'
            f'<p class="role">{esc(algo.get("role") or "")}</p>'
            f'<p class="verdict-line">{esc(status.replace("_", " "))}</p>'
            f'<p>{esc(algo.get("details") or "")}</p>'
            + (f'<p class="fine">Observed as <code>{esc(observed_as)}</code>.</p>'
               if observed_as and observed_as != name else "")
            + (f'<p class="fine">Standards: {esc(standards)}</p>' if standards else "")
            + (f'<p class="action">{esc(action)}</p>'
               if action and action.lower() != "none" else "")
            + "</article>"
        )
    if not cards:
        return ('<p class="empty">No algorithm could be identified, so none is listed. That is '
                "not the same as none being present.</p>")
    return f'<div class="algo-grid">{"".join(cards)}</div>'


def _history_table(history: List[Dict[str, Any]], domain: str) -> str:
    if len(history) <= 1:
        return ('<p class="empty">One observation so far. When this endpoint\'s cryptography '
                "changes, the change appears here with its date.</p>")
    rows: List[str] = []
    for item in history:
        posture = str(item.get("posture") or _check.POSTURE_UNKNOWN)
        label = _check.POSTURE_LABEL.get(posture, "unknown")
        link = f'/r/{esc(domain)}/at/{int(item.get("observation_id") or 0)}'
        rows.append(
            f"<tr><td><a href=\"{link}\">{esc(_short_date(item.get('observed_at')))}</a></td>"
            f'<td><span class="pill pill-{esc(_POSTURE_STYLE.get(posture, ("", "none"))[1])}">'
            f"{esc(label)}</span></td>"
            f"<td>{esc(item.get('summary') or '')}</td>"
            f"<td>{esc(_short_date(item.get('last_seen_at')))}</td></tr>"
        )
    return (
        '<table class="history"><thead><tr><th>First seen</th><th>Posture</th>'
        "<th>What was negotiated</th><th>Last confirmed</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        '<p class="fine">A row is added when the cryptography changes, not when the check runs. '
        "An unchanged endpoint moves its &#8220;last confirmed&#8221; date instead, so this list "
        "is a history of changes rather than a log of visits.</p>"
    )


def _short_date(value: Any) -> str:
    text = str(value or "")
    return text[:10] if len(text) >= 10 else text


def _deadline_table(deadlines: Iterable[Dict[str, Any]]) -> str:
    rows: List[str] = []
    for item in deadlines or []:
        reference = str(item.get("reference") or "")
        name = esc(item.get("name") or item.get("framework") or "")
        name_cell = (f'<a href="{esc(reference)}" rel="nofollow noopener">{name}</a>'
                     if reference.startswith("https://") else name)
        rows.append(
            f"<tr><td>{name_cell}<span class=\"note\">{esc(item.get('authority') or '')}</span></td>"
            f"<td>{esc(item.get('soft_deadline') or '--')}</td>"
            f"<td>{esc(item.get('hard_deadline') or '--')}</td></tr>"
        )
    if not rows:
        return ""
    return (
        '<table class="deadlines"><thead><tr><th>Published deadline</th><th>First milestone</th>'
        f"<th>Final</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"
        '<p class="fine">Quoted from the issuing authority. Whether a deadline binds this domain '
        "depends on who operates it, which this check cannot know.</p>"
    )


def _list_block(title: str, items: Iterable[Any]) -> str:
    entries = [str(i) for i in (items or []) if str(i).strip()]
    if not entries:
        return ""
    body = "".join(f"<li>{esc(item)}</li>" for item in entries)
    return f"<h2>{esc(title)}</h2><ul class=\"plain\">{body}</ul>"


def _json_ld(domain: str, canonical: str, entry: Dict[str, Any]) -> Dict[str, Any]:
    result = entry.get("result") or {}
    verdict = result.get("verdict") or {}
    return {
        "@context": "https://schema.org",
        "@type": "Dataset",
        "name": f"Post-quantum readiness record for {domain}",
        "description": str(verdict.get("explanation") or "")[:800],
        "url": canonical,
        "dateModified": str(entry.get("last_observed_at") or ""),
        "datePublished": str(entry.get("first_seen_at") or ""),
        "isAccessibleForFree": True,
        "license": "https://opensource.org/licenses/MIT",
        "creator": {"@type": "Organization", "name": "Morrow"},
        "about": {"@type": "WebSite", "url": f"https://{domain}/"},
        "measurementTechnique": "TLS handshake observation and Certificate Transparency",
        "variableMeasured": _check.POSTURE_LABEL.get(str(entry.get("posture") or ""), "unknown"),
    }


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _day(value: Any) -> str:
    text = str(value or "")
    try:
        return f"{int(text[8:10])} {_MONTHS[int(text[5:7]) - 1]} {text[:4]}"
    except (ValueError, IndexError):
        return text[:10]


def chain_banner(domain: str, chain: Optional[Dict[str, Any]]) -> str:
    """The March 2027 certificate deadline (services/ca_p256.py), in chain-deadline.css's markup.

    ``chain`` is ``{"view": public_grade.chain_deadline(...), "scanned_at": ...}`` from the newest
    stored quick grade, judged as of today; None when no grade has read the chain yet. No script,
    no style attribute: the strict CSP on /r holds.
    """
    d = esc(domain)
    if not chain or not (chain.get("view") or {}).get("headline"):
        return ('  <section class="cd" id="march-2027" data-state="unknown" aria-labelledby="cd-h">'
                '<p class="cd-k">Certificate chain &middot; the March 2027 deadline</p>'
                '<p class="cd-h" id="cd-h">Chrome, Edge and Apple block certificate chains with an ECDSA P-256 '
                "certificate authority on 15 March 2027. This domain's chain has not been checked yet.</p>"
                f'<p class="cd-t"><a href="/{d}#march-2027">Check it now</a>: one more handshake reads the chain '
                "it serves.</p></section>")
    v = chain["view"]
    broken = ' data-broken="1"' if v.get("broken") else ""
    dates = "".join(
        f'<li><span class="cd-date">{esc(_day(x.get("date")))}</span><span>{esc(x.get("text"))} '
        f'<a href="{esc(x.get("source_url"))}" rel="noopener">source</a></span></li>'
        for x in v.get("deadlines") or [])
    cas = "".join(
        f'<li data-p256="{"1" if c.get("p256") else "0"}">{esc(c.get("role"))}: {esc(c.get("subject"))} '
        f"&middot; {esc(c.get('key'))}</li>"
        for c in ((v.get("chain") or {}).get("cas") or []))
    sources = ", ".join(f'<a href="{esc(s.get("url"))}" rel="noopener">{esc(s.get("who"))}</a>'
                        for s in v.get("sources") or [])
    return "".join([
        f'  <section class="cd" id="march-2027" data-state="{esc(v.get("state"))}" '
        f'data-sev="{esc(v.get("severity"))}"{broken} aria-labelledby="cd-h">',
        '<p class="cd-k">Certificate chain &middot; the March 2027 deadline</p>',
        f'<p class="cd-h" id="cd-h">{esc(v.get("headline"))}</p>',
        f'<ul class="cd-dates">{dates}</ul>' if dates else "",
        f'<p class="cd-t">{esc(v.get("detail"))}</p>' if v.get("detail") else "",
        f'<p class="cd-t"><b>What to do:</b> {esc(v.get("fix"))}</p>' if v.get("fix") else "",
        f'<details><summary>The chain Morrow read</summary><ul class="cd-chain">{cas}</ul></details>' if cas else "",
        f'<p class="cd-fine">{esc(v.get("leaf_note"))} Read by the live grade on {esc(_day(chain.get("scanned_at")))}; '
        f'<a href="/{d}#march-2027">re-check</a>. Sources, checked {esc(_day(v.get("checked")))}: {sources}. '
        f'<a href="{esc(v.get("board_url") or "/threat")}">Every dated change on the threat board</a>. '
        '<a href="/march-2027">The deadline in plain words</a>.</p>',
        "</section>",
    ])


def render_record(entry: Dict[str, Any], history: List[Dict[str, Any]], origin: str,
                  *, observation: Optional[Dict[str, Any]] = None,
                  chain: Optional[Dict[str, Any]] = None) -> str:
    """The record page. ``observation`` renders one historical observation instead of the latest."""
    shown = observation or entry
    domain = str(entry.get("domain") or "")
    result = shown.get("result") or {}
    verdict = result.get("verdict") or {}
    observed = result.get("observed") or {}
    cert = observed.get("certificate") or {}
    hndl = result.get("harvest_now_decrypt_later") or {}
    ct = result.get("certificate_transparency") or {}
    posture = str(shown.get("posture") or entry.get("posture") or _check.POSTURE_UNKNOWN)
    accent = _POSTURE_STYLE.get(posture, ("", "none"))[1]
    is_historical = observation is not None

    base = origin.rstrip("/")
    canonical = (f"{base}/r/{domain}/at/{int(shown.get('observation_id') or 0)}"
                 if is_historical else f"{base}/r/{domain}")
    title = f"{domain} -- post-quantum readiness | Morrow"
    description = (str(verdict.get("headline") or "") + ". "
                   + str(verdict.get("explanation") or ""))[:300]

    # What this browser compares on its next visit (static/feel.js): the current observation, never
    # a past one, and the posture it showed. Kept in the visitor's own browser; nothing is sent.
    seen = "" if is_historical else _seen_attrs(
        domain, f"obs:{entry.get('observation_id') or ''}:{entry.get('observations') or ''}",
        _check.POSTURE_LABEL.get(posture, "unknown"))
    parts: List[str] = [
        _head(title, description, canonical,
              noindex=is_historical,
              json_ld=None if is_historical else _json_ld(domain, canonical, entry)),
        _chrome_open(),
        f'  <section class="record-head accent-{esc(accent)}" id="record"{seen}>',
        '    <p class="eyebrow">Public post-quantum record</p>',
        f"    <h1>{esc(domain)}</h1>",
        f'    <p class="posture-line"><span class="pill pill-{esc(accent)}">'
        f'{esc(_check.POSTURE_LABEL.get(posture, "unknown"))}</span> '
        f'{esc(_check.POSTURE_MEANING.get(posture, ""))}</p>',
        f"    <h2 class=\"headline\">{esc(verdict.get('headline') or '')}</h2>",
        f"    <p class=\"lede\">{esc(verdict.get('explanation') or '')}</p>",
        '    <dl class="meta">',
        f"      <dt>Observed</dt><dd>{esc(shown.get('observed_at') or '')}</dd>",
        f"      <dt>Last confirmed</dt><dd>{esc(shown.get('last_seen_at') or '')}</dd>",
        f"      <dt>First recorded</dt><dd>{esc(entry.get('first_seen_at') or '')}</dd>",
        f"      <dt>Observations</dt><dd data-count>{esc(entry.get('observations') or 1)}</dd>",
        "    </dl>",
    ]

    if is_historical:
        parts.append(
            '    <p class="notice">This is a past observation, kept so it can be cited. '
            f'The current record is at <a href="{esc(base)}/r/{esc(domain)}">/r/{esc(domain)}</a>.</p>')

    # The one control on the page, and it is a link: the record stays complete with no JavaScript.
    # Make it safe is the primary action: the exact change for this host's stack, then a watched
    # re-check and a signed proof (services/make_safe.py). A post-quantum host links its proof.
    pq = posture in (_check.POSTURE_MORROW_READY, _check.POSTURE_HYBRID)
    # The proof is issued from the live grade, so both buttons go to the grade's Make it safe panel.
    primary = f'<a class="btn" href="/{esc(domain)}#make-safe">{"Its quantum-safe proof" if pq else "Make it safe"}</a> '
    parts.append(
        f'    <p class="actions">{primary}'
        f'<a href="/{esc(domain)}">See its live grade</a> '
        f'<a href="/r/{esc(domain)}/export.json">Download JSON</a> '
        f'<a href="/r/{esc(domain)}/cbom.json">Download CBOM</a> '
        f'<button type="button" class="btn btn-quiet" data-copy-text="{esc(canonical)}" hidden>Copy link</button></p>')
    if not is_historical:
        parts.append(_SINCE)
    parts.append("  </section>")
    if not is_historical:
        parts.append(chain_banner(domain, chain))
        parts.append(_watch_strip(domain))
    if not pq and not is_historical:
        parts[0] = _with_done(parts[0])
        parts.append(_done_mount(domain))
    if not is_historical:
        # Web, mail and DNS (services/domain_check.py): the newest stored whole-domain answer, never a check.
        parts[0] = _dc_page.with_assets(parts[0])
        parts.append(_dc_page.panel(domain, _domain_check.stored(domain), base))
        parts[0] = _with_preflight(parts[0])
        parts.append(_preflight_section(domain, base))

    # ── What was measured
    parts.append('  <section class="panel"><h2>What was measured</h2>')
    parts.append('<table class="facts"><tbody>')
    parts.append(_row("Reachable", "yes" if observed.get("reachable") else "no",
                      "" if observed.get("reachable")
                      else "Nothing was measured, so nothing here is a clean result."))
    parts.append(_row("TLS version", observed.get("tls_version")))
    parts.append(_row("Cipher", observed.get("cipher_name")))
    if observed.get("key_exchange_observed"):
        parts.append(_row("Key exchange", observed.get("key_exchange")))
    elif observed.get("reachable"):
        parts.append(_row("Key exchange", "not observed",
                          str(observed.get("key_exchange_unobservable_reason") or
                              "It was not observable from outside, so it is reported as not "
                              "observed -- never as absent.")))
    parts.append(_row("Certificate key", (f"{cert.get('key_type')}"
                                          + (f"-{cert.get('key_bits')}" if cert.get("key_bits") else "")
                                          + (f" ({cert.get('key_curve')})" if cert.get("key_curve") else ""))
                      if cert.get("key_type") else ""))
    parts.append(_row("Certificate signature", cert.get("sig_algorithm")))
    parts.append(_row("Issuer", cert.get("issuer")))
    parts.append(_row("Certificate expires", cert.get("not_after")))
    parts.append(_row("Port", observed.get("port") or 443))
    parts.append(_row("Connections made", observed.get("connections_made"),
                      "One handshake, plus one ClientHello offering post-quantum groups."))
    if not observed.get("reachable") and observed.get("error"):
        parts.append(_row("Why it failed", observed.get("error")))
    parts.append("</tbody></table></section>")

    # ── Algorithms
    parts.append('  <section class="panel"><h2>Algorithms this endpoint depends on</h2>')
    parts.append(_algorithm_cards(result.get("algorithms") or []))
    parts.append("</section>")

    # ── HNDL
    if hndl.get("rationale"):
        parts.append('  <section class="panel"><h2>Harvest now, decrypt later</h2>')
        parts.append(f"<p>{esc(hndl.get('rationale'))}</p>")
        parts.append('<table class="facts"><tbody>')
        parts.append(_row("Algorithm class", hndl.get("algorithm_class")))
        parts.append(_row("Risk tier", hndl.get("risk_tier")))
        probability = hndl.get("break_probability_by_q_day")
        if probability is not None:
            parts.append(_row("Break probability by the modelled Q-Day", probability,
                              f"Model, not forecast. Q-Day year used: "
                              f"{hndl.get('q_day_year_used')} "
                              f"({hndl.get('q_day_year_source')})."))
        parts.append("</tbody></table></section>")

    # ── Deadlines
    deadline_block = _deadline_table(result.get("deadlines") or [])
    if deadline_block:
        parts.append(f'  <section class="panel"><h2>Published deadlines</h2>{deadline_block}</section>')

    # ── History
    parts.append(f'  <section class="panel"><h2>History</h2>{_history_table(history, domain)}</section>')

    # ── Certificate Transparency
    if str(ct.get("status") or "") == "ok":
        issuers = ", ".join(str(i.get("issuer") or "") for i in (ct.get("issuers") or [])[:4])
        parts.append('  <section class="panel"><h2>From public certificate logs</h2>')
        parts.append('<table class="facts"><tbody>')
        parts.append(_row("Certificates seen", ct.get("certificate_count"),
                          "Read from public Certificate Transparency logs. The domain was not "
                          "contacted for this."))
        parts.append(_row("Issuers", issuers))
        parts.append(_row("Earliest", _short_date(ct.get("earliest_not_before"))))
        parts.append(_row("Latest expiry", _short_date(ct.get("latest_not_after"))))
        parts.append(f'</tbody></table><p class="fine">Source: '
                     f'{esc(ct.get("provider") or "")}.</p></section>')

    # ── Badge
    snippet = badge_markdown(domain, base)
    parts.append(
        '  <section class="panel"><h2>Badge</h2>'
        f'<p><img src="/r/{esc(domain)}/badge.svg" alt="post-quantum: '
        f'{esc(_check.POSTURE_LABEL.get(posture, "unknown"))}" '
        f'width="{badge_size(posture)[0]}" height="{badge_size(posture)[1]}"></p>'
        "<p>Paste this into a README. It renders the current posture, not this snapshot, and it "
        "is served from stored data -- showing the badge never starts a check.</p>"
        f'<pre><code id="badge-md">{esc(snippet)}</code></pre>'
        '<p class="copy-row"><button type="button" class="btn" data-copy-from="badge-md" hidden>Copy Markdown</button></p>'
        "</section>")

    # ── Limits, honestly
    limits = _list_block("What this does not tell you", result.get("limits") or [])
    adds = _list_block("What a full assessment adds", result.get("what_a_full_assessment_adds") or [])
    if limits or adds:
        parts.append(f'  <section class="panel limits">{limits}{adds}</section>')

    parts.append(
        '  <section class="panel fine-print">'
        "<p>This record is a point-in-time observation of one public endpoint on port 443, built "
        "from public data. It is not an audit, and it says nothing about anything else the "
        "operator runs. If this is your domain and you want it gone, "
        '<a href="/abuse">opt out</a>: the record is hidden and the domain is refused before DNS. '
        'If you saw the handshake in your logs, <a href="/about-scanner">this is what connected to '
        "you</a>.</p></section>")
    parts.append(_chrome_close())
    return "\n".join(p for p in parts if p)


#: Filled by static/feel.js from what this browser saw last time; empty and hidden otherwise.
_SINCE = '    <p class="feel-since" id="feel-since" role="status" hidden></p>'


def _seen_attrs(domain: str, value: str, label: str) -> str:
    return (f' data-seen-key="{esc(domain)}" data-seen-value="{esc(value)}"'
            f' data-seen-label="{esc(label)}"')


def _watch_strip(domain: str) -> str:
    """A reason to come back: the instrument's own watch (instrument-watch.js), one click away.

    The wording is the watch panel's own. The link opens the domain's page at its Watch panel,
    which starts the watch for a signed-in visitor and offers the free passkey account otherwise.
    """
    d = esc(domain)
    return (f'  <section class="watch-strip" aria-label="Watch {d}">'
            f'<p><b>Get told when {d} changes: watch it.</b> Morrow re-checks it every day and tells you by '
            "browser notification, webhook or a private feed. The account is free: one passkey, no email.</p>"
            f'<a class="btn" href="/{d}#watch">Watch this domain</a></section>')


def _with_done(head: str) -> str:
    return head.replace("</head>", f'<link rel="stylesheet" href="{DONE_STYLE}">\n'
                        f'<script src="{DONE_SCRIPT}" defer></script>\n</head>')


def _with_preflight(head: str) -> str:
    return head.replace("</head>", f'<link rel="stylesheet" href="{PREFLIGHT_STYLE}">\n'
                        f'<script src="{PREFLIGHT_SCRIPT}" defer></script>\n</head>')


def _preflight_section(domain: str, base: str) -> str:
    """Before you switch: pre-flight. The frame is complete without JavaScript (what it is, what it
    covers, the inside test, the API for a terminal); static/preflight.js shows the button, reads the
    newest stored run without sending anything, and runs one only when the person presses it."""
    d = esc(domain)
    api = f"{esc(base)}/api/public/preflight/{d}"
    lanes = "".join(
        f'<li class="pf-lane" data-id="{lid}"><div class="pf-name"><b>{name}</b><span class="pf-size">{hint}</span></div>'
        '<div class="pf-track" aria-hidden="true"><span class="pf-bar"></span><span class="pf-mark"></span></div>'
        '<div class="pf-out"><span class="pf-res">Not sent</span></div></li>'
        for lid, name, hint in (("classical", "Classical hello", "about 250 bytes, one TCP segment"),
                                ("pq", "Post-quantum hello", "about 1,750 bytes, two TCP segments"),
                                ("pq_split", "Post-quantum, in two parts", "the same hello, sent in two pieces")))
    return ('  <section class="panel preflight" id="preflight" aria-labelledby="pf-h">'
            '<h2 id="pf-h">Before you switch: pre-flight</h2>'
            f'<div data-preflight="{d}"><div class="pf" data-state="idle">'
            '<p class="pf-lede">Browsers that offer post-quantum key exchange send a much larger first message '
            '(the ClientHello), often too large for one network packet, and some firewalls and load balancers drop it. '
            f'Check the path to <b>{d}</b> before you switch: Morrow sends a classical hello and a post-quantum one, '
            'side by side.</p>'
            f'<ol class="pf-race" aria-label="The hellos Morrow sends">{lanes}</ol>'
            '<p class="pf-axis pf-fine" aria-hidden="true"></p>'
            '<div class="pf-act"><button type="button" class="i-btn solid pf-go" hidden>Run pre-flight</button>'
            '<span class="pf-fine pf-say" role="status" aria-live="polite">Up to six connections to port 443 from '
            "Morrow's server, closed after the first answer.</span></div>"
            '<div class="pf-verdict" tabindex="-1" hidden></div>'
            f'<noscript><p class="pf-fine">The side-by-side run needs JavaScript. From a terminal: '
            f'<code>curl {api}</code></p></noscript>'
            f'<p class="pf-scope">This is an outside test: it covers the public path from the internet to {d}, not '
            'your internal networks. <a class="pf-inside" '
            'href="https://github.com/soqlab/Morrow/blob/main/tools/preflight/README.md" rel="noopener">'
            'Test from inside your network</a></p></div></div></section>')


def _done_mount(domain: str) -> str:
    """Done (static/make-safe-done.js): where the host's DNS provider documents a one-change fix
    (Cloudflare: proxy the record), the page offers it here. The script reads the plan and fills
    this mount; with no one-click fix, or without JavaScript, it stays empty and hidden."""
    return (f'  <section class="panel done-mount" id="done" data-morrow-done="{esc(domain)}" hidden '
            'aria-label="Make it safe: done"></section>')


def _graded_lines(domain: str, graded: Optional[Dict[str, Any]]) -> List[str]:
    """What the page says when the quick grade has seen the domain but the full check has not.

    The grade (live grade, badge, Make it safe, the signed proof) and the full free check keep
    separate records, so a domain can have a proof and no full record. Saying "nobody has checked
    it" next to a link from its own proof would read as a contradiction.
    """
    if not graded:
        return ['    <p class="lede">There is no record for this domain: nobody has run the free check '
                "on it yet.</p>"]
    day = str(graded.get("scanned_at") or "")[:10]
    grade = esc(graded.get("grade") or "?")
    kex = "post-quantum" if graded.get("post_quantum") else "classical"
    lines = [f'    <p class="lede">Its connection has been graded ({grade}, {kex} key exchange, '
             f"last on {esc(day)}), but nobody has run the full free check yet, so there is no "
             "full record.</p>"]
    if graded.get("post_quantum"):
        lines.append(f'    <p><a href="/r/{esc(domain)}/proof">See its signed quantum-safe proof</a></p>')
    return lines


def render_missing(domain: str, origin: str, graded: Optional[Dict[str, Any]] = None,
                   chain: Optional[Dict[str, Any]] = None) -> str:
    """For a domain with no record. Returned with 404 and noindex, never as a blank record.

    graded is the latest quick-grade row for the domain, if there is one.
    """
    base = origin.rstrip("/")
    title = f"No record yet for {domain} | Morrow"
    description = (f"{domain} has not been checked by the public post-quantum readiness "
                   "checker, so there is no record to show.")
    done = bool(graded) and not graded.get("post_quantum")
    head = _head(title, description, f"{base}/r/{domain}", noindex=True)
    seen = ""
    if graded:
        grade = str(graded.get("grade") or "?")
        seen = _seen_attrs(domain, f"grade:{grade}:{graded.get('scanned_at') or ''}", f"grade {grade}")
    return "\n".join([
        _dc_page.with_assets(_with_preflight(_with_done(head) if done else head)) if graded else (_with_done(head) if done else head),
        _chrome_open(),
        f'  <section class="record-head accent-none" id="record"{seen}>',
        '    <p class="eyebrow">Public post-quantum record</p>',
        f"    <h1>{esc(domain)}</h1>",
        *_graded_lines(domain, graded),
        f'    <p class="actions"><a class="btn" href="/{esc(domain)}#make-safe">Make it safe</a> '
        f'<a href="/{esc(domain)}">See its live grade</a></p>',
        '    <p class="fine">Running it contacts this endpoint once on port 443, the way a '
        'browser does. The <a href="/public-check/acceptable-use">acceptable-use policy</a> '
        "applies: check hosts you own, a supplier you are assessing, or a domain you are "
        "researching in good faith.</p>",
        *([_SINCE] if graded else []),
        "  </section>",
        *([chain_banner(domain, chain)] if graded else []),
        *([_watch_strip(domain)] if graded else []),
        *([_done_mount(domain)] if done else []),
        *([_dc_page.panel(domain, _domain_check.stored(domain), base)] if graded else []),
        *([_preflight_section(domain, base)] if graded else []),
        _chrome_close(),
    ])


def render_refused(domain: str, covered: str, origin: str) -> str:
    """For an opted-out domain, in the wording /abuse already promises.

    /abuse states that a check on an opted-out domain is "refused with a message saying the domain
    asked not to be checked and that nothing was contacted", and that the exports answer the same
    way. The API already does exactly that, so the record page says it too: hiding the refusal here
    while the API discloses it would protect nothing and contradict a published page. The badge is
    the one exception, for the reason given in badge_svg.
    """
    base = origin.rstrip("/")
    title = f"{domain} has opted out | Morrow"
    description = f"{domain} has asked not to be checked by this service."
    return "\n".join([
        _head(title, description, f"{base}/r/{domain}", noindex=True),
        _chrome_open(),
        '  <section class="record-head accent-none" id="record">',
        '    <p class="eyebrow">Public post-quantum record</p>',
        f"    <h1>{esc(domain)}</h1>",
        f'    <p class="lede">{esc(covered)} has asked not to be checked by this service, so '
        f"there is no record here and {esc(domain)} was not contacted. Nothing was resolved and "
        "no connection was made.</p>",
        '    <p class="fine">If you operate this domain and want that reversed, or you reached '
        'this page by accident, <a href="/abuse">the opt-out page</a> explains both directions. '
        'What the service does and does not send is described on <a href="/about-scanner">what '
        "connects to your server</a>.</p>",
        "  </section>",
        _chrome_close(),
    ])
