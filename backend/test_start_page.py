"""/start: a second proposed front page, between the front page and /simple (static/start.*).

The first screen is /simple's question and answer (the same elements, driven by simple.js); under it
well-known sites are woven into one fabric, a filled stitch for each that is ready and an outlined one
for each that is not yet, from the two public lists the front page reads. It names companies, so it
keeps those lists' rules: best-known first and never ranked by grade, each name dated and one click
from its record, opted-out domains never shown, and no name at all unless the API gave it. The rows
drift and nothing else keeps moving: no invented activity, no polling, one request a list. No network.
"""

import os
import pathlib
import re

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import pytest
from fastapi.testclient import TestClient

from routers import instrument
from services import changes, league, not_ready, tranco
from services import org_rate_limits as _limits
from services import public_check as _check
from services import public_grade as _grade

STATIC = pathlib.Path(__file__).parent / "static"
READY_URL = "/api/public/checked-safe?order=popular&hide_infra=1&limit=300"
NOT_YET_URL = "/api/public/not-ready?order=popular&hide_infra=1&limit=300"


def _read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8").replace("\r\n", "\n")


def _reset():
    for mod in (_check, _grade, league):
        mod._TABLES_READY.clear()
    league._table_cache.clear()
    not_ready._ready = ""
    not_ready.clear_cache()
    changes.clear_cache()
    tranco._ready = ""
    _limits.reset()


@pytest.fixture(autouse=True)
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "start.db"))
    monkeypatch.setenv("MORROW_FEATURE_STORE_BACKEND", "sqlite")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_IP_SALT", "test-salt")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "")
    monkeypatch.setenv("MORROW_LEAGUE_TRANCO_SIZE", "10000")
    monkeypatch.setattr(league, "load_spec", lambda path=None: {"sectors": [
        {"id": "finance", "name": "Banks", "method": "named", "sources": [], "suffixes": [], "suffix_patterns": [],
         "domains": ["bank.example", "loans.example"]}]})
    _reset()
    yield
    _reset()


def _grade_it(domain, grade, when):
    pq = grade in ("A", "B")
    _grade.store({"domain": domain, "scanned_at": when, "cached": False, "grade": grade,
                  "key_exchange": {"group": "X25519MLKEM768" if pq else "X25519", "post_quantum": pq},
                  "exposure": {"recorded_traffic_at_risk": not pq, "decrypt_year_low": None if pq else 2035,
                               "decrypt_year_high": None if pq else 2040, "source_url": "https://example.org/gri"},
                  "tls": {"versions": {"1.3": True}}, "certificate": {"verified": True},
                  "rubric_version": _grade.RUBRIC_VERSION})


def test_it_is_public_unindexed_and_leaves_the_front_page_and_simple_alone(monkeypatch):
    import app as application

    monkeypatch.setattr(application, "AUTH_REQUIRED", True)
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    with TestClient(application.app) as client:
        r = client.get("/start")
        assert r.status_code == 200 and "safe from quantum computers?" in r.text and 'id="board"' in r.text
        assert r.headers["x-robots-tag"] == "noindex"
        assert r.headers["content-security-policy"] == instrument.CSP
        assert client.head("/start").status_code == 200
        for name in ("start.css", "start.js", "simple.css", "simple.js"):
            assert client.get(f"/ui/{name}").status_code == 200
        home = client.get("/", headers={"Accept": "text/html"}).text
        assert "/ui/instrument.js" in home and "/start" not in home and "/ui/start." not in home
        simple = client.get("/simple")
        assert simple.status_code == 200 and "/start" not in simple.text and "/ui/start." not in simple.text
        assert "/start" not in client.get("/sitemap.xml").text
        # The two lists the board reads answer a visitor with no account.
        for url in (READY_URL, NOT_YET_URL):
            body = client.get(url)
            assert body.status_code == 200, url
            assert body.json()["entries"] == [] and body.json()["count"] == 0


def test_the_board_reads_best_known_first_with_dates_and_never_an_opted_out_domain(monkeypatch):
    import app as application

    tranco.store(["big.example", "fbcdn.net", "bank.example", "loans.example", "paper.example", "gone.example"], "TEST")
    _grade_it("big.example", "B", "2026-12-20T10:00:00Z")
    _grade_it("fbcdn.net", "A", "2026-12-20T10:00:00Z")
    _grade_it("bank.example", "C", "2026-12-21T10:00:00Z")
    _grade_it("loans.example", "D", "2026-12-22T10:00:00Z")
    _grade_it("paper.example", "A", "2026-12-23T10:00:00Z")
    _grade_it("gone.example", "F", "2026-12-23T10:00:00Z")
    monkeypatch.setenv("MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS", "gone.example")
    with TestClient(application.app) as client:
        ready, not_yet = client.get(READY_URL).json(), client.get(NOT_YET_URL).json()
    # Popularity order, not grade order: the B comes before the A; the CDN host is counted, not named.
    assert [(e["domain"], e["grade"], e["checked_at"]) for e in ready["entries"]] == [
        ("big.example", "B", "2026-12-20T10:00:00Z"), ("paper.example", "A", "2026-12-23T10:00:00Z")]
    assert [e["domain"] for e in not_yet["entries"]] == ["bank.example", "loans.example"]
    assert (ready["count"], not_yet["count"]) == (3, 2)
    assert all("reply" in e and e["checked_at"] for e in not_yet["entries"])


def test_one_box_one_button_and_the_question_is_the_one_on_simple():
    html, simple = _read("start.html"), _read("simple.html")
    assert html.count("<input") == 1 and html.count('type="submit"') == 1 and html.count("<main") == 1
    assert "<style" not in html and 'style="' not in html
    assert '<meta name="robots" content="noindex">' in html
    # simple.js drives both pages: every element it reaches for is here under the same id.
    ids = set(re.findall(r'\$\("([a-z-]+)"\)', _read("simple.js")))
    assert {"main", "sp-ask", "sp-d", "sp-go", "sp-note", "sp-ans", "sp-word", "sp-again"} <= ids
    for name in ids:
        assert html.count(f'id="{name}"') == 1 and simple.count(f'id="{name}"') == 1, name
    for src in ("/ui/feel.js", "/ui/simple.js", "/ui/start.js", "/ui/simple.css", "/ui/start.css", "/ui/instrument.css", "/ui/feel.css"):
        assert src in html, src
    # The question and its answer are /simple's, word for word.
    form = re.search(r'<form class="sp-ask".*?</section>', simple, re.S).group(0)
    assert re.sub(r"\s+", " ", form) in re.sub(r"\s+", " ", html)
    for href in ('href="/trust"', 'href="/abuse"', 'href="/about-scanner"', 'href="/legal"', 'href="/league#nr-correct"'):
        assert href in html, href


def test_no_name_is_written_into_the_page_and_no_answer_is_read_as_markup():
    html, js = _read("start.html"), _read("start.js")
    # The fabric is empty in the file; the script fills it from the API, or says there is nothing.
    assert '<div class="st-cloth" id="st-cloth" role="list" aria-label="Well-known sites, best-known first"></div>' in html
    assert html.count("<option") == 1 and '<option value="">All sectors</option>' in html
    assert not re.search(r"\b[a-z0-9-]+\.(com|org|net|gov|io)\b", re.sub(r"<head>.*?</head>", "", html, flags=re.S))
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "document.write" not in js
    assert READY_URL.split("?")[0] in js and NOT_YET_URL.split("?")[0] in js
    assert js.count("order=popular") == 2 and "order=checked" not in js and "order=name" not in js
    assert '"/r/" + encodeURIComponent(e.domain)' in js
    for line in ("nobody to name here", "can\\u2019t be read right now"):
        assert line in js, line
    # The lists' own rule: measured wording, never a label.
    text = (re.sub(r"<[^>]+>", " ", html) + " " + " ".join(re.findall(r'"([^"]*)"', js))).lower()
    for word in not_ready.BANNED_WORDS:
        assert not re.search(rf"\b{word}\b", text), word
    # This origin only: no address of another site in the page or what it loads.
    for name in ("start.html", "start.js", "start.css"):
        assert not re.search(r"https?://|//[a-z]", re.sub(r"/\*.*?\*/", "", _read(name), flags=re.S)), name


def test_each_list_is_asked_for_once_and_kept_for_the_tab():
    js = re.sub(r"/\*.*?\*/", "", _read("start.js"), flags=re.S)
    # One request a list when the page loads, at a size the API serves from its one cached pass.
    limit = int(re.search(r"\bLIMIT = (\d+)", js).group(1))
    assert f"limit={limit}" in READY_URL and 100 <= limit <= not_ready.PAGE_MAX
    assert js.count("fetch(") == 1 and js.count('read("/api/public/') == 2 and js.count('&limit=" + LIMIT') == 2
    assert "sessionStorage.setItem(STORE" in js and "sessionStorage.getItem(STORE" in js
    # A filter or a sector is answered from what is already here: the sector is never sent to the server.
    assert "sector=" not in js and "&q=" not in js
    # Nothing asks again on a timer, and nothing listens for the server.
    for word in ("setInterval", "EventSource", "WebSocket", "XMLHttpRequest", "sendBeacon"):
        assert word not in js, word


def test_the_only_thing_that_keeps_moving_is_the_drift_and_it_can_be_stopped():
    css, js = _read("start.css"), _read("start.js")
    rules, code = re.sub(r"/\*.*?\*/", "", css, flags=re.S), re.sub(r"/\*.*?\*/", "", js, flags=re.S)
    # One endless animation, a row's drift, made by the script; the stylesheet loops nothing.
    assert not re.search(r"\binfinite\b", rules) and code.count("iterations: Infinity") == 1
    # Nothing is invented: no random flicker, and the only dates are the ones the lists carry.
    assert "Math.random" not in code and "checked_at" in code
    # It stops off the screen, in a hidden tab, under the pointer, a finger or the keyboard, and on request.
    for part in ("IntersectionObserver", "visibilitychange", "document.hidden", "pointerenter", "focusin", "holds.touch", "holds.user"):
        assert part in code, part
    assert 'id="st-hold"' in _read("start.html")
    # Reduced motion: no drift is started at all, and the stylesheet stills the rest.
    assert "prefers-reduced-motion: reduce" in js and "drift = moves() &&" in code
    reduced = css[css.index("@media (prefers-reduced-motion: reduce)"):]
    for part in ("animation: none", "transition: none", "transform: none"):
        assert part in reduced, part
    # Motion is transform and opacity: no animated layout property.
    for block in re.findall(r"@keyframes[^{]+\{((?:[^{}]*\{[^{}]*\})+)", rules):
        assert set(re.findall(r"([a-z-]+)\s*:", block)) <= {"transform", "opacity"}, block
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", rules), "start.css has a fixed colour: it must read the tokens"


def test_the_state_of_a_name_is_never_colour_alone():
    html, css, js = _read("start.html"), _read("start.css"), _read("start.js")
    # In shape (filled or outlined), named by the two parts of the hem, and in the words of every name's label.
    assert '.fb-st[data-tone="ready"] { background: var(--safe); color: var(--safe-ink); }' in css
    assert "box-shadow: inset 0 0 0 1.5px var(--warn)" in css
    assert 'data-tone="ready" data-show="ready" aria-pressed="false"' in html and "<b>Ready</b>" in html
    assert 'data-tone="not" data-show="not" aria-pressed="false"' in html and "<b>Not yet</b>" in html
    assert 'tone === "ready" ? "Ready" : "Not yet"' in js and 'el("span", "sr-only", ". " + label' in js
    assert "Checked in the last 24 hours" in html
    # The second copy of a row is hidden from assistive technology and out of the tab order.
    assert 'twin.setAttribute("aria-hidden", "true")' in js and 'setAttribute("tabindex", "-1")' in js
    # Your own stitch comes from the answer on the page, and "can't tell" adds none.
    assert '(a === "yes" || a === "no") && d ?' in js


def test_the_page_is_the_question_and_the_fabric_and_little_else():
    html = _read("start.html")
    body = re.sub(r"<noscript>.*?</noscript>", "", html[html.index("<body"):], flags=re.S)
    # No stacked sections, lists, tables or headings of its own: one hidden heading names the fabric.
    for tag in ("<table", "<ul", "<ol", "<dl", "<h3", "<h4", "<aside", "<details", "<img", "<svg"):
        assert tag not in body, tag
    assert body.count("<section") == 2 and body.count("<h1") == 1 and body.count("<h2") == 2
    assert '<h2 class="sr-only" id="st-h">' in body
    # What is printed, apart from names and numbers the lists supply, fits in a few lines.
    board = body[body.index('<section class="st-board"'):body.index("<footer")]
    board = re.sub(r'<(\w+) class="sr-only".*?</\1>', " ", board, flags=re.S)
    words = re.sub(r"<[^>]+>", " ", board).split()
    assert len(words) <= 70, len(words)
    assert board.count("<p") == 5 and board.count("<button") == 3 and board.count("<select") == 1
    # A name carries its name; grade, sector and date are in its label, shown when it is asked for.
    js = _read("start.js")
    assert 'a.setAttribute("data-tip", label)' in js and 'a.appendChild(el("span", "fb-n", e.domain))' in js
