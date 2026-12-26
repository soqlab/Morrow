"""/start: a second proposed front page, between the front page and /simple (static/start.*).

On the left is /simple's question and answer (the same elements, driven by simple.js); beside it a card
draws a routing fabric on a canvas: a browser, Morrow, and a wheel of the well-known sites from the two
public lists the front page reads, with a real link over every name on it. It names companies, so it
keeps those lists' rules: best-known first and never ranked by grade, each name dated and one click
from its record, opted-out domains never shown, and no name at all unless the API gave it. The dots on
the routes are an illustration and the page says so; a check is shown as the real request goes, with no
progress it does not have; no polling, one request a list. No network.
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
    # One box to type in and one button to press; the only other input is the slider for the year.
    assert html.count('type="text"') == 1 and html.count('type="submit"') == 1 and html.count("<main") == 1
    assert html.count("<input") == 2 and html.count('<input type="range" id="st-yr"') == 1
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
    # The wheel is empty in the file; the script fills it from the API, or says there is nothing.
    assert re.search(r'<div class="st-cloth" id="st-cloth" role="list" aria-label="[^"<]*" hidden></div>', html)
    assert '<div class="st-chips" id="st-chips" role="list"></div>' in html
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
    # This origin only: no address of another site in the page or what it loads. The one link out, to the
    # source of the estimate, is the address the list itself carries, and only an https one is taken.
    for name in ("start.html", "start.js", "start.css"):
        assert not re.search(r"https?://|//[a-z]", re.sub(r"/\*.*?\*/", "", _read(name), flags=re.S)), name
    assert 'a.setAttribute("href", est.src);' in js and "/^https:" in js and 'rel="noopener noreferrer"' in html


def test_each_list_is_asked_for_once_and_kept_for_the_tab():
    js = re.sub(r"/\*.*?\*/", "", _read("start.js"), flags=re.S)
    # One request a list when the page loads, at a size the API serves from its one cached pass.
    limit = int(re.search(r"\bLIMIT = (\d+)", js).group(1))
    assert f"limit={limit}" in READY_URL and 100 <= limit <= not_ready.PAGE_MAX
    assert js.count("fetch(") == 1 and js.count('read("/api/public/') == 2 and js.count('&limit=" + LIMIT') == 2
    assert "sessionStorage.setItem(STORE" in js and "sessionStorage.getItem(STORE" in js
    # A filter, a sector, a typed name or a turn of the wheel is answered from what is already here.
    assert "sector=" not in js and "&q=" not in js
    # Nothing asks again on a timer, and nothing listens for the server. The check itself is simple.js's request.
    for word in ("setInterval", "EventSource", "WebSocket", "XMLHttpRequest", "sendBeacon", "/api/public/grade"):
        assert word not in js, word


def test_what_keeps_moving_is_one_loop_and_it_can_be_stopped():
    css, js, html = _read("start.css"), _read("start.js"), _read("start.html")
    rules, code = re.sub(r"/\*.*?\*/", "", css, flags=re.S), re.sub(r"/\*.*?\*/", "", js, flags=re.S)
    # One loop, asked for in one place; the stylesheet loops nothing and no timer repeats.
    assert not re.search(r"\binfinite\b", rules) and "Infinity" not in code
    assert code.count("requestAnimationFrame(") == 1
    # The two timers end by themselves: the time limit of a request, and the click that follows a drag.
    assert code.count("setTimeout(") == 2
    # Nothing shown is invented: no random number, and the only dates are the ones the lists carry.
    assert "Math.random" not in code and "checked_at" in code
    # It stops off the screen, in a hidden tab and on request, and is never started under reduced motion.
    assert "function wanted() { return moves() && seen && !document.hidden && !held; }" in code
    assert "function moves() { return CAN_MOVE && !reduced(); }" in code and "prefers-reduced-motion: reduce" in js
    for part in ("IntersectionObserver", "visibilitychange", "if (wanted()) { if (!raf) raf = requestAnimationFrame(frame); }"):
        assert part in code, part
    assert 'id="st-hold"' in html
    # Left alone the wheel turns by one; not while somebody is using it, typing, checking or on it with the keyboard.
    assert "using = mouse.on || mouse.down || driven || stay || !!phase || !!query || (byKey && card.contains(document.activeElement));" in code
    reduced = css[css.index("@media (prefers-reduced-motion: reduce)"):]
    for part in ("animation: none", "transition: none", "transform: none"):
        assert part in reduced, part
    # Motion is transform and opacity: no animated layout property.
    for block in re.findall(r"@keyframes[^{]+\{((?:[^{}]*\{[^{}]*\})+)", rules):
        assert set(re.findall(r"([a-z-]+)\s*:", block)) <= {"transform", "opacity"}, block
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", rules), "start.css has a fixed colour: it must read the tokens"
    # The canvas takes its colours from the same tokens, read again when the theme changes.
    assert 'probe.style.color = "var(--" + k + ")";' in code and 'attributeFilter: ["data-theme"]' in code
    assert not re.search(r"#[0-9a-fA-F]{6}\b|rgba\(", code)
    # A text is measured once and kept, on a canvas of its own: measuring in the middle of a frame leaves the frame's type alone.
    assert code.count("measureText(") == 1 and "meter.measureText(text)" in code


def test_a_check_is_shown_as_it_goes_and_the_dots_are_called_an_illustration():
    html, code = _read("start.html"), re.sub(r"/\*.*?\*/", "", _read("start.js"), flags=re.S)
    # The fabric follows the question's own state; it makes no request for a check and keeps no clock of one.
    assert "new MutationObserver(mine).observe(main" in code and 'main.getAttribute("data-state")' in code
    # While the request is out the arc turns; it closes only when the answer is here.
    assert ('if (phase === "busy") ctx.arc(g.hx, g.cy, g.hr + 5, flow * 1.9, flow * 1.9 + (anim ? 1.7 : TAU * 0.25)); '
            'else ctx.arc(g.hx, g.cy, g.hr + 5, 0, TAU);') in code
    assert "check.len" not in code and "progress" not in code.lower()
    # Said on the page, and the fabric is not called live: there is no refresh behind it.
    assert "The moving dots illustrate a connection; the only real one is the check you run." in html
    assert "Routing fabric &middot; Morrow<span class=\"st-real\"> &middot; real results</span>" in html
    board = html[html.index('<section class="st-board"'):html.index("<footer")]
    assert not re.search(r"\blive\b", re.sub(r"<[^>]+>", " ", board).lower())
    # The year is a condition and an estimate from the list itself, never a date for one site.
    assert '"If it arrives in " + y' in code and "decrypt_year_low" in code and "source_url" in code
    assert "The years are an estimate, not a date" in html and "will be read" not in code.lower()


def test_the_state_of_a_name_is_never_colour_alone_and_every_name_is_a_link():
    html, js = _read("start.html"), _read("start.js")
    # Named by the two figures, which are the filter.
    assert 'data-tone="ready" data-show="ready" aria-pressed="false"><span class="st-k" aria-hidden="true">Ready</span>' in html
    assert 'data-tone="not" data-show="not" aria-pressed="false"><span class="st-k" id="st-not-k" aria-hidden="true">Not yet</span>' in html
    # On the canvas: a filled centre or a hollow node, a solid or a dashed route, and the words on every row.
    assert 'ctx.setLineDash(it.tone === "ready" ? SOLID : DASH);' in js
    assert 'if (it.tone === "ready") { ctx.fillStyle = tone;' in js
    assert 'it.tag = up((it.yours ? "Yours \\u00b7 " : "") + word(it)' in js
    # In the link over every row: its name, then its state, grade, sector and date in words.
    assert 'n.tone === "ready" ? "Ready" : "Not yet"' in js and 'el("span", "sr-only", ". " + label' in js
    assert 'a.appendChild(el("span", "fb-n", e.domain))' in js and 'li.setAttribute("role", "listitem")' in js
    # One of them is in the tab order, the one at the centre; the keys turn the wheel and focus follows.
    assert "a.tabIndex = -1;" in js and "els[c].a.tabIndex = 0;" in js and "els[c].a.focus({ preventScroll: true })" in js
    for key in ("ArrowDown", "ArrowUp", "PageDown", "PageUp"):
        assert f'e.key === "{key}"' in js, key
    # In the strip under the wheel, as text, with the way to the record.
    assert 'role="region" aria-label="The site at the centre of the wheel"' in html and 'id="st-rec-a" href="/league"' in html
    # Your own row comes from the answer on the page, and "can't tell" adds none.
    assert '(a === "yes" || a === "no") && d ?' in js


def test_your_sites_stay_in_this_browser_and_sound_starts_off():
    html, code = _read("start.html"), re.sub(r"/\*.*?\*/", "", _read("start.js"), flags=re.S)
    assert "localStorage.setItem(MINE, JSON.stringify(mineSites))" in code and "MINE_MAX = 8" in code
    assert "kept in this browser only" in code
    # Sound and vibration: off unless this browser has turned them on, and never before the visitor has acted.
    assert 'sound = localStorage.getItem(SOUND) === "on";' in code
    assert 'id="st-snd" aria-pressed="false" hidden>Sound off</button>' in html
    assert "if (!sound || !user || !(a = ac())) return;" in code and "if (sound && user && navigator.vibrate)" in code
    # A tick is for a turn the visitor makes, never for one the wheel makes by itself.
    assert "if (driven || mouse.drag) tick();" in code


def test_the_wheel_can_leave_a_site_off_without_touching_the_lists_or_the_figures():
    html, code = _read("start.html"), re.sub(r"/\*.*?\*/", "", _read("start.js"), flags=re.S)
    assert re.search(r"var OFF_WHEEL = \[[^\]]*\];", code)
    assert 'id="st-off" hidden>Adult sites are left off the wheel and stay in the full list. </span>' in html
    # The figures are the lists' own counts whatever is left off.
    assert "nReady = size(ready); nNot = size(not);" in code and "off[" not in code[code.index("function hem("):code.index("function newest(")]


def test_the_page_is_the_question_and_the_fabric_and_little_else():
    html = _read("start.html")
    body = re.sub(r"<noscript>.*?</noscript>", "", html[html.index("<body"):], flags=re.S)
    # No stacked sections, lists, tables or headings of its own: one hidden heading names the fabric.
    for tag in ("<table", "<ul", "<ol", "<dl", "<h3", "<h4", "<aside", "<details", "<img", "<svg"):
        assert tag not in body, tag
    assert body.count("<section") == 2 and body.count("<h1") == 1 and body.count("<h2") == 2
    assert '<h2 class="sr-only" id="st-h">' in body and body.count("<canvas") == 1
    # What is printed, apart from names and numbers the lists supply, fits in a few lines.
    board = body[body.index('<section class="st-board"'):body.index("<footer")]
    board = re.sub(r'<(\w+) class="sr-only".*?</\1>', " ", board, flags=re.S)
    words = re.sub(r"<[^>]+>", " ", board).split()
    assert len(words) <= 100, len(words)
    assert board.count("<button") == 6 and board.count("<select") == 1 and body.count('type="range"') == 1
