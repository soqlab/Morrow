"""/march-2027: the 15 March 2027 P-256 CA deadline in plain words, and one box that checks a site (static/march-2027.*)."""

import html as _html
import os
import pathlib
import re

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

from fastapi.testclient import TestClient

from routers import instrument
from services import ca_p256, site_chrome, visits

STATIC = pathlib.Path(__file__).parent / "static"


def _read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8").replace("\r\n", "\n")


def test_it_is_public_indexable_and_in_the_sitemap(monkeypatch, tmp_path):
    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "march.db"))
    import app as application

    monkeypatch.setattr(application, "AUTH_REQUIRED", True)
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    with TestClient(application.app) as client:
        r = client.get("/march-2027")
        assert r.status_code == 200 and "15 March 2027" in r.text
        assert "x-robots-tag" not in r.headers and 'name="robots"' not in r.text
        assert r.headers["content-security-policy"] == instrument.CSP
        assert client.head("/march-2027").status_code == 200
        for name in ("march-2027.css", "march-2027.js", "chain-deadline.css", "chain-deadline.js"):
            assert client.get(f"/ui/{name}").status_code == 200
        assert "/march-2027</loc>" in client.get("/sitemap.xml").text
        blocked = [line.split(":", 1)[1].strip() for line in client.get("/robots.txt").text.splitlines()
                   if line.lower().startswith("disallow:")]
        assert not any(rule and "/march-2027".startswith(rule) for rule in blocked)


def test_a_switched_off_check_answers_what_the_page_reads(monkeypatch, tmp_path):
    """The page tells "checks are off here" from this answer; it must never look like a result."""
    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "march-off.db"))
    monkeypatch.setenv("MORROW_PUBLIC_GRADE_ENABLED", "0")
    import app as application

    with TestClient(application.app) as client:
        r = client.get("/api/public/grade/example.com")
        assert r.status_code == 503 and r.json()["error"] == "disabled" and "domain" not in r.json()
    js = _read("march-2027.js")
    assert 'res.body.error !== "disabled"' in js and "?stored=1" in js and "not a new check" in js


def test_every_fact_on_the_page_is_the_modules_own():
    page = _read("march-2027.html")
    text = _html.unescape(re.sub(r"<[^>]+>", "", page))
    for source in ca_p256.SOURCES:
        assert f'href="{source["url"]}"' in page, source["who"]
        assert source["says"] in text, source["who"]
        assert f'datetime="{source["published"]}"' in page, source["who"]
    # No link leaves the site except to those sources, and they were checked on the module's day.
    assert set(re.findall(r'href="(https?://[^"]+)"', page)) == {s["url"] for s in ca_p256.SOURCES}
    assert f'datetime="{ca_p256.CHECKED}"' in page
    for day in (ca_p256.CHROME_DATE, ca_p256.WINDOWS_DATE, ca_p256.CLOUDFLARE_REISSUE_DATE):
        assert f'datetime="{day.isoformat()}' in page
    d = ca_p256.CHROME_DATE
    assert f"Date.UTC({d.year}, {d.month - 1}, {d.day}, 0, 0, 0)" in _read("march-2027.js")
    # The fix is the module's sentence, and the limits it states are stated here too.
    assert "whole chain, every intermediate and the root, uses ECDSA P-384 or RSA (3072-bit or more)" in ca_p256.fix_text()
    assert "whole chain, every intermediate and the root, uses ECDSA P-384 or RSA (3072-bit or more)" in text
    assert "Your site's own key does not have to change for this." in text
    assert "Firefox is not named" in text and "It has not said that Windows will refuse P-256 intermediates" in text
    assert re.findall(r'href="mailto:([^"]+)"', page) == ["contact@soqlab.com"]


def test_it_wears_the_shared_frame_and_runs_nothing_inline():
    page, js, css = _read("march-2027.html"), _read("march-2027.js"), _read("march-2027.css")
    assert site_chrome.HEADER in page and site_chrome.FOOTER in page
    for href in site_chrome.STYLES:
        assert href in page
    assert f'<script src="{site_chrome.SCRIPT}"></script>' in page.split("</head>")[0]
    assert page.count("<input") == 1 and page.count('type="submit"') == 1
    assert "<style" not in page and 'style="' not in page
    assert not re.search(r"<script(?![^>]*\bsrc=)", page), "an inline script"
    loaded = re.findall(r'<script[^>]+src="([^"]+)"', page) + re.findall(r'<link rel="stylesheet" href="([^"]+)"', page)
    assert loaded and all(src.startswith("/ui/") for src in loaded)
    # The one place markup is set is the banner, which chain-deadline.js escapes value by value.
    assert js.count("innerHTML") == 1 and "insertAdjacentHTML" not in js
    rules = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    assert "@media (prefers-reduced-motion: reduce)" in rules and not re.search(r"\binfinite\b", rules)
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", rules), "a fixed colour: both themes read the shared tokens"


def test_the_deadline_banner_links_here_and_visits_count_the_page():
    from services import public_grade, registry_page

    view = public_grade.chain_deadline({"checked": True, "state": ca_p256.STATE_CLEAR,
                                        "root": {"subject": "Example Root", "key": "RSA 4096"}})
    banner = registry_page.chain_banner("example.test", {"view": view, "scanned_at": "2026-12-18T00:00:00Z"})
    assert '<a href="/march-2027">The deadline in plain words</a>' in banner
    script = _read("chain-deadline.js")
    assert '<a href="/march-2027">The deadline in plain words</a>' in script and "opts.guide === false" in script
    assert "guide: false" in _read("march-2027.js"), "the page's own banner must not link to itself"
    assert visits.page_name("/march-2027?d=example.com") == "/march-2027"
    assert visits.page_name("/example9.com") == "/{domain}" and visits.page_name("/9lives") == "(other)"
