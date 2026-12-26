"""/compare: free post-quantum checkers compared (static/compare.*)."""

import os
import pathlib
import re

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

from fastapi.testclient import TestClient

from routers import instrument

STATIC = pathlib.Path(__file__).parent / "static"
PAGE = (STATIC / "compare.html").read_text(encoding="utf-8")


def test_it_is_public_indexable_and_in_the_sitemap(monkeypatch, tmp_path):
    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "compare.db"))
    import app as application

    monkeypatch.setattr(application, "AUTH_REQUIRED", True)
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    with TestClient(application.app) as client:
        r = client.get("/compare")
        assert r.status_code == 200 and "checkers compared" in r.text
        assert "x-robots-tag" not in r.headers and 'name="robots"' not in r.text
        assert r.headers["content-security-policy"] == instrument.CSP
        assert client.head("/compare").status_code == 200
        assert client.get("/ui/compare.css").status_code == 200
        assert "/compare</loc>" in client.get("/sitemap.xml").text


def test_every_tool_named_has_a_source_and_a_date():
    sources = PAGE[PAGE.index(">Sources</h2>"):]
    for tool in ("Cloudflare", "Corgea", "GetPageSpeed", "Hardenize", "Internet.nl", "ImmuniWeb", "Qualys SSL Labs",
                 "testssl.sh", "SSLyze", "sslscan", "pqcscan", "Encryption Consulting", "UpGuard", "Wiz", "Axiad"):
        assert tool in sources, tool
    assert "26 December 2026" in PAGE and "contact@soqlab.com" in PAGE
    # A draft note, or a note to ourselves, must never reach the public page.
    for leftover in ("Draft", "Before publishing", "not published", "TODO"):
        assert leftover not in PAGE, leftover


def test_it_loads_nothing_from_anywhere_else_and_runs_no_script_of_its_own():
    assert re.findall(r'<script[^>]*src="([^"]+)"', PAGE) == ["/ui/feel.js?v=20261119-one"]
    assert "<script>" not in PAGE and "style=" not in PAGE
    for href in re.findall(r'<link[^>]+href="([^"]+)"', PAGE):
        assert href.startswith("/"), href
    # Outside links are plain links to the sources, all https.
    for href in re.findall(r'<a href="([^"]+)"', PAGE):
        assert href.startswith(("/", "https://", "mailto:contact@soqlab.com")), href


def test_the_tables_can_scroll_sideways_inside_their_own_box():
    assert PAGE.count('class="cp-scroll"') == PAGE.count("<table") == 2
    css = (STATIC / "compare.css").read_text(encoding="utf-8")
    assert "overflow-x: auto" in css
