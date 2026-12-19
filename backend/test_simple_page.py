"""/simple: the proposed simpler front page, served next to the current one (static/simple.*)."""

import os
import pathlib

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

from fastapi.testclient import TestClient

from routers import instrument

STATIC = pathlib.Path(__file__).parent / "static"


def test_it_is_public_unindexed_and_leaves_the_front_page_alone(monkeypatch, tmp_path):
    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "simple.db"))
    import app as application

    monkeypatch.setattr(application, "AUTH_REQUIRED", True)
    monkeypatch.setattr(application, "AUTH_MODE", "jwt")
    with TestClient(application.app) as client:
        r = client.get("/simple")
        assert r.status_code == 200 and "safe from quantum computers?" in r.text
        assert r.headers["x-robots-tag"] == "noindex"
        assert r.headers["content-security-policy"] == instrument.CSP
        for name in ("simple.css", "simple.js"):
            assert client.get(f"/ui/{name}").status_code == 200
        home = client.get("/", headers={"Accept": "text/html"}).text
        assert "/ui/instrument.js" in home and "simple" not in home
        assert "/simple" not in client.get("/sitemap.xml").text


def test_one_box_one_button_and_no_markup_from_answers():
    html = (STATIC / "simple.html").read_text(encoding="utf-8")
    js = (STATIC / "simple.js").read_text(encoding="utf-8")
    assert html.count("<input") == 1 and html.count('type="submit"') == 1
    assert "<style" not in html and 'style="' not in html
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js
