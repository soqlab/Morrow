"""The console's JavaScript is in files next to the page, not inside it.

backend/static/index.html loads console.js, console-views.js and console-boot.js with <script src>,
in the places and the order the three inline blocks stood in. Tests that read the console's
JavaScript call console_text(): the page with those three files where their tags stand, so an
assertion written against the page still reads what the browser runs.
"""

import hashlib
import pathlib
import re

import pytest

BACKEND = pathlib.Path(__file__).resolve().parent
STATIC = BACKEND / "static"
SERVED = STATIC / "index.html"
SOURCE = BACKEND.parent / "frontend" / "index.html"

#: The console's own script files, in the order the page runs them.
CONSOLE_SCRIPTS = ("console.js", "console-views.js", "console-boot.js")

#: The version the page asks for each script under, and the SHA-256 of the script that version
#: names (with LF line endings). A browser, and a cache in front of the server, keep a script until
#: its address changes; the page is fetched again sooner. While the code was inside the page the two
#: could not disagree. Now a script that changes under the same ?v= runs, in its old form, against
#: the new page. So: change a script, give it a new version in both copies of the page, record both here.
VERSIONS = {
    "console.js": ("20261227-gate", "c1d33103a795b4c769961eb940a935193196e84494b7b39268c9a8283e0d8358"),
    "console-views.js": ("20261227-watch", "3e275bca0a1301659bc52a7ec5bc8449f144406c06a590268bf3100fb19f4b59"),
    "console-boot.js": ("20261227-csp", "6eb4d9f5776e8f8285e1b2a4baa08dd607258efb14a13e50318ee5fea7bf59d8"),
}


def _tag(name):
    return re.compile(r'<script src="/ui/%s\?v=([^"]+)"></script>' % re.escape(name))


def console_text(page=SERVED):
    """The console as the browser puts it together: the page, each of its own scripts in its tag's place."""
    text = pathlib.Path(page).read_text(encoding="utf-8")
    for name in CONSOLE_SCRIPTS:
        assert len(_tag(name).findall(text)) == 1, f"{pathlib.Path(page).name} loads {name} {len(_tag(name).findall(text))} times"
        body = (STATIC / name).read_text(encoding="utf-8")
        text = _tag(name).sub(lambda _found, body=body: "<script>\n" + body + "</script>", text)
    return text


def test_the_two_copies_of_the_console_are_the_same():
    assert SERVED.read_bytes() == SOURCE.read_bytes()


def test_the_page_runs_its_scripts_in_the_order_the_inline_blocks_stood_in():
    page = SERVED.read_text(encoding="utf-8")
    body = page[page.index("<body"):]
    loaded = re.findall(r'<script src="/ui/([^"?]+)\?v=[^"]+"([^>]*)></script>', body)
    assert [name for name, _ in loaded] == ["console.js", "console-views.js", "gateway.js", "fire-drill.js",
                                            "wall-links.js", "data-control.js", "code-watch.js", "console-boot.js"]
    # None of them is deferred or async: each runs where it stands, as the inline blocks did, and
    # console-boot.js, the last, is what starts the console once the document is parsed.
    assert [attrs for _, attrs in loaded] == [""] * 8
    assert (STATIC / "console-boot.js").read_text(encoding="utf-8").strip() == 'document.addEventListener("DOMContentLoaded", boot);'


@pytest.mark.parametrize("name", CONSOLE_SCRIPTS)
def test_each_script_is_a_file_the_page_asks_for_by_version(name):
    text = (STATIC / name).read_text(encoding="utf-8")
    assert text.strip() and "</script" not in text
    # A browser keeps a script it already holds until its address changes: the page names a version.
    for page in (SERVED, SOURCE):
        versions = _tag(name).findall(page.read_text(encoding="utf-8"))
        assert len(versions) == 1 and re.fullmatch(r"\d{8}-[a-z0-9-]+", versions[0]), (page.name, versions)


@pytest.mark.parametrize("name", CONSOLE_SCRIPTS)
def test_a_script_that_changed_is_asked_for_under_a_new_version(name):
    version, digest = VERSIONS[name]
    asked = _tag(name).findall(SERVED.read_text(encoding="utf-8"))
    assert asked == [version], f"index.html asks for {name} under {asked}: record that version and the script's SHA-256 in VERSIONS"
    now = hashlib.sha256((STATIC / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert now == digest, (
        f"{name} changed. Give it a new ?v= in backend/static/index.html and frontend/index.html, "
        f"then record that version and this SHA-256 in VERSIONS: {now}")


def test_the_two_large_scripts_are_strict_on_their_own():
    # "use strict" covers one script, not the next: each of the two keeps its own first line.
    for name in ("console.js", "console-views.js"):
        assert (STATIC / name).read_text(encoding="utf-8").startswith('"use strict";\n'), name


def test_console_text_reads_the_scripts_in_place():
    text = console_text()
    first, views, boot = (text.index(mark) for mark in ("function wire(root)", "VIEWS.overview = async", "DOMContentLoaded\", boot"))
    assert text.index("<body") < first < views < boot < text.index("</body>")
    assert console_text(SOURCE) == text


def test_signing_in_at_the_gate_on_a_link_to_a_view_opens_that_view():
    """The gate is shown before any view is drawn, so there is no route to return to: the view comes
    from the address, and only an address without one falls back to the overview (inside go)."""
    text = (STATIC / "console.js").read_text(encoding="utf-8")
    assert "const retry = () => go(S.route || location.hash.slice(1), { push: false });" in text
    assert 'if (!id) id = "overview";' in text
