"""The console writes table rows and dates as HTML: nothing a stored row carries may reach the markup raw.

Three guards, each on its own side: the shared table helper takes no markup from a row, the date helpers
escape a value they cannot read as a date, and a stored scan keeps only plain result fields.
"""

import os
import pathlib
import re

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import pytest

BACKEND = pathlib.Path(__file__).resolve().parent
CONSOLES = [BACKEND / "static" / "index.html", BACKEND.parent / "frontend" / "index.html"]


def _helper(text, name):
    """The source of ``const NAME = (v) => { ... };`` up to its closing line."""
    found = re.search(r"^const %s = \(v\) => \{\r?\n(.*?)^\};" % name, text, re.S | re.M)
    assert found, f"{name} is no longer where this test expects it"
    return found.group(1)


@pytest.mark.parametrize("path", CONSOLES, ids=["served", "source"])
def test_a_table_row_cannot_bring_its_own_markup(path):
    text = path.read_text(encoding="utf-8")
    assert "__attrs" not in text
    # No table row opens with anything taken from the row itself.
    assert not re.search(r"<tr \$\{\s*r\.", text)


@pytest.mark.parametrize("path", CONSOLES, ids=["served", "source"])
@pytest.mark.parametrize("name", ["DATE", "DAY", "AGO"])
def test_a_value_that_is_not_a_date_is_escaped(path, name):
    body = _helper(path.read_text(encoding="utf-8"), name)
    raw = [line.strip() for line in body.splitlines() if "String(v)" in line and "H(String(v)" not in line]
    assert raw == [], f"{name} hands back the raw value: {raw}"
    assert "H(String(v)" in body


def test_the_two_copies_of_the_console_are_the_same():
    assert CONSOLES[0].read_bytes() == CONSOLES[1].read_bytes()


def test_a_stored_scan_keeps_only_plain_result_fields():
    import app

    rows = app._normalize_synthetic_scan_results([
        {"host": "one.example", "port": 8443, "tls_version": "TLSv1.3", "findings": [],
         "__attrs": "x", "_private": 1, 7: "not a name"},
    ])
    assert rows == [{"host": "one.example", "port": 8443, "tls_version": "TLSv1.3", "findings": [], "risk_level": "none"}]


# ── Numbers, labels, colours and link targets taken from data ─────────────────────────────────

SCRIPTS = {name: BACKEND / "static" / name
           for name in ("gateway.js", "data-control.js", "wall-links.js", "crypto-switch.js")}
#: The page that loads each script, when it is not the console itself.
LOADED_BY = {"crypto-switch.js": [BACKEND / "static" / "crypto-switch.html"]}

#: Places where a field from an API answer was written into the page as it came. Each is now a
#: number (NUM), escaped text (H), a plain hex colour (HEXCOLOR) or an http(s) address (SAFEURL).
RAW_IN_CONSOLE = [
    "${rec.recovery_codes.remaining}", "${rec.recovery_codes.total}",
    "${p.done}/${p.total}",
    "${d.progress?.done ?? 0}/${d.progress?.total ?? 0}",
    "${x.count}</b>",
    'ma_${dm.id}"',
    "tone: v.tier_color",
    'kpi("Maturity level", latest?.level',
    'href="${H(r.pr_url)}"', 'href="${H(t.ticket_url)}"', 'href="${H(r.data.pr_url)}"',
    "window.open(r.data.pr.html_url",
]

RAW_IN_SCRIPTS = {
    "gateway.js": ["${row.version}", "${policy.version}", "<td>${check.http_status", "<td>${check.latency_ms",
                   'value="${policy.retention_hours}"', 'value="${policy.max_body_bytes}"'],
    "data-control.js": ['(over.selectable || []).map(v=>`<option value="${v}"', 'value="${p.receipt_retention_days}"'],
    "wall-links.js": ['value="${n}"'],
    "crypto-switch.js": ['href="${esc(i.pr_url)}"', 'href="${esc(ro.pr_url)}"', 'href="${esc(ro.rollback_pr_url)}"'],
}

#: What may stand in an href that is built from a value. Anything else is a link target taken from
#: data, and has to go through SAFEURL.
HREF_FROM_THE_PAGE_ITSELF = re.compile(
    r"H\(S\.base[)+ ]"          # this server's own address
    r"|H\(SAFEURL\("            # checked: http(s) or nothing
    r"|H\(c\.login_url\)"       # the sign-in address from the server's own configuration
    r"|H\(S\.demo\.source\)"    # the project's own source link
    r"|src\}|base\}/verify/")   # built a line above from the two before


@pytest.mark.parametrize("path", CONSOLES, ids=["served", "source"])
def test_a_field_from_an_answer_is_never_written_into_the_page_as_it_came(path):
    text = path.read_text(encoding="utf-8")
    assert [raw for raw in RAW_IN_CONSOLE if raw in text] == []
    # A tile's value is markup: a label made from data is escaped before it gets there.
    assert re.findall(r'kpi\("[^"]+", TITLE\([^\n]{0,60}', text) == []
    assert len(re.findall(r'kpi\("[^"]+", H\(TITLE\(', text)) >= 4


@pytest.mark.parametrize("path", CONSOLES, ids=["served", "source"])
def test_a_link_or_a_colour_taken_from_data_is_checked_first(path):
    text = path.read_text(encoding="utf-8")
    # Only an http(s) address is ever put in href or opened; only a plain hex colour is a colour.
    assert 'const SAFEURL = (u) => /^https?:\\/\\//i.test(String(u ?? "").trim()) ? String(u).trim() : "";' in text
    assert 'const HEXCOLOR = (c) => /^#[0-9a-f]{3,8}$/i.test(String(c ?? "")) ? String(c) : "";' in text
    unchecked = [found for found in re.findall(r'href="\$\{([^"]*)"', text)
                 if not HREF_FROM_THE_PAGE_ITSELF.match(found)]
    assert unchecked == [], "a link target from data that does not go through SAFEURL"
    for field in ("pr_url", "ticket_url", "html_url", "source_url", "website"):
        assert not re.search(r"window\.open\((?!SAFEURL\()[A-Za-z_.?]*%s" % field, text), field
    assert text.count("SAFEURL(") >= 15 and "tone: HEXCOLOR(v.tier_color) || undefined" in text


@pytest.mark.parametrize("name", sorted(SCRIPTS))
def test_the_console_scripts_escape_the_same_way_and_the_page_asks_for_the_new_copies(name):
    text = SCRIPTS[name].read_text(encoding="utf-8")
    assert [raw for raw in RAW_IN_SCRIPTS[name] if raw in text] == []
    # A browser that holds the old script keeps running it until the address changes.
    for console in LOADED_BY.get(name, CONSOLES):
        page = console.read_text(encoding="utf-8")
        versions = re.findall(r'src="/ui/%s\?v=([^"]+)"' % re.escape(name), page)
        assert len(versions) == 1 and versions[0] >= "20261226", (console.name, versions)
