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
