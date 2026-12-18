"""The "Web, mail and DNS" panel on the record pages (/r/<domain>), rendered on the server.

The record is complete HTML built from stored data and touches no network (services/registry_page.py),
so this panel shows the newest stored whole-domain check (services/domain_check.py) when there is
one, and an honest "not checked yet" otherwise. static/domain-check.js adds the one control, a
button that runs or re-runs the check, and paints the answer in the same markup; the instrument page
(/<domain>) uses the same script and runs the check on its own, like the grade above it.
"""

from __future__ import annotations

import html
from typing import Any, Dict, List, Optional

STYLE = "/ui/domain-check.css?v=20261218"
SCRIPT = "/ui/domain-check.js?v=20261218"
ROWS = (("web", "Web"), ("mail", "Mail"), ("dns", "DNS"))
LEDE = ("The whole domain, not only its website: the website's connection, what other mail servers get "
        "when they deliver to it, and how its DNS is signed.")


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _row(key: str, label: str, row: Optional[Dict[str, Any]]) -> str:
    if not row:
        return (f'<li class="dc-row" data-row="{key}" data-tone="none"><div class="dc-head"><span class="dc-k">{label}</span>'
                '<span class="dc-label">Not checked yet</span></div></li>')
    link = ""
    if row.get("href"):
        link = f' <a href="{esc(row["href"])}">{esc(row.get("link") or "Show me how")}</a>'
    facts = "".join(f"<dt>{esc(k)}</dt><dd>{esc(v)}</dd>" for k, v in (row.get("facts") or []))
    more = (f'<details class="dc-more"><summary>What Morrow saw</summary><dl class="dc-facts">{facts}</dl></details>'
            if facts else "")
    return (f'<li class="dc-row" data-row="{key}" data-tone="{esc(row.get("tone") or "unknown")}">'
            f'<div class="dc-head"><span class="dc-k">{label}</span><span class="dc-label">{esc(row.get("label") or "")}</span></div>'
            f'<p class="dc-say">{esc(row.get("headline") or "")}</p>'
            f'<p class="dc-do"><span class="dc-do-k">What to do:</span> {esc(row.get("todo") or "")}{link}</p>{more}</li>')


def rows_html(result: Optional[Dict[str, Any]]) -> str:
    rows = (result or {}).get("rows") or {}
    return '<ul class="dc-rows">' + "".join(_row(k, label, rows.get(k)) for k, label in ROWS) + "</ul>"


def stamp(result: Optional[Dict[str, Any]]) -> str:
    if not result:
        return "Not checked yet. Running it reads the domain's DNS and grades its website and mail servers."
    when = str(result.get("checked_at") or "")[:16].replace("T", " ")
    return f"Checked {when} UTC."


def panel(domain: str, stored: Optional[Dict[str, Any]], base: str = "") -> str:
    """The whole panel for a record page."""
    d = esc(domain)
    return ('  <section class="panel dc-panel" id="whole" aria-labelledby="dc-h">'
            '<h2 id="dc-h">Web, mail and DNS</h2>'
            f'<div class="dc" data-morrow-domain="{d}" data-dc-stored="{"1" if stored else "0"}">'
            f'<p class="dc-lede">{esc(LEDE)}</p>'
            f'<div class="dc-body">{rows_html(stored)}</div>'
            '<div class="dc-act"><button type="button" class="i-btn dc-go" hidden>'
            f'{"Re-check" if stored else "Check web, mail and DNS"}</button>'
            f'<span class="dc-fine dc-say" role="status" aria-live="polite">{esc(stamp(stored))}</span></div>'
            f'<noscript><p class="dc-fine">From a terminal: <code>curl {esc(base.rstrip("/"))}/api/public/domain/{d}</code></p></noscript>'
            "</div></section>")


def with_assets(head: str) -> str:
    return head.replace("</head>", f'<link rel="stylesheet" href="{STYLE}">\n<script src="{SCRIPT}" defer></script>\n</head>')


def facts_text(result: Dict[str, Any]) -> List[str]:
    """Plain lines, one per row, for text output and tests."""
    rows = result.get("rows") or {}
    return [f"{label}: {rows.get(k, {}).get('label', '')} -- {rows.get(k, {}).get('headline', '')}" for k, label in ROWS]
