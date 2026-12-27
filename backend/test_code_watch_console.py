"""The console's code-watching screens, and the GitHub and remediation forms beside them
(static/code-watch.js, static/console-views.js).

Nine console actions used to send a body their route does not read (no credential, the wrong field
names, a GET to a POST-only route). Each is checked here against the request model the route itself
declares, so a renamed field fails a test instead of a button. Nothing here runs a browser or
reaches a network: the scripts are read as text and the routes are read from the application's own
description of itself (its OpenAPI document, which lists the routes of an included router too).
"""

import pathlib
import re

import pytest

STATIC = pathlib.Path(__file__).resolve().parent / "static"
VIEWS = (STATIC / "console-views.js").read_text(encoding="utf-8").replace("\r\n", "\n")
WATCH = (STATIC / "code-watch.js").read_text(encoding="utf-8").replace("\r\n", "\n")
PAGE = (STATIC / "index.html").read_text(encoding="utf-8")

# The action that builds the body, the route it posts to, the address as the script writes it, and
# the body a filled-in form sends (recorded from the console in a browser).
FORMS = [
    ("ACTIONS.ghSyncGo = ", "/integrations/github/sync", '"/integrations/github/sync"',
     {"credential_id": 4, "org": "acme", "visibility": "all"}),
    ("ACTIONS.ghaSyncGo = ", "/integrations/github-app/sync-installations", "`/integrations/github-app/${b.dataset.p}`",
     {"credential_id": 7}),
    ("ACTIONS.ghaSyncGo = ", "/integrations/github-app/sync-repositories", "`/integrations/github-app/${b.dataset.p}`",
     {"credential_id": 7, "installation_id": 5512047}),
    ("ACTIONS.ghaDiagGo = ", "/integrations/github-app/repo-diagnostics", '"/integrations/github-app/repo-diagnostics"',
     {"credential_id": 7, "repository": "acme/payments-api", "check_live_repo": True}),
    ("const prTarget = ", "/github-pr-review/preview", '"/github-pr-review/preview"',
     {"repo": "acme/payments-api", "pr_number": 418}),
    ("const prTarget = ", "/github-pr-review/review", '"/github-pr-review/review"',
     {"repo": "acme/payments-api", "pr_number": 418}),
    ("ACTIONS.ciStatusGo = ", "/integrations/ci/status-check", '"/integrations/ci/status-check"',
     {"repo": "acme/payments-api", "ref": "9c1e44d", "publish_to_github": True, "github_credential_id": 7}),
    ("ACTIONS.remSuggestGo = ", "/remediations/suggest", '"/remediations/suggest"',
     {"repository": "acme/payments-api", "file_path": "nginx/nginx.conf", "asset_key": "api.acme.example:443",
      "vulnerability": "Key exchange is classical only (X25519)", "github_credential_id": 7, "ref": ""}),
    ("ACTIONS.remValidateGo = ", "/remediations/{remediation_id}/validate", "`/remediations/${encodeURIComponent(b.dataset.id)}/validate`",
     {"github_credential_id": 7, "ref": "main"}),
]


def piece(start, text=VIEWS):
    """One top-level statement of a script: from `start` to the next line that begins a new one."""
    assert text.count("\n" + start) == 1, start
    at = text.index("\n" + start) + 1
    end = re.compile(r"\n(?=ACTIONS\.|VIEWS\.|VIEWS\[|const |let |function |async function |/\*)").search(text, at)
    return text[at:end.start() if end else len(text)]


def described():
    import app

    return app.app.openapi()


def methods(path):
    return {m.upper() for m in described()["paths"].get(path, {})}


def body_fields(path):
    """The fields a POST to `path` reads, and which of them it cannot do without."""
    asked = described()["paths"][path]["post"]["requestBody"]["content"]["application/json"]["schema"]
    model = described()["components"]["schemas"][asked["$ref"].rsplit("/", 1)[1]]
    return model["properties"], set(model.get("required", []))


def fits(value, field):
    """True when a JSON value is of a kind the field's description accepts."""
    if "anyOf" in field:
        return any(fits(value, one) for one in field["anyOf"])
    kind = field.get("type")
    if kind == "integer":
        return type(value) is int and value >= field.get("minimum", value) and value <= field.get("maximum", value)
    if kind == "boolean":
        return type(value) is bool
    if kind == "string":
        return type(value) is str and len(value) <= field.get("maxLength", len(value)) and (
            "enum" not in field or value in field["enum"])
    return kind is None


@pytest.mark.parametrize("start,path,written,body", FORMS, ids=[f[1] + " " + ",".join(f[3]) for f in FORMS])
def test_each_form_sends_what_its_route_reads(start, path, written, body):
    fields, needed = body_fields(path)
    assert set(body) <= set(fields), f"{path} does not read {sorted(set(body) - set(fields))}"
    assert needed <= set(body), f"{path} needs {sorted(needed - set(body))}"
    for name, value in body.items():
        assert fits(value, fields[name]), f"{path} would refuse {name}={value!r}: {fields[name]}"
    # The script names each of those fields where it builds the body, and posts to that address.
    source = piece(start)
    for name in body:
        assert re.search(r"\b%s\b" % re.escape(name), source), f"{start.strip()} no longer names {name}"
    assert VIEWS.count("safe(" + written + ', { method: "POST", body') == 1, written


def test_the_app_sync_buttons_name_routes_that_exist():
    asked = set(re.findall(r'"ghaSync", \{ cls: "[^"]+", data: \{ p: "([a-z-]+)" \} \}', VIEWS))
    assert asked == {"sync-installations", "sync-repositories"}
    for name in asked:
        assert "POST" in methods("/integrations/github-app/" + name)


def test_no_form_asks_for_what_the_server_already_decides():
    # async_mode has a server default; the console does not send one.
    for start in sorted({f[0] for f in FORMS}):
        assert "async_mode" not in piece(start), start


def test_a_form_without_its_credential_sends_nothing():
    # Each form that needs a stored credential stops with a message before it calls the server.
    for start, what in [("ACTIONS.ghSyncGo = ", "credential_id"), ("ACTIONS.ghaSyncGo = ", "body.credential_id"),
                        ("ACTIONS.ghaDiagGo = ", "body.credential_id"), ("ACTIONS.remValidateGo = ", "github_credential_id"),
                        ("ACTIONS.ciStatusGo = ", "body.github_credential_id")]:
        source = piece(start)
        stop = source.index(f"if (!{what}) return notSent(")
        assert stop < source.index("await safe(") or start == "ACTIONS.ciStatusGo = ", start
    assert 'const notSent = (m) => err(m, "Nothing was sent");' in VIEWS
    suggest = piece("ACTIONS.remSuggestGo = ")
    assert suggest.index("if (missing.length) return notSent(") < suggest.index("await safe(")
    publish = piece("ACTIONS.ciStatusGo = ")
    assert publish.index("return notSent(\"Choose the GitHub credential to publish with.\")") < publish.index("await safe(")


def test_opening_a_fix_reads_its_readiness_and_validating_it_is_a_form():
    # /validate is POST only: reading it answered 405 and the drawer showed nothing.
    assert methods("/remediations/{remediation_id}/validate") == {"POST"}
    assert "GET" in methods("/remediations/{remediation_id}/pr-readiness")
    opened = piece("ACTIONS.remOpen = ")
    assert "/pr-readiness`" in opened and "/validate`" not in opened
    acted = piece("ACTIONS.remAct = ")
    assert 'if (op === "validate") return ACTIONS.remValidate(b);' in acted
    assert VIEWS.count("/validate`") == 1


def test_code_watching_is_a_script_of_its_own_and_two_views_lead_to_it():
    body = PAGE[PAGE.index("<body"):]
    names = re.findall(r'<script src="/ui/([^"?]+)\?v=[^"]+"></script>', body)
    assert names.index("data-control.js") < names.index("code-watch.js") < names.index("console-boot.js")
    assert len(re.findall(r'<link rel="stylesheet" href="/ui/code-watch\.css\?v=[0-9a-z-]+">', PAGE)) == 1
    # Registered where the command palette and the address bar look; the sidebar is left as it was.
    assert "if (!META[VIEW.id]) { META[VIEW.id] = VIEW; FLAT.push(VIEW); }" in WATCH and "NAV" not in WATCH
    assert 'VIEWS["code-watch"] = ' in WATCH or "VIEWS[VIEW.id] = " in WATCH
    assert VIEWS.count('<div id="codeWatchEntry"></div>') == 2
    assert 'if (window.codeWatchEntry) codeWatchEntry($("#codeWatchEntry"), "integrations");' in VIEWS
    assert 'if (window.codeWatchEntry) codeWatchEntry($("#codeWatchEntry"), "remediation");' in VIEWS


def test_code_watching_calls_the_server_only_through_the_console():
    # It inherits the console's sign-in handling by never doing its own.
    for own in ("S.token", "LS.", "LS[", "headers(", "refreshAccess", "fetch(", "XMLHttpRequest", "localStorage", "sessionStorage"):
        assert own not in WATCH, own
    called = re.findall(r'safe\(["`](/[^"`?$]*)', WATCH)
    assert called and {c.rstrip("/") for c in called} <= {
        "/code-watch", "/code-watch/runs", "/code-watch/settings", "/code-watch/sources", "/code-watch/repos",
        "/code-hosts", "/code-hosts/change-requests", "/vault/credentials"}


@pytest.mark.parametrize("method,path,written", [
    ("GET", "/code-watch", 'safe("/code-watch")'),
    ("PUT", "/code-watch/settings", 'safe("/code-watch/settings", { method: "PUT", body'),
    ("POST", "/code-watch/sources", 'safe(kind === "source" ? "/code-watch/sources" : "/code-watch/repos", { method: "POST", body'),
    ("POST", "/code-watch/repos", 'safe(kind === "source" ? "/code-watch/sources" : "/code-watch/repos", { method: "POST", body'),
    ("POST", "/code-watch/sources/{source_id}/rotate-secret", 'safe(`/code-watch/sources/${encodeURIComponent(id)}/rotate-secret`, { method: "POST"'),
    ("DELETE", "/code-watch/sources/{source_id}", 'safe(`/code-watch/sources/${encodeURIComponent(id)}`, { method: "DELETE" }'),
    ("PATCH", "/code-watch/repos/{repo_id}", 'safe(`/code-watch/repos/${encodeURIComponent(el.dataset.id)}`, { method: "PATCH", body'),
    ("DELETE", "/code-watch/repos/{repo_id}", 'safe(`/code-watch/repos/${encodeURIComponent(id)}`, { method: "DELETE" }'),
    ("GET", "/code-watch/runs", 'safe("/code-watch/runs?limit=100")'),
    ("GET", "/code-watch/runs/{run_id}", 'safe(`/code-watch/runs/${encodeURIComponent(button.dataset.id)}`)'),
    ("GET", "/code-hosts/change-requests", 'safe("/code-hosts/change-requests?limit=200")'),
    ("GET", "/code-hosts", 'safe("/code-hosts")'),
    ("GET", "/vault/credentials", 'safe("/vault/credentials")'),
])
def test_every_address_the_screens_call_is_a_route_with_that_method(method, path, written):
    assert written in WATCH, written
    assert method in methods(path), f"{method} {path}"


def test_the_screen_says_what_morrow_does_by_itself_and_what_it_never_does():
    for line in ("It never merges.", "It never rewrites application code.", "It never runs what is in a pull request.",
                 "It never sends your code to a language model.", "It never tries again in a loop."):
        assert line in WATCH, line
    # The secret is on screen once, and the screen says so.
    assert "is not shown again" in WATCH


def test_the_switches_are_switches_and_the_motion_can_be_turned_off():
    assert 'role="switch" aria-checked="${on ? "true" : "false"}"' in WATCH
    css = (STATIC / "code-watch.css").read_text(encoding="utf-8")
    assert ".cw-switch:focus-visible{" in css
    assert "@media (prefers-reduced-motion:reduce){" in css.replace(": ", ":")
