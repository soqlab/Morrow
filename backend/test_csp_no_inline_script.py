"""No page runs script written into the page, and the policy every page is served with says so.

script-src is 'self' for every path (app.py: _CSP_DEFAULT_VALUE, _csp_for). That only holds while
no page needs more, so this file checks the pages as well as the header: every <script> in every
static page has a src, no element carries an on...= attribute, no link is a javascript: URL, the
scripts build no such markup either, and the two pages put together in Python load a file instead
of writing their script into the response. A new inline script fails here before it fails in a
browser.
"""

import ast
import os
import pathlib
import re
import subprocess
import sys
from html.parser import HTMLParser

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import pytest
from fastapi.testclient import TestClient

BACKEND = pathlib.Path(__file__).resolve().parent
STATIC = BACKEND / "static"
ADMIN = BACKEND / "static_admin"
FRONTEND_CONSOLE = BACKEND.parent / "frontend" / "index.html"

#: Every page file that is served as it is, and the second copy of the console.
PAGES = sorted(STATIC.glob("*.html")) + sorted(ADMIN.glob("*.html")) + [FRONTEND_CONSOLE]
#: Every script a page can load. They write markup too.
SCRIPTS = sorted(STATIC.rglob("*.js")) + sorted(ADMIN.rglob("*.js"))
#: The Python that builds a page: the application, its routers and its services.
PAGE_BUILDERS = [BACKEND / "app.py"] + sorted((BACKEND / "routers").glob("*.py")) + sorted((BACKEND / "services").glob("*.py"))

#: A <script> of one of these types is data: a browser never runs it and the policy never asks.
DATA_BLOCKS = {"application/ld+json", "application/json"}
URL_ATTRIBUTES = {"href", "src", "action", "formaction", "xlink:href", "data", "poster"}


def _rel(path):
    return path.relative_to(BACKEND.parent).as_posix()


class _InlineScript(HTMLParser):
    """Collects what script-src 'self' refuses: a script with no src, a handler attribute, a javascript: URL."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.found = []

    def handle_starttag(self, tag, attrs):
        named = {str(name).lower(): (value or "") for name, value in attrs}
        if tag == "script" and not named.get("src", "").strip() and named.get("type", "").strip().lower() not in DATA_BLOCKS:
            self.found.append("line %d: <script> without src" % self.getpos()[0])
        for name, value in named.items():
            if name.startswith("on"):
                self.found.append("line %d: <%s %s=...>" % (self.getpos()[0], tag, name))
            if name in URL_ATTRIBUTES and re.sub(r"\s+", "", value).lower().startswith("javascript:"):
                self.found.append("line %d: <%s %s=\"javascript:...\">" % (self.getpos()[0], tag, name))

    handle_startendtag = handle_starttag


def inline_script_in(markup):
    """What in this markup needs 'unsafe-inline' in script-src. Empty when nothing does."""
    reader = _InlineScript()
    reader.feed(markup)
    reader.close()
    return reader.found


def script_sources(policy):
    """The sources a browser lets script come from under this policy, or None where it restricts none."""
    directives = {}
    for part in str(policy or "").split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0].lower(), words[1:])
    return directives.get("script-src", directives.get("default-src"))


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "csp.db"))
    monkeypatch.setenv("MORROW_FEATURE_STORE_BACKEND", "sqlite")
    import app as application

    application.limiter.enabled = False
    with TestClient(application.app, raise_server_exceptions=False) as test_client:
        yield test_client


# ── the checker itself ────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("markup", [
    "<script>go()</script>",
    '<script type="module">go()</script>',
    '<script src="">go()</script>',
    '<button onclick="go()">x</button>',
    "<input ONFOCUS='this.select()'>",
    "<img src=x onerror=go()>",
    '<a href="javascript:go()">x</a>',
    '<a href=" JavaScript:go()">x</a>',
    '<form action="javascript:go()"></form>',
    '<svg><a xlink:href="javascript:go()"></a></svg>',
])
def test_the_check_sees_each_kind_of_inline_script(markup):
    assert inline_script_in(markup), markup


@pytest.mark.parametrize("markup", [
    '<script src="/ui/console.js?v=1"></script>',
    '<script src="/ui/oops.js" defer></script>',
    '<script type="application/ld+json">{"@type":"WebSite"}</script>',
    '<a href="/one">one</a><button type="button" data-act="go">x</button><p style="margin:0">on click = "x"</p>',
])
def test_the_check_passes_what_the_policy_allows(markup):
    assert inline_script_in(markup) == []


# ── the pages ─────────────────────────────────────────────────────────────────────────────────────

def test_the_list_of_pages_is_the_served_directories():
    names = {_rel(path) for path in PAGES}
    assert {"backend/static/index.html", "frontend/index.html", "backend/static/instrument.html",
            "backend/static_admin/index.html", "backend/static_admin/traffic.html"} <= names
    assert len(PAGES) >= 36 and len(SCRIPTS) >= 45


@pytest.mark.parametrize("page", PAGES, ids=_rel)
def test_no_page_carries_script_of_its_own(page):
    assert inline_script_in(page.read_text(encoding="utf-8")) == [], _rel(page)


def test_the_console_loads_every_script_from_a_file_on_this_origin():
    for page in (STATIC / "index.html", FRONTEND_CONSOLE):
        text = page.read_text(encoding="utf-8")
        tags = re.findall(r"<script\b[^>]*>", text)
        assert len(tags) == 12, tags   # session.js and code-watch.js are the eleventh and twelfth
        for tag in tags:
            assert re.fullmatch(r'<script src="/ui/[a-z-]+\.js\?v=[0-9a-z-]+"( defer)?>', tag), tag
        assert text.count("<script") == text.count("</script>") == 12
        assert not re.search(r"\son[a-z]+\s*=", text), "an on...= attribute in the page"


#: The names of the handler attributes a page could carry, as markup written inside a script would spell them.
HANDLER_IN_MARKUP = re.compile(
    r"(?<![.\w$])on(?:click|dblclick|change|input|submit|reset|focus|blur|focusin|focusout|load|error|abort|toggle|"
    r"key(?:down|up|press)|mouse(?:over|out|enter|leave|down|up|move)|pointer[a-z]+|touch[a-z]+|drag[a-z]*|drop|"
    r"wheel|scroll|resize|select|contextmenu|copy|cut|paste|invalid|search|animation[a-z]+|transition[a-z]+)"
    r"\s*=\s*\\?[\"'`$]")
SCRIPT_URL_IN_MARKUP = re.compile(r"(?:href|src|action|formaction)\s*=\s*\\?[\"'`]?\s*javascript:", re.I)
HANDLER_SET_AS_TEXT = re.compile(r"setAttribute\(\s*[\"'`]on[a-z]+[\"'`]")
CODE_FROM_TEXT = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|set(?:Timeout|Interval)\(\s*[\"'`]|document\.write(?:ln)?\s*\(")


@pytest.mark.parametrize("script", SCRIPTS, ids=_rel)
def test_no_script_writes_a_handler_or_a_script_into_the_page(script):
    text = script.read_text(encoding="utf-8")
    found = [text[m.start():m.start() + 60] for pattern in (HANDLER_IN_MARKUP, SCRIPT_URL_IN_MARKUP, HANDLER_SET_AS_TEXT)
             for m in pattern.finditer(text)]
    assert found == [], _rel(script)
    # A script element made in a script is a file from this origin, never text.
    for made in re.finditer(r"createElement\(\s*[\"'`]script[\"'`]\s*\)", text):
        after = text[made.end():made.end() + 400]
        assert re.search(r"\.src\s*=", after) and not re.search(r"\.(?:text|textContent|innerHTML|innerText)\s*=", after), _rel(script)
    assert "<script" not in text.lower(), _rel(script)


@pytest.mark.parametrize("name", ["console.js", "console-views.js", "console-boot.js", "gateway.js", "fire-drill.js",
                                  "wall-links.js", "data-control.js", "code-watch.js", "oops.js", "passkey.js",
                                  "soqlab-id.js"])
def test_the_console_scripts_run_no_code_from_text(name):
    # script-src without 'unsafe-eval' refuses these; the console never needed them.
    text = (STATIC / name).read_text(encoding="utf-8")
    assert [text[m.start():m.start() + 60] for m in CODE_FROM_TEXT.finditer(text)] == [], name


def test_a_link_field_selects_its_text_through_a_listener():
    views = (STATIC / "console-views.js").read_text(encoding="utf-8")
    console = (STATIC / "console.js").read_text(encoding="utf-8")
    assert views.count(" data-select>") == 3 and "onfocus" not in views and "this.select()" not in views
    wire = console[console.index("function wire(root) {"):console.index("ACTIONS.retry = retry;")]
    assert '$$("[data-select]", root).forEach(i => { if (!i.__w) { i.__w = 1; i.onfocus = () => i.select(); } });' in wire
    # The dialog wires its content before it moves focus into it, so the first focus selects too.
    overlay = console[console.index("function overlay(html"):console.index("function drawer(")]
    assert overlay.index("wire(host);") < overlay.index("if (!takeFocus())")


# ── pages put together in Python ──────────────────────────────────────────────────────────────────

def _strings(tree):
    """Every string the module holds, apart from its docstrings: (line, text)."""
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                docstrings.add(id(first.value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            yield node.lineno, node.value


SCRIPT_TAG_WITHOUT_A_FILE = re.compile(r"<script\b(?![^>]*\bsrc\s*=)(?![^>]*\btype=\"application/(?:ld\+)?json\")", re.I)


@pytest.mark.parametrize("source", PAGE_BUILDERS, ids=_rel)
def test_no_page_built_in_python_writes_script_into_the_response(source):
    found = []
    for line, text in _strings(ast.parse(source.read_bytes())):
        for pattern in (SCRIPT_TAG_WITHOUT_A_FILE, HANDLER_IN_MARKUP, SCRIPT_URL_IN_MARKUP):
            for m in pattern.finditer(text):
                found.append((line, text[max(0, m.start() - 20):m.start() + 50]))
    assert found == [], _rel(source)


def test_the_vendor_attestation_portal_loads_its_script_and_carries_the_token_as_data(monkeypatch):
    import app as application

    monkeypatch.setattr(application, "_vendor_attestation_portal_payload", lambda token: {
        "invite": {"vendor_name": "Acme <SaaS>", "status": "open", "expires_at": "2027-01-01"}})
    page = application._vendor_attestation_portal_html('tok"><script>alert(1)</script>')
    assert inline_script_in(page) == []
    assert page.count("<script") == 1 and '<script src="/ui/vendor-attestation.js?v=' in page
    assert 'data-token="tok&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"' in page
    script = (STATIC / "vendor-attestation.js").read_text(encoding="utf-8")
    assert "document.getElementById('attestForm').dataset.token" in script
    assert "`/vendor-attestation/${encodeURIComponent(token)}/submit`" in script


@pytest.mark.parametrize("success", [True, False])
def test_the_github_return_page_loads_its_script_and_carries_the_login_as_data(success):
    import app as application

    page = application._gh_callback_page(success=success, message="done", login="octo'});alert(1);//\"><b>")
    assert inline_script_in(page) == []
    assert page.count("<script") == 1 and '<script src="/ui/github-connected.js?v=' in page
    assert f'data-connected="{str(success).lower()}"' in page
    assert 'data-login="octo&#x27;});alert(1);//&quot;&gt;&lt;b&gt;"' in page
    assert '<button type="button" id="ghClose">' in page
    script = (STATIC / "github-connected.js").read_text(encoding="utf-8")
    assert 'box.dataset.connected === "true"' in script and "login:box.dataset.login || ''" in script
    assert 'document.getElementById("ghClose").addEventListener("click"' in script


# ── the policy ────────────────────────────────────────────────────────────────────────────────────

def test_the_built_in_policy_lets_script_come_from_this_origin_only():
    import app as application

    policy = application._CSP_DEFAULT_VALUE
    assert script_sources(policy) == ["'self'"]
    for directive in ("default-src 'self'", "base-uri 'self'", "frame-ancestors 'none'", "form-action 'self'",
                      "object-src 'none'", "img-src 'self' data: https:", "style-src 'self' 'unsafe-inline'"):
        assert directive + ";" in policy, directive
    assert "unsafe-eval" not in policy and policy.count("'unsafe-inline'") == 1
    if not os.getenv("MORROW_CSP_VALUE") and not os.getenv("MORROW_CSP_VALUE_STRICT"):
        assert application._CSP_VALUE == application._CSP_STRICT_VALUE == policy


PATHS = ["/ui/", "/ui/index.html", "/ui/console.js", "/ui/cert-sources.html", "/ui/domains.html", "/", "/security",
         "/privacy", "/terms", "/support", "/enterprise-admin", "/vendor-admin/", "/vendor-admin/traffic.html",
         "/invite", "/signup", "/join", "/legal", "/reset-password", "/vendor-attestation/no-such-invite",
         "/auth/github/callback", "/auth/config", "/healthz", "/status", "/no/such/page", "/plain", "/wall",
         "/org/quantum-readiness-report.html", "/r/example.com", "/example.com"]


@pytest.mark.parametrize("path", PATHS)
def test_every_answer_forbids_inline_script(client, path):
    import app as application

    response = client.get(path, headers={"Accept": "text/html"})
    policy = response.headers.get("content-security-policy", "")
    sources = script_sources(policy)
    assert sources is not None, (path, response.status_code, policy)
    assert "'unsafe-inline'" not in sources and "'unsafe-eval'" not in sources and "*" not in sources, (path, policy)
    assert not application._csp_allows_inline_script(policy), (path, policy)
    if "text/html" in response.headers.get("content-type", "") and response.status_code == 200:
        assert inline_script_in(response.text) == [], path


@pytest.mark.parametrize("path", ["/ui/", "/ui/index.html"])
def test_the_console_is_served_under_the_policy_and_needs_no_more(client, path):
    response = client.get(path, headers={"Accept": "text/html"})
    assert response.status_code == 200
    policy = response.headers["content-security-policy"]
    assert script_sources(policy) == ["'self'"]
    assert "object-src 'none'" in policy and "frame-ancestors 'none'" in policy and "base-uri 'self'" in policy
    assert inline_script_in(response.text) == []
    for name in ("console.js", "console-views.js", "console-boot.js"):
        src = re.search(r'<script src="(/ui/%s\?v=[^"]+)"></script>' % re.escape(name), response.text).group(1)
        served = client.get(src)
        assert served.status_code == 200 and "javascript" in served.headers["content-type"], src
        assert served.content == (STATIC / name).read_bytes()
        assert served.headers["x-content-type-options"] == "nosniff"


def test_no_route_has_a_policy_that_allows_inline_script():
    import app as application
    from routers import instrument, pq_signing

    paths = sorted({getattr(route, "path", "") for route in application.app.routes if getattr(route, "path", "")})
    assert len(paths) > 500
    loose = [path for path in paths if application._csp_allows_inline_script(application._csp_for(path))]
    assert loose == []
    # The answers that bring a policy of their own.
    for policy in (instrument.CSP, instrument.CSP_PLAIN, pq_signing.PAGE_CSP, pq_signing.BADGE_CSP, application._WALL_CSP):
        assert not application._csp_allows_inline_script(policy), policy


@pytest.mark.parametrize("policy,allows", [
    ("default-src 'self'; script-src 'self'", False),
    ("default-src 'self'", False),
    ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'", False),
    ("default-src 'self'; script-src 'self' 'unsafe-inline'", True),
    ("default-src 'self' 'unsafe-inline'", True),
    ("DEFAULT-SRC 'self'; SCRIPT-SRC 'self' 'UNSAFE-INLINE'", True),
    ("frame-ancestors 'none'", True),
    ("", True),
    ("script-src 'self' 'unsafe-inline' 'nonce-abc123'", False),
    ("script-src 'self' 'unsafe-inline' 'sha256-abc123='", False),
])
def test_reading_a_policy_for_inline_script(policy, allows):
    import app as application

    assert application._csp_allows_inline_script(policy) is allows


def test_the_two_settings_still_decide_the_policy_and_the_server_says_when_one_allows_inline_script(monkeypatch):
    import app as application

    own = "default-src 'self'; script-src 'self'; connect-src 'self' https://api.example.test"
    monkeypatch.setattr(application, "_CSP_VALUE", own)
    assert application._csp_for("/ui/") == own and application._csp_for("/security") == own
    assert application._csp_for("/invite") == application._CSP_STRICT_VALUE != own
    assert not [w for w in application._security_warnings() if "MORROW_CSP_VALUE" in w]

    old = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'"
    monkeypatch.setattr(application, "_CSP_VALUE", old)
    assert application._csp_for("/ui/") == old
    assert application._csp_for("/vendor-admin/") == application._CSP_STRICT_VALUE
    warnings = [w for w in application._security_warnings() if "MORROW_CSP_VALUE" in w]
    assert len(warnings) == 1 and warnings[0].startswith("MORROW_CSP_VALUE lets a page run script written into the page")
    monkeypatch.setattr(application, "_CSP_STRICT_VALUE", old)
    assert len([w for w in application._security_warnings() if w.startswith("MORROW_CSP_VALUE")]) == 2


#: The files a deployment copies its settings from. Each one sets MORROW_CSP_VALUE.
TEMPLATES = [".env.prod.example", "backend/.env.production.example", "docker-compose.prod.yml",
             "infra/gcp/cloudrun/terraform.tfvars.example", "infra/gcp/cloudrun/variables.tf"]


@pytest.mark.parametrize("template", TEMPLATES)
def test_no_deployment_template_sets_a_policy_that_allows_inline_script(template):
    import app as application

    lines = [line for line in (BACKEND.parent / template).read_text(encoding="utf-8").splitlines() if "script-src" in line]
    assert len(lines) == 1, template
    policy = re.search(r"default-src[^\"}]*", lines[0]).group(0)
    assert script_sources(policy) == ["'self'"] and "object-src 'none'" in policy, (template, policy)
    assert not application._csp_allows_inline_script(policy)


def test_the_settings_are_read_when_the_server_starts(tmp_path):
    own = "default-src 'self'; script-src 'self'; connect-src 'self' https://api.example.test"
    strict = "default-src 'none'; script-src 'self'; style-src 'self'"
    env = {k: v for k, v in os.environ.items() if k not in ("MORROW_CSP_VALUE", "MORROW_CSP_VALUE_STRICT", "MORROW_CSP_ENABLED")}
    env.update({"MORROW_SCANNER_DB": str(tmp_path / "csp-settings.db"), "MORROW_FEATURE_STORE_BACKEND": "sqlite"})
    code = "import app; print('CSP|' + '|'.join(app._csp_for(p) for p in ('/ui/', '/security', '/invite')))"

    def at_startup(**settings):
        out = subprocess.run([sys.executable, "-c", code], cwd=BACKEND, env={**env, **settings},
                             capture_output=True, text=True, timeout=600)
        assert out.returncode == 0, out.stderr[-2000:]
        return [line for line in out.stdout.splitlines() if line.startswith("CSP|")][-1].split("|")[1:]

    console, page, invite = at_startup()
    assert console == page == invite and script_sources(console) == ["'self'"] and "object-src 'none'" in console
    assert at_startup(MORROW_CSP_VALUE=own, MORROW_CSP_VALUE_STRICT=strict) == [own, own, strict]


@pytest.mark.parametrize("environment, loopback", [("local", True), ("test", True), ("staging", False), ("preview", False)])
def test_loopback_addresses_are_in_the_policy_only_on_a_local_environment(tmp_path, environment, loopback):
    """A hosted server that calls itself staging is not a developer's machine: its pages may talk to
    this origin and not to whatever listens on the visitor's own localhost."""
    env = {k: v for k, v in os.environ.items() if k not in ("MORROW_CSP_VALUE", "MORROW_CSP_VALUE_STRICT", "MORROW_CSP_ENABLED")}
    env.update({"MORROW_SCANNER_DB": str(tmp_path / "csp-loopback.db"), "MORROW_FEATURE_STORE_BACKEND": "sqlite",
                "MORROW_ENVIRONMENT": environment})
    code = "import app; print('CSP|' + '|'.join(app._csp_for(p) for p in ('/ui/', '/security', '/invite')))"
    out = subprocess.run([sys.executable, "-c", code], cwd=BACKEND, env=env, capture_output=True, text=True, timeout=600)
    assert out.returncode == 0, out.stderr[-2000:]
    policies = [line for line in out.stdout.splitlines() if line.startswith("CSP|")][-1].split("|")[1:]
    for policy in policies:
        assert ("http://127.0.0.1:*" in policy) is loopback, (environment, policy)
        assert ("http://localhost:*" in policy) is loopback, (environment, policy)
