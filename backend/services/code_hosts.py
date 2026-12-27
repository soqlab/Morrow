"""Code-host connections: open a pull request (or merge request) wherever an organization keeps its code.

An organization connects the hosts it uses with an access token it creates itself, so nothing has
to be registered by the operator first and every host works the same way:

  github        GitHub.com or GitHub Enterprise Server       pull request
  gitlab        GitLab.com or self-managed GitLab            merge request
  bitbucket     Bitbucket Cloud                              pull request
  azure_devops  Azure DevOps (Azure Repos)                   pull request
  gitea         Gitea, Forgejo, Codeberg                     pull request

open_change_request() is the one call the rest of the platform makes: given a connection, a
repository, the files to write and a title, it creates a branch from the base, commits the files to
it and opens the request, returning its URL. Every provider does the same three steps through its
own API.

Tokens are encrypted with the platform vault key (vault_crypto) and never returned by any route. A
self-hosted base URL must be HTTPS on a public address, so a connection cannot be used to reach
the platform's own network. Each connection belongs to one organization (org_id) and is only
read through that organization.

Every request opened here is written down (code_change_requests): who or what asked for it, where
it went, and whether it is still open. list_change_requests() is that list. A request Morrow opens
by itself (services/code_autofix.py) is reserved in the same table first, one per finding, so the
same finding seen twice never opens two. Nothing in this module merges a request, and there is no
call here that could.
"""

from __future__ import annotations

import base64
import contextvars
import json
import re
import secrets
import threading
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from db_feature_store import INTEGRITY_ERRORS, atomic, feature_conn

TIMEOUT_S = 20
MAX_FILES = 50
MAX_FILE_BYTES = 512 * 1024

SCHEMA = """
    CREATE TABLE IF NOT EXISTS org_code_connections (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        base_url TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        account TEXT NOT NULL DEFAULT '',
        token_enc TEXT NOT NULL,
        is_default INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        last_used_at TEXT
    )
"""

# The requests opened through this module, and the automatic ones that were tried. open_key is the
# finding while its request is open (so a second one for the same finding cannot be reserved) and
# the row's own id otherwise; attempt_key is "what was asked to open it" for an automatic request
# (one automatic try per remediation, ever) and the row's own id otherwise.
SCHEMA_REQUESTS = """
    CREATE TABLE IF NOT EXISTS code_change_requests (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        provider TEXT NOT NULL DEFAULT '',
        connection_id TEXT NOT NULL DEFAULT '',
        repository TEXT NOT NULL DEFAULT '',
        base_branch TEXT NOT NULL DEFAULT '',
        branch TEXT NOT NULL DEFAULT '',
        url TEXT NOT NULL DEFAULT '',
        number TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT '',
        source_id TEXT NOT NULL DEFAULT '',
        finding_key TEXT NOT NULL DEFAULT '',
        open_key TEXT NOT NULL,
        attempt_key TEXT NOT NULL,
        automatic INTEGER NOT NULL DEFAULT 0,
        actor TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (org_id, open_key),
        UNIQUE (org_id, attempt_key)
    )
"""

#: The branch of a request Morrow opened by itself starts with this, so it can be told apart (and
#: filtered, or protected) on the host.
AUTOMATIC_BRANCH_PREFIX = "morrow-auto"

# What the console shows when someone picks a host: where to make the token and what it needs.
PROVIDERS: Dict[str, Dict[str, Any]] = {
    "github": {
        "name": "GitHub",
        "request_name": "pull request",
        "default_base_url": "https://github.com",
        "self_hosted": True,
        "repo_format": "owner/repository",
        "token_url": "https://github.com/settings/personal-access-tokens/new",
        "token_steps": [
            "Open the link and create a fine-grained personal access token.",
            "Under Repository access, choose the repositories Morrow may open pull requests on.",
            "Under Permissions, set Contents and Pull requests to Read and write.",
            "Create the token and paste it here.",
        ],
    },
    "gitlab": {
        "name": "GitLab",
        "request_name": "merge request",
        "default_base_url": "https://gitlab.com",
        "self_hosted": True,
        "repo_format": "group/project",
        "token_url": "{base}/-/user_settings/personal_access_tokens?name=Morrow&scopes=api",
        "token_steps": [
            "Open the link (it pre-fills the name and the api scope).",
            "Set an expiry date and create the token.",
            "Paste it here. A project or group access token with the api scope and Developer role works too.",
        ],
    },
    "bitbucket": {
        "name": "Bitbucket",
        "request_name": "pull request",
        "default_base_url": "https://bitbucket.org",
        "self_hosted": False,
        "repo_format": "workspace/repository",
        "token_url": "https://support.atlassian.com/bitbucket-cloud/docs/create-a-repository-access-token/",
        "token_steps": [
            "In the repository, open Repository settings > Access tokens > Create access token.",
            "Give it the Repositories: Write and Pull requests: Write scopes.",
            "Paste the token here. (An Atlassian API token works too: paste it as email:token.)",
        ],
    },
    "azure_devops": {
        "name": "Azure DevOps",
        "request_name": "pull request",
        "default_base_url": "",
        "self_hosted": False,
        "base_url_hint": "https://dev.azure.com/your-organization",
        "repo_format": "project/repository",
        "token_url": "{base}/_usersSettings/tokens",
        "token_steps": [
            "Enter your organization URL above, then open the link.",
            "Create a new token with the Code: Read & write scope.",
            "Paste it here.",
        ],
    },
    "gitea": {
        "name": "Gitea / Forgejo",
        "request_name": "pull request",
        "default_base_url": "https://codeberg.org",
        "self_hosted": True,
        "repo_format": "owner/repository",
        "token_url": "{base}/user/settings/applications",
        "token_steps": [
            "Open the link and generate a new token.",
            "Give it read and write access to repository, and read access to user.",
            "Paste it here.",
        ],
    },
}

_ready = False
_ready_lock = threading.Lock()


class CodeHostError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _init() -> None:
    global _ready
    from db_feature_store import _sqlite_path, dialect

    # Ready for this database, not for the process: the path changes between test databases.
    marker = f"{dialect()}:{_sqlite_path() if dialect() == 'sqlite' else ''}"
    if _ready == marker:
        return
    with _ready_lock:
        if _ready == marker:
            return
        with feature_conn() as conn:
            conn.execute(SCHEMA)
            conn.execute(SCHEMA_REQUESTS)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_code_change_requests_org ON code_change_requests(org_id, created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_code_change_requests_url ON code_change_requests(url)")
            conn.commit()
        _ready = marker


def init_tables() -> None:
    """Create this module's tables now (db_postgres.apply_deferred_schemas, registered in app.py),
    so a fresh Postgres deployment has them before the RLS plan is applied, not on first use."""
    # Always run the (idempotent) DDL: the ready flag is per process, not per database, so after
    # another database was initialised it would skip the one being prepared now.
    global _ready
    _ready = False
    _init()


# ── Input checks ────────────────────────────────────────────────────────────────────────────────

def provider_info(provider: str) -> Dict[str, Any]:
    info = PROVIDERS.get(str(provider or "").strip().lower())
    if not info:
        raise CodeHostError(400, f"Choose one of: {', '.join(p['name'] for p in PROVIDERS.values())}.")
    return info


def normalize_base_url(provider: str, value: Any) -> str:
    info = provider_info(provider)
    text = str(value or "").strip().rstrip("/") or info["default_base_url"]
    if not text:
        raise CodeHostError(400, f"Enter your {info['name']} URL, like {info.get('base_url_hint', 'https://...')}.")
    if "://" not in text:
        text = "https://" + text
    parts = urllib.parse.urlsplit(text)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise CodeHostError(400, "Use the https:// address of your server, without a query or credentials.")
    if parts.port not in (None, 443) and not private_servers_allowed():
        raise CodeHostError(400, "Only HTTPS on the standard port is supported.")
    path = parts.path.rstrip("/")
    if provider == "azure_devops":
        if parts.hostname not in ("dev.azure.com",) and not parts.hostname.endswith(".visualstudio.com"):
            raise CodeHostError(400, "Use your Azure DevOps organization URL, like https://dev.azure.com/your-organization.")
        if parts.hostname == "dev.azure.com" and not re.fullmatch(r"/[A-Za-z0-9][A-Za-z0-9._-]{0,99}", path or ""):
            raise CodeHostError(400, "Include your organization: https://dev.azure.com/your-organization.")
    elif path and provider != "gitlab" and provider != "gitea":
        raise CodeHostError(400, "Enter the server address only, without a path.")
    host = parts.hostname.lower()
    if host != urllib.parse.urlsplit(info["default_base_url"] or "https://x").hostname:
        _require_public_host(host)
    port = f":{parts.port}" if parts.port not in (None, 443) else ""
    return f"https://{host}{port}{path}"


_KNOWN_SAAS = {"github.com", "api.github.com", "gitlab.com", "bitbucket.org", "api.bitbucket.org",
               "dev.azure.com", "codeberg.org"}


def private_servers_allowed() -> bool:
    """MORROW_CODE_HOSTS_ALLOW_PRIVATE=1: a Morrow installed inside a company network may connect to
    the company's own GitLab, Gitea or GitHub Enterprise on internal addresses and non-standard
    ports. Off by default, and must stay off on a shared hosted instance, where it would let any
    customer point Morrow at the hosting network. MORROW_ALLOW_PRIVATE_DESTINATIONS=1, the one
    switch for every such destination, means the same here."""
    from services import alert_routing

    return alert_routing.private_destinations_allowed(PRIVATE_SERVERS_ENV)


PRIVATE_SERVERS_ENV = "MORROW_CODE_HOSTS_ALLOW_PRIVATE"
#: A redirect is followed only to the same host, only for a GET, and at most this many times.
MAX_SAME_HOST_REDIRECTS = 3
MAX_RESPONSE_BYTES = 16 * 1024 * 1024


def _require_public_host(host: str) -> None:
    """A self-hosted server must resolve only to public addresses (no reaching internal networks)."""
    if host in _KNOWN_SAAS or host.endswith(".visualstudio.com") or private_servers_allowed():
        return
    from services import gateway_network

    try:
        gateway_network.public_ips(gateway_network.hostname(host))
    except gateway_network.CheckError as exc:
        raise CodeHostError(400, f"{host}: {exc}. The server must be reachable on the public internet.") from None


def normalize_repo(provider: str, value: Any) -> str:
    text = str(value or "").strip().strip("/")
    text = re.sub(r"\.git$", "", text)
    text = re.sub(r"^https?://[^/]+/", "", text)                 # a pasted repository URL
    if provider == "azure_devops":
        text = text.replace("/_git/", "/")
    text = re.sub(r"/-/.*$", "", text)                           # GitLab UI suffixes
    parts = [p for p in text.split("/") if p]
    pattern = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,99}$")
    if len(parts) < 2 or (provider != "gitlab" and len(parts) != 2) or not all(pattern.match(p) for p in parts):
        raise CodeHostError(400, f"Enter the repository as {provider_info(provider)['repo_format']}.")
    return "/".join(parts)


def _safe_path(path: Any) -> str:
    text = str(path or "").strip().lstrip("/")
    if not text or ".." in text.split("/") or "\\" in text or len(text) > 400 or text.startswith(".git/"):
        raise CodeHostError(400, f"Invalid file path: {str(path)[:80]}")
    return text


def _branch_name(title: str, automatic: bool = False) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(title or "update").lower()).strip("-")[:40] or "update"
    return f"{AUTOMATIC_BRANCH_PREFIX if automatic else 'morrow'}/{slug}-{secrets.token_hex(3)}"


# ── HTTP ────────────────────────────────────────────────────────────────────────────────────────

def _http(method: str, url: str, headers: Dict[str, str], body: Any = None, form: Optional[Dict[str, str]] = None,
          allow: Tuple[int, ...] = (), raw: bool = False) -> Tuple[int, Any]:
    data = None
    headers = {"Accept": "application/json", "User-Agent": "Morrow", **headers}
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    want_text = raw
    hops = 0
    while True:
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with _open(req) as resp:
                body_bytes = resp.read(MAX_RESPONSE_BYTES)
                status = resp.status
        except urllib.error.HTTPError as exc:
            status = exc.code
            if 300 <= status < 400:
                # The token travels with the request, so it only ever goes where it was meant to: a
                # redirect is followed to the same host (a renamed repository, a branch that
                # resolves to a commit) and nowhere else, and each hop is checked like the first.
                target = _same_host_redirect(url, exc.headers.get("Location") if exc.headers else "")
                exc.close()
                if method == "GET" and target and hops < MAX_SAME_HOST_REDIRECTS:
                    url, hops = target, hops + 1
                    continue
                raise CodeHostError(502, "The code host redirected the request to another address; "
                                         "a redirect off the host is not followed.") from None
            body_bytes = exc.read(MAX_RESPONSE_BYTES) or b""
        except (urllib.error.URLError, OSError) as exc:
            refused = getattr(exc, "kind", "") and str(getattr(exc, "reason", "") or "")
            if refused:
                raise CodeHostError(400, f"The code host address was refused: {refused}.") from None
            raise CodeHostError(502, f"Could not reach the code host ({exc.__class__.__name__}).") from None
        break
    if want_text and status < 400:
        return status, body_bytes.decode("utf-8", "replace")
    try:
        payload = json.loads(body_bytes) if body_bytes else {}
    except ValueError:
        payload = {"raw": body_bytes[:300].decode("utf-8", "replace")}
    if status >= 400 and status not in allow:
        raise _http_error(status, payload)
    return status, payload


def _open(req: urllib.request.Request):
    """The one place this module connects. Through the shared destination guard
    (services/alert_routing.open_url): the host is resolved once, must resolve only to public
    addresses, is connected to at that address, and no redirect is followed here. With private
    servers allowed (see private_servers_allowed) it connects by name, still without redirects."""
    from services import alert_routing

    return alert_routing.open_url(req, timeout=TIMEOUT_S, older_switches=(PRIVATE_SERVERS_ENV,))


def _same_host_redirect(url: str, location: Any) -> str:
    """The redirect target when it stays on the same https host and port, else ""."""
    try:
        target = urllib.parse.urljoin(url, str(location or "").strip())
        here, there = urllib.parse.urlsplit(url), urllib.parse.urlsplit(target)
        same = (there.scheme == here.scheme and (there.hostname or "").lower() == (here.hostname or "").lower()
                and (there.port or 443) == (here.port or 443) and not there.username and not there.password)
    except ValueError:
        return ""
    return target if location and same else ""


def _http_error(status: int, payload: Any) -> CodeHostError:
    message = ""
    if isinstance(payload, dict):
        message = str(payload.get("message") or payload.get("error_description") or payload.get("error") or "")
        if isinstance(payload.get("error"), dict):
            message = str(payload["error"].get("message") or "")
    message = re.sub(r"\s+", " ", message)[:240]
    if status in (401, 403):
        return CodeHostError(400, "The code host refused the token. Check it hasn't expired and has the "
                                  "permissions listed for this host." + (f" ({message})" if message else ""))
    if status == 404:
        return CodeHostError(400, "Repository or branch not found, or the token can't see it." + (f" ({message})" if message else ""))
    return CodeHostError(502, f"The code host answered {status}." + (f" {message}" if message else ""))


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _q(value: str) -> str:
    return urllib.parse.quote(value, safe="")


# ── Providers ───────────────────────────────────────────────────────────────────────────────────
# Each provider: identity(conn) -> account name, and open(conn, repo, base, branch, files, title, body)
# -> {"url", "number", "branch", "base"}. conn carries base_url and token.

def _gh_api(conn: Dict[str, str]) -> str:
    return "https://api.github.com" if conn["base_url"] == "https://github.com" else conn["base_url"] + "/api/v3"


def _gh_headers(conn):
    return {"Authorization": f"Bearer {conn['token']}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}


def _github_identity(conn):
    return str(_http("GET", _gh_api(conn) + "/user", _gh_headers(conn))[1].get("login") or "")


def _github_open(conn, repo, base, branch, files, title, body):
    api, h = _gh_api(conn), _gh_headers(conn)
    r = f"{api}/repos/{repo}"
    base = base or _http("GET", r, h)[1].get("default_branch") or "main"
    sha = _http("GET", f"{r}/git/ref/heads/{_q(base)}", h)[1]["object"]["sha"]
    _http("POST", f"{r}/git/refs", h, {"ref": f"refs/heads/{branch}", "sha": sha})
    for path, content in files.items():
        status, existing = _http("GET", f"{r}/contents/{urllib.parse.quote(path)}?ref={_q(branch)}", h, allow=(404,))
        payload = {"message": title, "content": _b64(content), "branch": branch}
        if status == 200 and isinstance(existing, dict) and existing.get("sha"):
            payload["sha"] = existing["sha"]
        _http("PUT", f"{r}/contents/{urllib.parse.quote(path)}", h, payload)
    pr = _http("POST", f"{r}/pulls", h, {"title": title, "head": branch, "base": base, "body": body})[1]
    return {"url": pr.get("html_url", ""), "number": pr.get("number"), "branch": branch, "base": base}


def _gl_headers(conn):
    return {"PRIVATE-TOKEN": conn["token"]}


def _gitlab_identity(conn):
    return str(_http("GET", conn["base_url"] + "/api/v4/user", _gl_headers(conn))[1].get("username") or "")


def _gitlab_open(conn, repo, base, branch, files, title, body):
    h = _gl_headers(conn)
    p = f"{conn['base_url']}/api/v4/projects/{_q(repo)}"
    base = base or _http("GET", p, h)[1].get("default_branch") or "main"
    actions = []
    for path, content in files.items():
        status, _ = _http("GET", f"{p}/repository/files/{_q(path)}?ref={_q(base)}", h, allow=(404,))
        actions.append({"action": "update" if status == 200 else "create", "file_path": path, "content": content})
    _http("POST", f"{p}/repository/commits", h,
          {"branch": branch, "start_branch": base, "commit_message": title, "actions": actions})
    mr = _http("POST", f"{p}/merge_requests", h, {"source_branch": branch, "target_branch": base, "title": title,
                                                    "description": body, "remove_source_branch": True})[1]
    return {"url": mr.get("web_url", ""), "number": mr.get("iid"), "branch": branch, "base": base}


def _bb_headers(conn):
    token = conn["token"]
    if ":" in token:  # an Atlassian API token, pasted as email:token
        return {"Authorization": "Basic " + base64.b64encode(token.encode("utf-8")).decode("ascii")}
    return {"Authorization": f"Bearer {token}"}


def _bitbucket_identity(conn):
    status, me = _http("GET", "https://api.bitbucket.org/2.0/user", _bb_headers(conn), allow=(401, 403))
    if status == 200:
        return str(me.get("username") or me.get("display_name") or "")
    # A repository access token cannot read /user; it is checked against the repository on first use.
    if ":" in conn["token"]:
        raise _http_error(status, me)
    return "repository access token"


def _bitbucket_open(conn, repo, base, branch, files, title, body):
    h = _bb_headers(conn)
    r = f"https://api.bitbucket.org/2.0/repositories/{repo}"
    base = base or ((_http("GET", r, h)[1].get("mainbranch") or {}).get("name")) or "main"
    parent = _http("GET", f"{r}/refs/branches/{_q(base)}", h)[1]["target"]["hash"]
    form = {"message": title, "branch": branch, "parents": parent}
    form.update({"/" + path: content for path, content in files.items()})
    _http("POST", f"{r}/src", h, form=form)
    pr = _http("POST", f"{r}/pullrequests", h, {
        "title": title, "description": body, "close_source_branch": True,
        "source": {"branch": {"name": branch}}, "destination": {"branch": {"name": base}}})[1]
    return {"url": ((pr.get("links") or {}).get("html") or {}).get("href", ""), "number": pr.get("id"),
            "branch": branch, "base": base}


def _ado_headers(conn):
    return {"Authorization": "Basic " + base64.b64encode((":" + conn["token"]).encode("utf-8")).decode("ascii")}


def _azure_devops_identity(conn):
    data = _http("GET", conn["base_url"] + "/_apis/connectionData?api-version=7.1-preview", _ado_headers(conn))[1]
    user = data.get("authenticatedUser") or {}
    return str(user.get("providerDisplayName") or user.get("customDisplayName") or "")


def _azure_devops_open(conn, repo, base, branch, files, title, body):
    h = _ado_headers(conn)
    project, name = repo.split("/", 1)
    r = f"{conn['base_url']}/{_q(project)}/_apis/git/repositories/{_q(name)}"
    v = "api-version=7.1"
    info = _http("GET", f"{r}?{v}", h)[1]
    base = base or str(info.get("defaultBranch") or "refs/heads/main").replace("refs/heads/", "")
    refs = _http("GET", f"{r}/refs?filter={_q('heads/' + base)}&{v}", h)[1].get("value") or []
    head = next((x["objectId"] for x in refs if x.get("name") == f"refs/heads/{base}"), None)
    if not head:
        raise CodeHostError(400, f"Branch {base} not found in {repo}.")
    changes = []
    for path, content in files.items():
        status, _ = _http("GET", f"{r}/items?path={_q('/' + path)}&versionDescriptor.version={_q(base)}&{v}", h, allow=(404,))
        changes.append({"changeType": "edit" if status == 200 else "add", "item": {"path": "/" + path},
                        "newContent": {"content": content, "contentType": "rawtext"}})
    _http("POST", f"{r}/pushes?{v}", h, {"refUpdates": [{"name": f"refs/heads/{branch}", "oldObjectId": "0" * 40}],
                                        "commits": [{"comment": title, "parents": [head], "changes": changes}]})
    pr = _http("POST", f"{r}/pullrequests?{v}", h, {"sourceRefName": f"refs/heads/{branch}",
                                                   "targetRefName": f"refs/heads/{base}", "title": title,
                                                   "description": body[:4000]})[1]
    number = pr.get("pullRequestId")
    return {"url": f"{conn['base_url']}/{_q(project)}/_git/{_q(name)}/pullrequest/{number}", "number": number,
            "branch": branch, "base": base}


def _gt_headers(conn):
    return {"Authorization": f"token {conn['token']}"}


def _gitea_identity(conn):
    return str(_http("GET", conn["base_url"] + "/api/v1/user", _gt_headers(conn))[1].get("login") or "")


def _gitea_open(conn, repo, base, branch, files, title, body):
    h = _gt_headers(conn)
    r = f"{conn['base_url']}/api/v1/repos/{repo}"
    base = base or _http("GET", r, h)[1].get("default_branch") or "main"
    changes = []
    for path, content in files.items():
        status, existing = _http("GET", f"{r}/contents/{urllib.parse.quote(path)}?ref={_q(base)}", h, allow=(404,))
        change = {"operation": "update" if status == 200 else "create", "path": path, "content": _b64(content)}
        if status == 200 and isinstance(existing, dict) and existing.get("sha"):
            change["sha"] = existing["sha"]
        changes.append(change)
    _http("POST", f"{r}/contents", h, {"branch": base, "new_branch": branch, "message": title, "files": changes})
    pr = _http("POST", f"{r}/pulls", h, {"head": branch, "base": base, "title": title, "body": body})[1]
    return {"url": pr.get("html_url", ""), "number": pr.get("number"), "branch": branch, "base": base}


# Reading one file: (provider) -> fn(conn, repo, path, ref) -> (default_or_given_ref, text or None when absent).

def _github_read(conn, repo, path, ref):
    api, h = _gh_api(conn), _gh_headers(conn)
    ref = ref or _http("GET", f"{api}/repos/{repo}", h)[1].get("default_branch") or "main"
    status, data = _http("GET", f"{api}/repos/{repo}/contents/{urllib.parse.quote(path)}?ref={_q(ref)}", h, allow=(404,))
    return ref, (_unb64(data.get("content")) if status == 200 else None)


def _gitlab_read(conn, repo, path, ref):
    h = _gl_headers(conn)
    p = f"{conn['base_url']}/api/v4/projects/{_q(repo)}"
    ref = ref or _http("GET", p, h)[1].get("default_branch") or "main"
    status, data = _http("GET", f"{p}/repository/files/{_q(path)}?ref={_q(ref)}", h, allow=(404,))
    return ref, (_unb64(data.get("content")) if status == 200 else None)


def _bitbucket_read(conn, repo, path, ref):
    h = _bb_headers(conn)
    r = f"https://api.bitbucket.org/2.0/repositories/{repo}"
    ref = ref or ((_http("GET", r, h)[1].get("mainbranch") or {}).get("name")) or "main"
    status, data = _http("GET", f"{r}/src/{_q(ref)}/{urllib.parse.quote(path)}", h, allow=(404,), raw=True)
    return ref, (data if status == 200 else None)


def _azure_devops_read(conn, repo, path, ref):
    h = _ado_headers(conn)
    project, name = repo.split("/", 1)
    r = f"{conn['base_url']}/{_q(project)}/_apis/git/repositories/{_q(name)}"
    ref = ref or str(_http("GET", f"{r}?api-version=7.1", h)[1].get("defaultBranch") or "refs/heads/main").replace("refs/heads/", "")
    status, data = _http("GET", f"{r}/items?path={_q('/' + path)}&versionDescriptor.version={_q(ref)}"
                                f"&includeContent=true&$format=json&api-version=7.1", h, allow=(404,))
    return ref, (str(data.get("content") or "") if status == 200 else None)


def _gitea_read(conn, repo, path, ref):
    h = _gt_headers(conn)
    r = f"{conn['base_url']}/api/v1/repos/{repo}"
    ref = ref or _http("GET", r, h)[1].get("default_branch") or "main"
    status, data = _http("GET", f"{r}/contents/{urllib.parse.quote(path)}?ref={_q(ref)}", h, allow=(404,))
    return ref, (_unb64(data.get("content")) if status == 200 else None)


def _unb64(value: Any) -> str:
    return base64.b64decode(str(value or "").encode("ascii")).decode("utf-8", "replace")


_READ: Dict[str, Callable] = {
    "github": _github_read, "gitlab": _gitlab_read, "bitbucket": _bitbucket_read,
    "azure_devops": _azure_devops_read, "gitea": _gitea_read,
}


_IMPL: Dict[str, Tuple[Callable, Callable]] = {
    "github": (_github_identity, _github_open),
    "gitlab": (_gitlab_identity, _gitlab_open),
    "bitbucket": (_bitbucket_identity, _bitbucket_open),
    "azure_devops": (_azure_devops_identity, _azure_devops_open),
    "gitea": (_gitea_identity, _gitea_open),
}


# ── Connections ─────────────────────────────────────────────────────────────────────────────────

def _public(row: Any) -> Dict[str, Any]:
    info = PROVIDERS.get(row["provider"], {})
    return {"id": row["id"], "provider": row["provider"], "provider_name": info.get("name", row["provider"]),
            "request_name": info.get("request_name", "pull request"), "base_url": row["base_url"],
            "label": row["label"], "account": row["account"], "is_default": bool(row["is_default"]),
            "created_at": row["created_at"], "last_used_at": row["last_used_at"]}


def list_connections(org_id: str) -> List[Dict[str, Any]]:
    _init()
    with feature_conn() as conn:
        rows = conn.execute(
            "SELECT id, provider, base_url, label, account, is_default, created_at, last_used_at "
            "FROM org_code_connections WHERE org_id = ? ORDER BY is_default DESC, created_at", (org_id,)).fetchall()
    return [_public(r) for r in rows]


def add_connection(org_id: str, provider: str, token: Any, base_url: Any = "", label: Any = "",
                   created_by: str = "", identity: Optional[Callable] = None) -> Dict[str, Any]:
    """Check the token against the host, then store it encrypted. The first connection is the default."""
    from vault_crypto import encrypt_secret

    provider = str(provider or "").strip().lower()
    info = provider_info(provider)
    secret = str(token or "").strip()
    if len(secret) < 8 or len(secret) > 1000 or any(c.isspace() for c in secret):
        raise CodeHostError(400, f"Paste the {info['name']} token exactly as shown, without spaces.")
    url = normalize_base_url(provider, base_url)
    account = (identity or _IMPL[provider][0])({"base_url": url, "token": secret})
    _init()
    new_id = "ch_" + secrets.token_hex(8)
    with feature_conn() as conn:
        count = conn.execute("SELECT COUNT(*) AS n FROM org_code_connections WHERE org_id = ?", (org_id,)).fetchone()
        if int(count["n"] or 0) >= 20:
            raise CodeHostError(400, "An organization can hold up to 20 code-host connections. Remove one first.")
        with atomic(conn):
            conn.execute(
                "INSERT INTO org_code_connections (id, org_id, provider, base_url, label, account, token_enc, "
                "is_default, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (new_id, org_id, provider, url, str(label or "").strip()[:80] or info["name"], account[:120],
                 encrypt_secret(secret), 1 if int(count["n"] or 0) == 0 else 0, str(created_by or "")[:200], _now()))
        conn.commit()
    return next(c for c in list_connections(org_id) if c["id"] == new_id)


def remove_connection(org_id: str, connection_id: str) -> bool:
    _init()
    with feature_conn() as conn:
        was_default = conn.execute("SELECT is_default FROM org_code_connections WHERE org_id = ? AND id = ?",
                                   (org_id, connection_id)).fetchone()
        cur = conn.execute("DELETE FROM org_code_connections WHERE org_id = ? AND id = ?", (org_id, connection_id))
        if was_default and int(was_default["is_default"] or 0):
            nxt = conn.execute("SELECT id FROM org_code_connections WHERE org_id = ? ORDER BY created_at LIMIT 1",
                               (org_id,)).fetchone()
            if nxt:
                conn.execute("UPDATE org_code_connections SET is_default = 1 WHERE id = ?", (nxt["id"],))
        conn.commit()
    return int(cur.rowcount or 0) > 0


def set_default(org_id: str, connection_id: str) -> bool:
    _init()
    with feature_conn() as conn:
        found = conn.execute("SELECT id FROM org_code_connections WHERE org_id = ? AND id = ?",
                             (org_id, connection_id)).fetchone()
        if not found:
            return False
        conn.execute("UPDATE org_code_connections SET is_default = CASE WHEN id = ? THEN 1 ELSE 0 END WHERE org_id = ?",
                     (connection_id, org_id))
        conn.commit()
    return True


def _load(org_id: str, connection_id: str = "") -> Dict[str, str]:
    from vault_crypto import decrypt_secret

    _init()
    with feature_conn() as conn:
        if connection_id:
            row = conn.execute("SELECT id, provider, base_url, token_enc FROM org_code_connections "
                               "WHERE org_id = ? AND id = ?", (org_id, connection_id)).fetchone()
        else:
            row = conn.execute("SELECT id, provider, base_url, token_enc FROM org_code_connections "
                               "WHERE org_id = ? ORDER BY is_default DESC, created_at LIMIT 1", (org_id,)).fetchone()
    if not row:
        raise CodeHostError(400, "Connect a code host first (GitHub, GitLab, Bitbucket, Azure DevOps or Gitea) under "
                                 "Code hosts.")
    try:
        token = decrypt_secret(row["token_enc"])
    except Exception:
        raise CodeHostError(500, "The stored token could not be decrypted. Remove the connection and add it again.") from None
    return {"id": row["id"], "provider": row["provider"], "base_url": row["base_url"], "token": token}


def has_connection(org_id: str) -> bool:
    try:
        return bool(list_connections(org_id))
    except Exception:
        return False


def test_connection(org_id: str, connection_id: str) -> Dict[str, Any]:
    conn = _load(org_id, connection_id)
    return {"ok": True, "account": _IMPL[conn["provider"]][0](conn)}


def open_change_request(org_id: str, repo: Any, files: Dict[str, str], title: str, body: str = "",
                        base_branch: str = "", connection_id: str = "", branch: str = "") -> Dict[str, Any]:
    """Create a branch, commit files to it and open a pull/merge request. Returns its URL and number."""
    return _open_with(org_id, _load(org_id, connection_id), repo, files, title, body, base_branch, branch)


def open_change_request_with_token(org_id: str, token: str, repo: Any, files: Dict[str, str], title: str,
                                   body: str = "", base_branch: str = "", branch: str = "", provider: str = "github",
                                   base_url: str = "https://github.com") -> Dict[str, Any]:
    """The same, with a token the caller resolved from the organization's own vault credential (a
    GitHub App installation token, say) in place of a stored connection. The token is used for this
    one request and is not stored."""
    info = provider_info(provider)
    if not str(token or "").strip():
        raise CodeHostError(400, f"The stored {info['name']} credential gave no token.")
    conn = {"id": "", "provider": str(provider).strip().lower(), "base_url": normalize_base_url(provider, base_url),
            "token": str(token).strip()}
    return _open_with(org_id, conn, repo, files, title, body, base_branch, branch)


def _open_with(org_id: str, conn: Dict[str, str], repo: Any, files: Dict[str, str], title: str, body: str,
               base_branch: str, branch: str) -> Dict[str, Any]:
    provider = conn["provider"]
    origin = _ORIGIN.get() or {}
    repo_name = normalize_repo(provider, repo)
    if not files:
        raise CodeHostError(400, "There are no file changes to propose.")
    if len(files) > MAX_FILES:
        raise CodeHostError(400, f"At most {MAX_FILES} files per request.")
    clean: Dict[str, str] = {}
    for path, content in files.items():
        text = str(content if content is not None else "")
        if len(text.encode("utf-8")) > MAX_FILE_BYTES:
            raise CodeHostError(400, f"{path} is larger than {MAX_FILE_BYTES // 1024} KB.")
        clean[_safe_path(path)] = text
    title = re.sub(r"\s+", " ", str(title or "Morrow: post-quantum update")).strip()[:200]
    base = str(base_branch or "").strip()
    if base and not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", base):
        raise CodeHostError(400, "Invalid base branch name.")
    new_branch = str(branch or "").strip() or _branch_name(title, automatic=bool(origin.get("automatic")))
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", new_branch):
        raise CodeHostError(400, "Invalid branch name.")
    result = _IMPL[provider][1](conn, repo_name, base, new_branch, clean, title, str(body or "")[:60000])
    if conn["id"]:
        with feature_conn() as db:
            db.execute("UPDATE org_code_connections SET last_used_at = ? WHERE id = ?", (_now(), conn["id"]))
            db.commit()
    result.update({"provider": provider, "provider_name": PROVIDERS[provider]["name"],
                   "request_name": PROVIDERS[provider]["request_name"], "repository": repo_name,
                   "connection_id": conn["id"]})
    try:
        _record_opened(org_id, result, title, origin)
    except Exception:  # the request is open; a line that could not be written must not say otherwise
        import logging

        logging.getLogger(__name__).warning("change request opened but not recorded", exc_info=True)
    return result


def read_file(org_id: str, repo: Any, path: Any, ref: str = "", connection_id: str = "") -> Dict[str, Any]:
    """The current text of one file. ref "" means the repository's default branch, returned as "ref"."""
    return _read_with(_load(org_id, connection_id), repo, path, ref)


def read_file_with_token(token: str, repo: Any, path: Any, ref: str = "", provider: str = "github",
                         base_url: str = "https://github.com") -> Dict[str, Any]:
    """read_file with a token resolved from the organization's own vault credential."""
    conn = {"id": "", "provider": str(provider).strip().lower(), "base_url": normalize_base_url(provider, base_url),
            "token": str(token or "").strip()}
    return _read_with(conn, repo, path, ref)


def _read_with(conn: Dict[str, str], repo: Any, path: Any, ref: str) -> Dict[str, Any]:
    repo_name = normalize_repo(conn["provider"], repo)
    ref = str(ref or "").strip()
    if ref and not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", ref):
        raise CodeHostError(400, "Invalid branch name.")
    used, text = _READ[conn["provider"]](conn, repo_name, _safe_path(path), ref)
    return {"ref": used, "exists": text is not None, "content": text or "", "repository": repo_name,
            "connection_id": conn["id"], "provider": conn["provider"]}


# Reading the state of a request Morrow opened: (provider) -> fn(conn, repo, number) -> (state, merged_at),
# state one of "open", "merged", "closed" (closed without merging).

def _github_state(conn, repo, number):
    pr = _http("GET", f"{_gh_api(conn)}/repos/{repo}/pulls/{int(number)}", _gh_headers(conn))[1]
    if pr.get("merged") or pr.get("merged_at"):
        return "merged", str(pr.get("merged_at") or "")
    return ("closed" if pr.get("state") == "closed" else "open"), ""


def _gitlab_state(conn, repo, number):
    mr = _http("GET", f"{conn['base_url']}/api/v4/projects/{_q(repo)}/merge_requests/{int(number)}", _gl_headers(conn))[1]
    state = str(mr.get("state") or "")
    if state == "merged":
        return "merged", str(mr.get("merged_at") or "")
    return ("closed" if state in ("closed", "locked") else "open"), ""


def _bitbucket_state(conn, repo, number):
    pr = _http("GET", f"https://api.bitbucket.org/2.0/repositories/{repo}/pullrequests/{int(number)}", _bb_headers(conn))[1]
    state = str(pr.get("state") or "").upper()
    if state == "MERGED":
        return "merged", str(pr.get("updated_on") or "")
    return ("closed" if state in ("DECLINED", "SUPERSEDED") else "open"), ""


def _azure_devops_state(conn, repo, number):
    project, name = repo.split("/", 1)
    url = f"{conn['base_url']}/{_q(project)}/_apis/git/repositories/{_q(name)}/pullrequests/{int(number)}?api-version=7.1"
    pr = _http("GET", url, _ado_headers(conn))[1]
    status = str(pr.get("status") or "")
    if status == "completed":
        return "merged", str(pr.get("closedDate") or "")
    return ("closed" if status == "abandoned" else "open"), ""


def _gitea_state(conn, repo, number):
    pr = _http("GET", f"{conn['base_url']}/api/v1/repos/{repo}/pulls/{int(number)}", _gt_headers(conn))[1]
    if pr.get("merged"):
        return "merged", str(pr.get("merged_at") or "")
    return ("closed" if pr.get("state") == "closed" else "open"), ""


_STATE: Dict[str, Callable] = {
    "github": _github_state, "gitlab": _gitlab_state, "bitbucket": _bitbucket_state,
    "azure_devops": _azure_devops_state, "gitea": _gitea_state,
}


def change_request_state(org_id: str, repo: Any, number: Any, connection_id: str = "") -> Dict[str, Any]:
    """Whether a pull/merge request is still open, was merged, or was closed without merging. Read only."""
    try:
        num = int(number)
    except (TypeError, ValueError):
        raise CodeHostError(400, "Unknown pull request number.") from None
    conn = _load(org_id, connection_id)
    repo_name = normalize_repo(conn["provider"], repo)
    state, merged_at = _STATE[conn["provider"]](conn, repo_name, num)
    return {"state": state, "merged_at": merged_at, "number": num, "repository": repo_name,
            "provider": conn["provider"], "connection_id": conn["id"]}


def providers_public() -> List[Dict[str, Any]]:
    return [{"id": key, **{k: v for k, v in info.items()}} for key, info in PROVIDERS.items()]


# ── The list of requests Morrow opened ──────────────────────────────────────────────────────────

_ORIGIN: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar("morrow_change_request_origin", default=None)

OPEN_STATES = ("opening", "open")


@contextmanager
def request_origin(source: str, source_id: Any = "", actor: Any = "", automatic: bool = False,
                   record_id: str = "") -> Iterator[None]:
    """Say what a request opened inside this block is for, so the list can say it too.

    ``source`` is the feature (remediation, autopilot, crypto_switch, pq_rollout, manual), ``actor``
    who asked. ``record_id`` names a row reserved with claim_change_request, which the request then
    completes in place of adding a second line.
    """
    token = _ORIGIN.set({"source": str(source or "")[:40], "source_id": str(source_id or "")[:120],
                         "actor": str(actor or "")[:200], "automatic": bool(automatic), "record_id": str(record_id or "")})
    try:
        yield
    finally:
        _ORIGIN.reset(token)


def _record_opened(org_id: str, result: Dict[str, Any], title: str, origin: Dict[str, Any]) -> None:
    _init()
    now = _now()
    values = (str(result.get("provider") or ""), str(result.get("connection_id") or ""), str(result.get("repository") or ""),
              str(result.get("base") or ""), str(result.get("branch") or ""), str(result.get("url") or "")[:500],
              str(result.get("number") or ""), str(title or "")[:200])
    with feature_conn() as conn:
        if origin.get("record_id"):
            conn.execute("UPDATE code_change_requests SET provider = ?, connection_id = ?, repository = ?, base_branch = ?, "
                         "branch = ?, url = ?, number = ?, title = ?, state = 'open', detail = '', updated_at = ? "
                         "WHERE org_id = ? AND id = ?", (*values, now, org_id, origin["record_id"]))
        else:
            new_id = "cr_" + secrets.token_hex(12)
            conn.execute(
                "INSERT INTO code_change_requests (id, org_id, provider, connection_id, repository, base_branch, branch, url, "
                "number, title, source, source_id, open_key, attempt_key, automatic, actor, state, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)",
                (new_id, org_id, *values, str(origin.get("source") or "manual"), str(origin.get("source_id") or ""),
                 new_id, new_id, 1 if origin.get("automatic") else 0, str(origin.get("actor") or ""), now, now))
        conn.commit()


def record_change_request(org_id: str, *, url: str, repository: str, branch: str = "", base_branch: str = "",
                          number: Any = "", title: str = "", source: str = "manual", source_id: Any = "",
                          actor: str = "", provider: str = "github") -> None:
    """Write down a request that was opened on the host by another path than open_change_request
    (the remediation route, with a vault credential), so the list holds it too."""
    try:
        _record_opened(org_id, {"provider": provider, "connection_id": "", "repository": repository, "base": base_branch,
                                "branch": branch, "url": url, "number": number}, title,
                       {"source": source, "source_id": str(source_id or ""), "actor": actor, "automatic": False})
    except Exception:
        import logging

        logging.getLogger(__name__).warning("change request opened but not recorded", exc_info=True)


def claim_change_request(org_id: str, *, source: str, source_id: Any, finding_key: str, actor: str,
                         repository: str = "", title: str = "") -> Optional[str]:
    """Reserve the one automatic request for a finding, before anything is sent to the host.

    Returns the row's id, or None when the finding already has a request that is open (or being
    opened), or when an automatic request for this ``source``/``source_id`` was tried before: an
    automatic request is opened once and, when it fails, is not tried again by itself.
    """
    _init()
    new_id = "cr_" + secrets.token_hex(12)
    now = _now()
    try:
        with feature_conn() as conn:
            with atomic(conn):
                conn.execute(
                    "INSERT INTO code_change_requests (id, org_id, repository, title, source, source_id, finding_key, open_key, "
                    "attempt_key, automatic, actor, state, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'opening', ?, ?)",
                    (new_id, org_id, str(repository or "")[:300], str(title or "")[:200], str(source)[:40],
                     str(source_id)[:120], str(finding_key)[:200], "finding:" + str(finding_key)[:200],
                     f"{str(source)[:40]}:{str(source_id)[:120]}", str(actor or "")[:200], now, now))
            conn.commit()
    except INTEGRITY_ERRORS:
        return None
    return new_id


def finish_change_request(org_id: str, record_id: str, state: str, detail: str = "") -> None:
    """Close a reserved row that did not become an open request (failed, or there was nothing to change)."""
    _init()
    with feature_conn() as conn:
        conn.execute("UPDATE code_change_requests SET state = ?, detail = ?, open_key = id, updated_at = ? "
                     "WHERE org_id = ? AND id = ?",
                     (str(state)[:20], re.sub(r"\s+", " ", str(detail or "")).strip()[:1000], _now(), org_id, record_id))
        conn.commit()


def record_not_opened(org_id: str, *, source: str, source_id: Any, repository: str, detail: str, actor: str) -> None:
    """Write down, once, why an automatic request was not opened (a gate that did not pass)."""
    _init()
    detail = re.sub(r"\s+", " ", str(detail or "")).strip()[:1000]
    with feature_conn() as conn:
        seen = conn.execute("SELECT id FROM code_change_requests WHERE org_id = ? AND source = ? AND source_id = ? "
                            "AND state = 'skipped' AND detail = ?", (org_id, str(source)[:40], str(source_id)[:120], detail)).fetchone()
        if seen:
            return
        new_id = "cr_" + secrets.token_hex(12)
        now = _now()
        conn.execute(
            "INSERT INTO code_change_requests (id, org_id, repository, source, source_id, open_key, attempt_key, automatic, "
            "actor, state, detail, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 'skipped', ?, ?, ?)",
            (new_id, org_id, str(repository or "")[:300], str(source)[:40], str(source_id)[:120], new_id, new_id,
             str(actor or "")[:200], detail, now, now))
        conn.commit()


def release_finding(org_id: str, finding_key: str) -> int:
    """Let a finding be reserved again: its earlier request is no longer open (merged, closed, or the
    remediation it belonged to is finished)."""
    _init()
    with feature_conn() as conn:
        cur = conn.execute("UPDATE code_change_requests SET open_key = id, updated_at = ? WHERE org_id = ? AND open_key = ?",
                           (_now(), org_id, "finding:" + str(finding_key)[:200]))
        conn.commit()
    return int(cur.rowcount or 0)


def open_request_for_finding(org_id: str, finding_key: str) -> Optional[Dict[str, Any]]:
    _init()
    with feature_conn() as conn:
        row = conn.execute("SELECT * FROM code_change_requests WHERE org_id = ? AND open_key = ?",
                           (org_id, "finding:" + str(finding_key)[:200])).fetchone()
    return _public_request(row) if row else None


def automatic_requests_since(org_id: str, since_iso: str) -> int:
    """How many automatic requests this organization had opened (or reserved) since ``since_iso``."""
    _init()
    with feature_conn() as conn:
        row = conn.execute("SELECT COUNT(*) AS n FROM code_change_requests WHERE org_id = ? AND automatic = 1 "
                           "AND state IN ('opening', 'open', 'merged', 'closed') AND created_at >= ?", (org_id, since_iso)).fetchone()
    return int(row["n"] or 0)


def note_change_request_state(url: Any, state: str, org_id: str = "") -> int:
    """A request was merged or closed on the host (the webhook says so). ``state``: merged, closed or
    open (reopened). Without ``org_id`` the address alone finds it, in whichever organization."""
    text = str(url or "").strip()
    if not text or state not in ("merged", "closed", "open"):
        return 0
    _init()

    def apply() -> int:
        with feature_conn() as conn:
            where, args = ("url = ? AND org_id = ?", (text, org_id)) if org_id else ("url = ?", (text,))
            if state == "open":
                cur = conn.execute(f"UPDATE code_change_requests SET state = 'open', updated_at = ? WHERE {where} "  # nosec B608  # where is one of the two fixed strings above; values are bound
                                   "AND state = 'closed'", (_now(), *args))
            else:
                cur = conn.execute(f"UPDATE code_change_requests SET state = ?, open_key = id, updated_at = ? WHERE {where} "  # nosec B608  # where is one of the two fixed strings above; values are bound
                                   "AND state IN ('open', 'closed')", (state, _now(), *args))
            conn.commit()
            return int(cur.rowcount or 0)

    if org_id:
        return apply()
    from services import tenant_scope

    with tenant_scope.platform_scope("code hosts: a request was merged or closed on the host"):
        return apply()


def _public_request(row: Any) -> Dict[str, Any]:
    d = dict(row)
    info = PROVIDERS.get(d.get("provider") or "", {})
    return {"id": d["id"], "provider": d["provider"], "provider_name": info.get("name", d["provider"]),
            "request_name": info.get("request_name", "pull request"), "connection_id": d["connection_id"],
            "repository": d["repository"], "base_branch": d["base_branch"], "branch": d["branch"], "url": d["url"],
            "number": d["number"], "title": d["title"], "source": d["source"], "source_id": d["source_id"],
            "automatic": bool(int(d["automatic"] or 0)), "actor": d["actor"], "state": d["state"], "detail": d["detail"],
            "created_at": d["created_at"], "updated_at": d["updated_at"]}


def list_change_requests(org_id: str, limit: int = 100, state: str = "", automatic: Optional[bool] = None,
                         source: str = "") -> List[Dict[str, Any]]:
    """The requests opened for this organization, newest first, and the automatic ones that were
    tried and did not open (state failed or skipped, with the reason in ``detail``)."""
    _init()
    where, args = ["org_id = ?"], [org_id]
    if str(state or "").strip():
        where.append("state = ?")
        args.append(str(state).strip().lower())
    if automatic is not None:
        where.append("automatic = ?")
        args.append(1 if automatic else 0)
    if str(source or "").strip():
        where.append("source = ?")
        args.append(str(source).strip().lower())
    with feature_conn() as conn:
        rows = conn.execute(f"SELECT * FROM code_change_requests WHERE {' AND '.join(where)} "  # nosec B608  # where is built from the fixed fragments above; values are bound
                            "ORDER BY created_at DESC, id DESC LIMIT ?", (*args, max(1, min(int(limit or 100), 500)))).fetchall()
    return [_public_request(r) for r in rows]
