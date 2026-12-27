"""Code watching: Morrow reads an organization's pull requests and pushes by itself.

What it does, once an administrator has switched it on for a repository:

  * a pull request that is opened, reopened or pushed to, and a push to the default branch, are
    fetched with the organization's own stored credential and matched against the crypto gate's
    patterns (services/cicd_gate.py);
  * the result goes back as one check per head commit (a Check Run where the credential is a
    GitHub App, a commit status where it is a personal token, which cannot create Check Runs) and at
    most one comment per pull request, edited in place on every later push;
  * the result is stored (code_watch_runs) so the console can list it.

What it never does: check a change out, run anything from it, hand it to a language model, merge
anything, or write to a repository. Opening pull requests is a separate switch and a separate
module (services/code_autofix.py).

Whose repository is it
----------------------
A delivery acts for exactly one organization, and only with that organization's credential:

  * every *source* (one stored credential: a code-host connection, or a vault credential) has its
    own webhook address and its own secret. A delivery to that address is checked against that
    secret and can only ever reach repositories that organization registered under that source;
  * the server-wide address (GITHUB_WEBHOOK_SECRET) additionally routes deliveries that carry a
    GitHub App installation id to the one organization that registered the repository with that
    installation, which it could only do with the App's own private key.

A repository is registered by an administrator, and at that moment Morrow asks GitHub, with the
source's credential, whether that credential can write to it. A repository nobody registered, or a
delivery that matches no registration, is answered and ignored.

Off unless switched on
----------------------
Two switches, both off: ``watching`` and ``changing``. Each exists once for the organization and
once per repository, and both have to be on. An upgrade changes nothing for anyone.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from db_feature_store import INTEGRITY_ERRORS, atomic, feature_conn

PROVIDER = "github"

#: What an organization may let Morrow do without a button (services/code_autofix.py). Each is off
#: until an administrator names it, and none of them rewrites application code.
AUTO_CLASSES: Dict[str, str] = {
    "config": "A fix to a configuration file (Terraform, YAML, JSON, .conf, .properties) that a person approved and "
              "that passed validation opens its pull request without the button.",
    "drift": "When a merged fix is undone in the repository, the follow-up that restores the validated content opens "
             "its pull request.",
    "rollout": "Post-quantum rollouts created in automatic mode are evaluated on a schedule: the gates are checked, "
               "the next stage is proposed after the soak, and the rollback is proposed when a gate fails.",
    "crypto_switch": "Crypto kill switch incidents are refreshed on a schedule: merged requests are noticed, the "
                     "rescan is requested and a switched asset is confirmed by that scan.",
}

WHY_NOT_AUTOMATIC = ("Morrow does not rewrite application code by itself: the call is replaced by the author, "
                     "and the next push is checked again.")

CHECK_NAME = "Morrow post-quantum check"
STATUS_CONTEXT = "morrow/post-quantum"
COMMENT_MARKER = "<!-- morrow-code-watch -->"
SERVER_SOURCE = "server"            # deliveries to the server-wide address, in the delivery table

MAX_STORED_FINDINGS = 200
MAX_COMMENT_FINDINGS = 20
MAX_ANNOTATIONS = 50                # GitHub's limit per request

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS code_watch_settings (
        org_id TEXT PRIMARY KEY, watching INTEGER NOT NULL DEFAULT 0, changing INTEGER NOT NULL DEFAULT 0,
        auto_classes TEXT NOT NULL DEFAULT '[]', updated_by TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '',
        last_tick_at TEXT NOT NULL DEFAULT '', last_tick_json TEXT NOT NULL DEFAULT '{}')""",
    """CREATE TABLE IF NOT EXISTS code_watch_sources (
        id TEXT PRIMARY KEY, org_id TEXT NOT NULL, provider TEXT NOT NULL DEFAULT 'github', kind TEXT NOT NULL,
        ref TEXT NOT NULL, label TEXT NOT NULL DEFAULT '', secret_enc TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL, secret_set_at TEXT NOT NULL DEFAULT '', last_delivery_at TEXT NOT NULL DEFAULT '')""",
    "CREATE INDEX IF NOT EXISTS idx_code_watch_sources_org ON code_watch_sources(org_id, created_at)",
    """CREATE TABLE IF NOT EXISTS code_watch_repos (
        id TEXT PRIMARY KEY, org_id TEXT NOT NULL, source_id TEXT NOT NULL, provider TEXT NOT NULL DEFAULT 'github',
        repository TEXT NOT NULL, repo_key TEXT NOT NULL, ext_id TEXT NOT NULL DEFAULT '',
        installation_id TEXT NOT NULL DEFAULT '', default_branch TEXT NOT NULL DEFAULT '',
        watching INTEGER NOT NULL DEFAULT 0, changing INTEGER NOT NULL DEFAULT 0,
        block_on_findings INTEGER NOT NULL DEFAULT 0, verified_at TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        UNIQUE (org_id, provider, repo_key))""",
    "CREATE INDEX IF NOT EXISTS idx_code_watch_repos_install ON code_watch_repos(installation_id, repo_key)",
    """CREATE TABLE IF NOT EXISTS code_watch_deliveries (
        source_key TEXT NOT NULL, delivery_id TEXT NOT NULL, org_id TEXT NOT NULL, event TEXT NOT NULL DEFAULT '',
        received_at TEXT NOT NULL, PRIMARY KEY (source_key, delivery_id))""",
    "CREATE INDEX IF NOT EXISTS idx_code_watch_deliveries_at ON code_watch_deliveries(received_at)",
    """CREATE TABLE IF NOT EXISTS code_watch_runs (
        id TEXT PRIMARY KEY, org_id TEXT NOT NULL, repo_id TEXT NOT NULL, repository TEXT NOT NULL,
        kind TEXT NOT NULL, pr_number INTEGER NOT NULL DEFAULT 0, head_sha TEXT NOT NULL DEFAULT '',
        before_sha TEXT NOT NULL DEFAULT '', head_ref TEXT NOT NULL DEFAULT '', base_ref TEXT NOT NULL DEFAULT '',
        from_fork INTEGER NOT NULL DEFAULT 0, action TEXT NOT NULL DEFAULT '', delivery_id TEXT NOT NULL DEFAULT '',
        dedupe_key TEXT NOT NULL UNIQUE, status TEXT NOT NULL, conclusion TEXT NOT NULL DEFAULT '',
        findings_total INTEGER NOT NULL DEFAULT 0, critical_count INTEGER NOT NULL DEFAULT 0,
        high_count INTEGER NOT NULL DEFAULT 0, files_scanned INTEGER NOT NULL DEFAULT 0,
        truncated INTEGER NOT NULL DEFAULT 0, findings_json TEXT NOT NULL DEFAULT '[]', detail TEXT NOT NULL DEFAULT '',
        reported_as TEXT NOT NULL DEFAULT '', check_run_id TEXT NOT NULL DEFAULT '', comment_id TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL, started_at TEXT NOT NULL DEFAULT '', finished_at TEXT NOT NULL DEFAULT '')""",
    "CREATE INDEX IF NOT EXISTS idx_code_watch_runs_org ON code_watch_runs(org_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_code_watch_runs_head ON code_watch_runs(org_id, repo_id, head_sha)",
    """CREATE TABLE IF NOT EXISTS code_watch_pr_comments (
        org_id TEXT NOT NULL, repo_id TEXT NOT NULL, pr_number INTEGER NOT NULL, comment_id TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL, PRIMARY KEY (org_id, repo_id, pr_number))""",
)

_lock = threading.Lock()
_ready_for = ""


class WatchError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


# ── Small helpers ───────────────────────────────────────────────────────────────────────────────

def _now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _now() -> str:
    return _iso(_now_dt())


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(str(os.getenv(name, "") or "").strip() or default)
    except ValueError:
        value = default
    return max(low, min(high, value))


def max_runs_per_hour() -> int:
    """MORROW_CODE_WATCH_MAX_RUNS_PER_HOUR: scans one organization may cause in an hour (default 120)."""
    return _env_int("MORROW_CODE_WATCH_MAX_RUNS_PER_HOUR", 120, 1, 10000)


def max_files() -> int:
    """MORROW_CODE_WATCH_MAX_FILES: changed files read from one pull request or push (default 300)."""
    return _env_int("MORROW_CODE_WATCH_MAX_FILES", 300, 1, 3000)


def max_diff_bytes() -> int:
    """MORROW_CODE_WATCH_MAX_DIFF_BYTES: changed text read from one pull request or push (default 1 MB)."""
    return _env_int("MORROW_CODE_WATCH_MAX_DIFF_BYTES", 1_000_000, 10_000, 16_000_000)


def max_pages() -> int:
    """Pages of 100 changed files asked of the host for one pull request: enough to list ten times
    the files that are read (most changed files are not source code), never more than 30."""
    return min(30, (max_files() * 10 + 99) // 100)


def limits() -> Dict[str, int]:
    return {"runs_per_hour": max_runs_per_hour(), "files": max_files(), "diff_bytes": max_diff_bytes()}


def _init() -> None:
    global _ready_for
    from db_feature_store import _sqlite_path, dialect

    marker = f"{dialect()}:{_sqlite_path() if dialect() == 'sqlite' else ''}"
    if _ready_for == marker:
        return
    with _lock:
        with feature_conn() as conn:
            for statement in _SCHEMA:
                conn.execute(statement)
            conn.commit()
        _ready_for = marker


def init_tables() -> None:
    """Create this module's tables now (db_postgres.apply_deferred_schemas, registered in app.py),
    so a fresh Postgres deployment has them before the RLS plan is applied, not on first use."""
    global _ready_for
    _ready_for = ""
    _init()


def _platform_scope(reason: str):
    """A lookup that has to find its organization first (a webhook address, an installation id)."""
    from services import tenant_scope

    return tenant_scope.platform_scope(reason)


@contextmanager
def org_context(org_id: str):
    """Everything inside runs as that organization and nobody else (the database layer reads it)."""
    from db import reset_current_organization_id, set_current_organization_id

    token = set_current_organization_id(org_id)
    try:
        yield org_id
    finally:
        reset_current_organization_id(token)


# ── Settings: the two switches ──────────────────────────────────────────────────────────────────

def get_settings(org_id: str) -> Dict[str, Any]:
    _init()
    with feature_conn() as conn:
        row = conn.execute("SELECT * FROM code_watch_settings WHERE org_id = ?", (org_id,)).fetchone()
    data = dict(row) if row else {}
    try:
        classes = [c for c in json.loads(data.get("auto_classes") or "[]") if c in AUTO_CLASSES]
    except ValueError:
        classes = []
    try:
        last_tick = json.loads(data.get("last_tick_json") or "{}")
    except ValueError:
        last_tick = {}
    return {"watching": bool(int(data.get("watching") or 0)), "changing": bool(int(data.get("changing") or 0)),
            "auto_classes": classes, "updated_by": str(data.get("updated_by") or ""),
            "updated_at": str(data.get("updated_at") or ""), "last_tick_at": str(data.get("last_tick_at") or ""),
            "last_tick": last_tick}


def _write_settings(org_id: str, **fields: Any) -> None:
    cols = list(fields)
    with feature_conn() as conn:
        try:
            with atomic(conn):
                conn.execute("INSERT INTO code_watch_settings (org_id) VALUES (?)", (org_id,))
        except INTEGRITY_ERRORS:
            pass
        conn.execute(f"UPDATE code_watch_settings SET {', '.join(c + ' = ?' for c in cols)} WHERE org_id = ?",  # nosec B608  # column names are keyword names fixed at the call sites below; values are bound
                     (*[fields[c] for c in cols], org_id))
        conn.commit()


def set_settings(org_id: str, actor_id: str, *, watching: Optional[bool] = None, changing: Optional[bool] = None,
                 auto_classes: Optional[List[str]] = None) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Change the organization's switches. Returns (before, after); only what was sent changes."""
    before = get_settings(org_id)
    fields: Dict[str, Any] = {}
    if watching is not None:
        fields["watching"] = 1 if watching else 0
    if changing is not None:
        fields["changing"] = 1 if changing else 0
    if auto_classes is not None:
        unknown = sorted({str(c) for c in auto_classes} - set(AUTO_CLASSES))
        if unknown:
            raise WatchError(400, f"Unknown class: {', '.join(unknown)}. Choose from: {', '.join(AUTO_CLASSES)}.")
        fields["auto_classes"] = json.dumps(sorted({str(c) for c in auto_classes}))
    if fields:
        fields.update(updated_by=str(actor_id or "")[:200], updated_at=_now())
        _write_settings(org_id, **fields)
    return before, get_settings(org_id)


def orgs_with_changing() -> List[str]:
    """The organizations whose administrator switched changing on (the scheduled tick visits only these)."""
    _init()
    with _platform_scope("code watch: which organizations switched changing on"):
        with feature_conn() as conn:
            rows = conn.execute("SELECT org_id FROM code_watch_settings WHERE changing = 1 ORDER BY org_id").fetchall()
    return [str(r["org_id"]) for r in rows]


def record_tick(org_id: str, summary: Dict[str, Any]) -> None:
    _init()
    _write_settings(org_id, last_tick_at=_now(), last_tick_json=json.dumps(summary)[:20000])


# ── Sources: a stored credential, its webhook address and its secret ────────────────────────────

def _public_source(row: Any) -> Dict[str, Any]:
    d = dict(row)
    return {"id": d["id"], "provider": d["provider"], "kind": d["kind"], "ref": d["ref"], "label": d["label"],
            "created_by": d["created_by"], "created_at": d["created_at"], "secret_set_at": d["secret_set_at"],
            "last_delivery_at": d["last_delivery_at"], "webhook_path": webhook_path(d["id"]),
            "webhook_url": webhook_url(d["id"])}


def webhook_path(source_id: str) -> str:
    return f"/integrations/github/webhook/{source_id}"


def webhook_url(source_id: str) -> str:
    from services.public_config import public_base_url

    base = public_base_url()
    return base + webhook_path(source_id) if base else ""


def _describe_credential(org_id: str, kind: str, ref: str) -> str:
    """The credential a source names, checked to exist in this organization. Returns a label for it."""
    if kind == "connection":
        from services import code_hosts

        match = next((c for c in code_hosts.list_connections(org_id) if c["id"] == ref), None)
        if not match:
            raise WatchError(404, "No such code-host connection on this organization.")
        if match["provider"] != PROVIDER:
            raise WatchError(400, f"Watching reads GitHub only for now; this connection is {match['provider_name']}.")
        return f"{match['label']} ({match['account']})" if match.get("account") else str(match["label"])
    if kind == "vault":
        try:
            import vault_db

            cred = vault_db.get_credential(int(ref), reveal=False)
        except (TypeError, ValueError):
            raise WatchError(400, "The vault credential is named by its number.") from None
        except Exception:
            raise WatchError(503, "The credential vault is not available on this server.") from None
        if not cred:
            raise WatchError(404, "No such credential in this organization's vault.")
        provider = str(cred.get("provider") or "").strip().lower()
        if provider not in ("github", "github_app"):
            raise WatchError(400, "Choose a GitHub token or a GitHub App credential.")
        return str(cred.get("name") or f"credential {ref}")
    raise WatchError(400, "kind must be connection (a code-host connection) or vault (a vault credential).")


def create_source(org_id: str, actor_id: str, kind: str, ref: Any, label: str = "") -> Dict[str, Any]:
    """Register one stored credential as a source of deliveries. The secret is returned here, once."""
    from vault_crypto import encrypt_secret

    _init()
    kind = str(kind or "").strip().lower()
    ref = str(ref or "").strip()
    found = _describe_credential(org_id, kind, ref)
    secret = "whsec_" + secrets.token_urlsafe(32)
    source_id = "cws_" + secrets.token_hex(16)
    now = _now()
    with feature_conn() as conn:
        count = conn.execute("SELECT COUNT(*) AS n FROM code_watch_sources WHERE org_id = ?", (org_id,)).fetchone()
        if int(count["n"] or 0) >= 20:
            raise WatchError(400, "An organization can hold up to 20 sources. Remove one first.")
        conn.execute(
            "INSERT INTO code_watch_sources (id, org_id, provider, kind, ref, label, secret_enc, created_by, created_at, "
            "secret_set_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (source_id, org_id, PROVIDER, kind, ref, re.sub(r"\s+", " ", str(label or "").strip())[:80] or found[:80],
             encrypt_secret(secret), str(actor_id or "")[:200], now, now))
        conn.commit()
        row = conn.execute("SELECT * FROM code_watch_sources WHERE org_id = ? AND id = ?", (org_id, source_id)).fetchone()
    return {**_public_source(row), "secret": secret}


def list_sources(org_id: str) -> List[Dict[str, Any]]:
    _init()
    with feature_conn() as conn:
        rows = conn.execute("SELECT * FROM code_watch_sources WHERE org_id = ? ORDER BY created_at", (org_id,)).fetchall()
    return [_public_source(r) for r in rows]


def _source(org_id: str, source_id: str) -> Dict[str, Any]:
    with feature_conn() as conn:
        row = conn.execute("SELECT * FROM code_watch_sources WHERE org_id = ? AND id = ?", (org_id, source_id)).fetchone()
    if not row:
        raise WatchError(404, "No such source on this organization.")
    return dict(row)


def rotate_secret(org_id: str, source_id: str) -> Dict[str, Any]:
    from vault_crypto import encrypt_secret

    _init()
    _source(org_id, source_id)
    secret = "whsec_" + secrets.token_urlsafe(32)
    with feature_conn() as conn:
        conn.execute("UPDATE code_watch_sources SET secret_enc = ?, secret_set_at = ? WHERE org_id = ? AND id = ?",
                     (encrypt_secret(secret), _now(), org_id, source_id))
        conn.commit()
        row = conn.execute("SELECT * FROM code_watch_sources WHERE org_id = ? AND id = ?", (org_id, source_id)).fetchone()
    return {**_public_source(row), "secret": secret}


def remove_source(org_id: str, source_id: str) -> Dict[str, Any]:
    """Remove a source and the repositories registered under it. Stored results stay."""
    _init()
    _source(org_id, source_id)
    with feature_conn() as conn:
        repos = conn.execute("DELETE FROM code_watch_repos WHERE org_id = ? AND source_id = ?", (org_id, source_id))
        conn.execute("DELETE FROM code_watch_sources WHERE org_id = ? AND id = ?", (org_id, source_id))
        conn.commit()
    return {"removed": True, "repositories_removed": int(repos.rowcount or 0)}


def source_for_hook(source_id: str) -> Optional[Dict[str, Any]]:
    """The source a webhook address names, with its secret, whichever organization it belongs to."""
    from vault_crypto import decrypt_secret

    text = str(source_id or "")
    if not re.fullmatch(r"cws_[0-9a-f]{32}", text):
        return None
    _init()
    with _platform_scope("code watch: find the source a webhook address names"):
        with feature_conn() as conn:
            row = conn.execute("SELECT * FROM code_watch_sources WHERE id = ?", (text,)).fetchone()
    if not row:
        return None
    data = dict(row)
    try:
        data["secret"] = decrypt_secret(data.pop("secret_enc"))
    except Exception:
        return None
    return data


def signature_ok(secret: str, body: bytes, header: Any) -> bool:
    """X-Hub-Signature-256 against ``secret``, in constant time. An empty secret matches nothing."""
    got = str(header or "").strip()
    if not secret or not got:
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(got.encode("utf-8"), expected.encode("utf-8"))


# ── The organization's own credential ───────────────────────────────────────────────────────────

def _credential(org_id: str, source: Dict[str, Any], repository: str) -> Dict[str, Any]:
    """A token for one repository from the credential the source names. Never from a request.

    {"token", "api", "app": bool, "installation_id", "base_url", "connection_id", "vault_id"}.
    """
    from services import code_hosts

    if source["kind"] == "connection":
        conn = code_hosts._load(org_id, source["ref"])
        if conn["provider"] != PROVIDER:
            raise code_hosts.CodeHostError(400, "Watching reads GitHub only for now.")
        return {"token": conn["token"], "api": code_hosts._gh_api(conn), "app": False, "installation_id": "",
                "base_url": conn["base_url"], "connection_id": conn["id"], "vault_id": 0}
    import integrations.github_app as github_app

    with org_context(org_id):
        try:
            resolved = github_app.resolve_github_repo_token(int(source["ref"]), repository)
        except Exception as exc:
            raise code_hosts.CodeHostError(502, f"The stored GitHub credential could not be used ({exc.__class__.__name__}).") from None
    if not resolved.get("ok") or not str(resolved.get("token") or "").strip():
        raise code_hosts.CodeHostError(400, "The stored GitHub credential cannot reach this repository: "
                                            + re.sub(r"\s+", " ", str(resolved.get("error") or "no token"))[:200])
    return {"token": str(resolved["token"]), "api": "https://api.github.com",
            "app": str(resolved.get("credential_provider") or "") == "github_app",
            "installation_id": str(int(resolved.get("installation_id") or 0) or ""),
            "base_url": "https://github.com", "connection_id": "", "vault_id": int(source["ref"])}


def _gh(method: str, cred: Dict[str, Any], path: str, body: Any = None, allow: Tuple[int, ...] = ()) -> Tuple[int, Any]:
    """One call to the code host, through code_hosts._http: the outbound destination check, no
    redirect off the host, a bounded answer."""
    from services import code_hosts

    headers = {"Authorization": f"Bearer {cred['token']}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    return code_hosts._http(method, cred["api"] + path, headers, body, allow=allow)


# ── Repositories ────────────────────────────────────────────────────────────────────────────────

def _public_repo(row: Any, settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    d = dict(row)
    out = {"id": d["id"], "source_id": d["source_id"], "provider": d["provider"], "repository": d["repository"],
           "default_branch": d["default_branch"], "watching": bool(int(d["watching"] or 0)),
           "changing": bool(int(d["changing"] or 0)), "block_on_findings": bool(int(d["block_on_findings"] or 0)),
           "github_app": bool(d["installation_id"]), "verified_at": d["verified_at"], "created_by": d["created_by"],
           "created_at": d["created_at"], "updated_at": d["updated_at"]}
    if settings is not None:
        # Both switches have to be on: the organization's and the repository's.
        out["watching_in_effect"] = bool(settings["watching"] and out["watching"])
        out["changing_in_effect"] = bool(settings["changing"] and out["changing"])
    return out


def list_repos(org_id: str) -> List[Dict[str, Any]]:
    _init()
    settings = get_settings(org_id)
    with feature_conn() as conn:
        rows = conn.execute("SELECT * FROM code_watch_repos WHERE org_id = ? ORDER BY repo_key", (org_id,)).fetchall()
    return [_public_repo(r, settings) for r in rows]


def _repo_row(org_id: str, repo_id: str) -> Dict[str, Any]:
    with feature_conn() as conn:
        row = conn.execute("SELECT * FROM code_watch_repos WHERE org_id = ? AND id = ?", (org_id, repo_id)).fetchone()
    if not row:
        raise WatchError(404, "No such repository on this organization.")
    return dict(row)


def repo_by_name(org_id: str, repository: str) -> Optional[Dict[str, Any]]:
    """The registration for owner/name in this organization, or None."""
    _init()
    key = str(repository or "").strip().lower()
    if not key:
        return None
    with feature_conn() as conn:
        row = conn.execute("SELECT * FROM code_watch_repos WHERE org_id = ? AND provider = ? AND repo_key = ?",
                           (org_id, PROVIDER, key)).fetchone()
    return dict(row) if row else None


def _verify_repository(org_id: str, source: Dict[str, Any], repository: str) -> Dict[str, Any]:
    """Ask the host, with the source's credential, what this repository is and whether that
    credential can write to it. This is what ties a repository to an organization."""
    from services import code_hosts

    cred = _credential(org_id, source, repository)
    _status, info = _gh("GET", cred, f"/repos/{repository}")
    if not isinstance(info, dict) or not info.get("id"):
        raise WatchError(400, "The code host did not describe that repository.")
    if not cred["app"]:
        # A personal token reads every public repository there is. Being able to push to it is what
        # says the repository is this organization's to switch on. (A GitHub App token only exists
        # for a repository the App is installed on, which says the same.)
        perms = info.get("permissions") if isinstance(info.get("permissions"), dict) else {}
        if not (perms.get("push") or perms.get("admin") or perms.get("maintain")):
            raise WatchError(400, "The stored token can read that repository but cannot write to it, so it is not "
                                  "this organization's to switch on. Use a token with write access to it.")
    full_name = code_hosts.normalize_repo(PROVIDER, info.get("full_name") or repository)
    return {"repository": full_name, "ext_id": str(info.get("id")), "installation_id": cred["installation_id"],
            "default_branch": str(info.get("default_branch") or "main")[:200]}


def add_repo(org_id: str, actor_id: str, source_id: str, repository: Any, *, watching: bool = False,
             changing: bool = False, block_on_findings: bool = False) -> Dict[str, Any]:
    """Register a repository under a source (verified against the host). Both switches default to off."""
    from services import code_hosts

    _init()
    source = _source(org_id, source_id)
    try:
        name = code_hosts.normalize_repo(PROVIDER, repository)
        seen = _verify_repository(org_id, source, name)
    except code_hosts.CodeHostError as exc:
        raise WatchError(exc.status_code, exc.detail) from None
    now = _now()
    key = seen["repository"].lower()
    with feature_conn() as conn:
        count = conn.execute("SELECT COUNT(*) AS n FROM code_watch_repos WHERE org_id = ?", (org_id,)).fetchone()
        if int(count["n"] or 0) >= 2000:
            raise WatchError(400, "An organization can register up to 2000 repositories.")
        repo_id = "cwr_" + secrets.token_hex(12)
        try:
            with atomic(conn):
                conn.execute(
                    "INSERT INTO code_watch_repos (id, org_id, source_id, provider, repository, repo_key, ext_id, "
                    "installation_id, default_branch, watching, changing, block_on_findings, verified_at, created_by, "
                    "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (repo_id, org_id, source_id, PROVIDER, seen["repository"], key, seen["ext_id"], seen["installation_id"],
                     seen["default_branch"], 1 if watching else 0, 1 if changing else 0, 1 if block_on_findings else 0,
                     now, str(actor_id or "")[:200], now, now))
        except INTEGRITY_ERRORS:
            raise WatchError(409, f"{seen['repository']} is already registered on this organization.") from None
        conn.commit()
        row = conn.execute("SELECT * FROM code_watch_repos WHERE org_id = ? AND id = ?", (org_id, repo_id)).fetchone()
    return _public_repo(row, get_settings(org_id))


def update_repo(org_id: str, repo_id: str, *, watching: Optional[bool] = None, changing: Optional[bool] = None,
                block_on_findings: Optional[bool] = None) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Change a repository's switches. Returns (before, after)."""
    _init()
    before = _public_repo(_repo_row(org_id, repo_id))
    fields: Dict[str, Any] = {}
    for name, value in (("watching", watching), ("changing", changing), ("block_on_findings", block_on_findings)):
        if value is not None:
            fields[name] = 1 if value else 0
    if fields:
        fields["updated_at"] = _now()
        with feature_conn() as conn:
            conn.execute(f"UPDATE code_watch_repos SET {', '.join(c + ' = ?' for c in fields)} WHERE org_id = ? AND id = ?",  # nosec B608  # column names are the three fixed names above; values are bound
                         (*fields.values(), org_id, repo_id))
            conn.commit()
    return before, _public_repo(_repo_row(org_id, repo_id), get_settings(org_id))


def remove_repo(org_id: str, repo_id: str) -> Dict[str, Any]:
    _init()
    row = _repo_row(org_id, repo_id)
    with feature_conn() as conn:
        conn.execute("DELETE FROM code_watch_repos WHERE org_id = ? AND id = ?", (org_id, repo_id))
        conn.commit()
    return _public_repo(row)


# ── Intake: what the webhook does before it answers ─────────────────────────────────────────────

_SHA = re.compile(r"^[0-9a-f]{40,64}$")
_ZERO = re.compile(r"^0+$")
WATCHED_PR_ACTIONS = ("opened", "reopened", "synchronize")


def _ignored(reason: str, **extra: Any) -> Dict[str, Any]:
    return {"queued": False, "reason": reason, **extra}


def _delivery_payload(event: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The few facts a run needs, taken from a delivery whose signature was already checked."""
    repo = payload.get("repository") if isinstance(payload.get("repository"), dict) else {}
    out = {"repo_full_name": str(repo.get("full_name") or "")[:300], "repo_ext_id": str(repo.get("id") or "")[:40],
           "payload_default_branch": str(repo.get("default_branch") or "")[:200]}
    if event == "pull_request":
        action = str(payload.get("action") or "").strip().lower()
        pr = payload.get("pull_request") if isinstance(payload.get("pull_request"), dict) else {}
        head = pr.get("head") if isinstance(pr.get("head"), dict) else {}
        base = pr.get("base") if isinstance(pr.get("base"), dict) else {}
        head_repo = head.get("repo") if isinstance(head.get("repo"), dict) else {}
        try:
            number = int(pr.get("number") or payload.get("number") or 0)
        except (TypeError, ValueError):
            number = 0
        sha = str(head.get("sha") or "").strip().lower()
        if action not in WATCHED_PR_ACTIONS or number < 1 or not _SHA.match(sha):
            return None
        out.update(kind="pull_request", action=action, pr_number=number, head_sha=sha, before_sha="",
                   head_ref=str(head.get("ref") or "")[:200], base_ref=str(base.get("ref") or "")[:200],
                   from_fork=bool(head_repo and str(head_repo.get("id") or "") != out["repo_ext_id"]))
        return out
    if event == "push":
        ref = str(payload.get("ref") or "")
        after = str(payload.get("after") or "").strip().lower()
        before = str(payload.get("before") or "").strip().lower()
        if payload.get("deleted") or not ref.startswith("refs/heads/") or not _SHA.match(after) or _ZERO.match(after):
            return None
        out.update(kind="push", action="push", pr_number=0, head_sha=after,
                   before_sha=before if _SHA.match(before) and not _ZERO.match(before) else "",
                   head_ref=ref[len("refs/heads/"):][:200], base_ref="", from_fork=False)
        return out
    return None


def _match_repo(org_id: str, facts: Dict[str, Any], source_id: str = "", installation_id: str = "") -> Optional[Dict[str, Any]]:
    """The registration a delivery is about: by the host's own repository id, else by name."""
    key = facts["repo_full_name"].lower()
    with feature_conn() as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM code_watch_repos WHERE org_id = ? AND provider = ? AND (ext_id = ? OR repo_key = ?)",
            (org_id, PROVIDER, facts["repo_ext_id"] or "-", key)).fetchall()]
    rows = [r for r in rows if (not source_id or r["source_id"] == source_id)
            and (not installation_id or r["installation_id"] == installation_id)]
    by_id = [r for r in rows if facts["repo_ext_id"] and r["ext_id"] == facts["repo_ext_id"]]
    row = (by_id or [r for r in rows if not r["ext_id"]] or [None])[0]
    if row and by_id and row["repo_key"] != key and key:
        # Renamed on the host: same repository id, new name. Keep the registration pointing at it.
        from services import code_hosts

        try:
            renamed = code_hosts.normalize_repo(PROVIDER, facts["repo_full_name"])
            with feature_conn() as conn:
                with atomic(conn):
                    conn.execute("UPDATE code_watch_repos SET repository = ?, repo_key = ?, updated_at = ? "
                                 "WHERE org_id = ? AND id = ?", (renamed, renamed.lower(), _now(), org_id, row["id"]))
                conn.commit()
            row.update(repository=renamed, repo_key=renamed.lower())
        except (code_hosts.CodeHostError, *INTEGRITY_ERRORS):
            pass
    return row


def orgs_for_installation(installation_id: Any, facts: Dict[str, Any]) -> List[str]:
    """The organizations that registered this repository through this GitHub App installation."""
    text = str(installation_id or "").strip()
    if not re.fullmatch(r"[0-9]{1,20}", text):
        return []
    _init()
    with _platform_scope("code watch: find the organization a GitHub App installation delivery is for"):
        with feature_conn() as conn:
            rows = conn.execute(
                "SELECT DISTINCT org_id FROM code_watch_repos WHERE provider = ? AND installation_id = ? "
                "AND (ext_id = ? OR repo_key = ?)",
                (PROVIDER, text, facts["repo_ext_id"] or "-", facts["repo_full_name"].lower())).fetchall()
    return sorted({str(r["org_id"]) for r in rows})


def accept_delivery(org_id: str, event: str, delivery_id: str, payload: Dict[str, Any], *,
                    source_id: str = "", installation_id: str = "") -> Dict[str, Any]:
    """Decide, quickly, whether a delivery starts a scan. Stores a queued run and returns its id, or
    says why not. Nothing is fetched here.

    The caller has already checked the signature and decided which organization the delivery is for:
    ``source_id`` for a delivery to a source's own address, ``installation_id`` for one that reached
    the server-wide address from a GitHub App.
    """
    _init()
    facts = _delivery_payload(str(event or "").strip().lower(), payload if isinstance(payload, dict) else {})
    if not facts:
        return _ignored("not_a_watched_event")
    settings = get_settings(org_id)
    repo = _match_repo(org_id, facts, source_id=source_id, installation_id=installation_id)
    if not repo:
        return _ignored("repository_not_registered")
    if not (settings["watching"] and int(repo["watching"] or 0)):
        return _ignored("watching_is_off")
    if facts["kind"] == "push" and facts["head_ref"] != (repo["default_branch"] or facts["payload_default_branch"]):
        return _ignored("not_the_default_branch")
    now_dt = _now_dt()
    now = _iso(now_dt)
    delivery = str(delivery_id or "").strip()[:100]
    source_key = source_id or SERVER_SOURCE
    with feature_conn() as conn:
        if delivery:
            try:
                with atomic(conn):
                    conn.execute("INSERT INTO code_watch_deliveries (source_key, delivery_id, org_id, event, received_at) "
                                 "VALUES (?, ?, ?, ?, ?)", (source_key, delivery, org_id, facts["kind"], now))
            except INTEGRITY_ERRORS:
                conn.commit()
                return _ignored("duplicate_delivery")
        if source_id:
            conn.execute("UPDATE code_watch_sources SET last_delivery_at = ? WHERE org_id = ? AND id = ?",
                         (now, org_id, source_id))
        hour_ago = _iso(now_dt - timedelta(hours=1))
        recent = conn.execute("SELECT COUNT(*) AS n FROM code_watch_runs WHERE org_id = ? AND created_at >= ? "
                              "AND kind <> 'ceiling'", (org_id, hour_ago)).fetchone()
        if int(recent["n"] or 0) >= max_runs_per_hour():
            # One stored line an hour says the ceiling was reached; the deliveries past it store nothing.
            marker = f"ceiling:{org_id}:{now[:13]}"
            try:
                with atomic(conn):
                    conn.execute(
                        "INSERT INTO code_watch_runs (id, org_id, repo_id, repository, kind, dedupe_key, status, detail, "
                        "created_at, finished_at) VALUES (?, ?, ?, ?, 'ceiling', ?, 'skipped', ?, ?, ?)",
                        ("cwx_" + secrets.token_hex(12), org_id, repo["id"], repo["repository"], marker,
                         f"More than {max_runs_per_hour()} changes arrived within an hour; the ones past that were "
                         "not scanned.", now, now))
            except INTEGRITY_ERRORS:
                pass
            conn.commit()
            return _ignored("hourly_ceiling")
        run_id = "cwx_" + secrets.token_hex(12)
        dedupe = f"{org_id}:{repo['id']}:{facts['kind']}:{facts['pr_number']}:{facts['head_sha']}"
        try:
            with atomic(conn):
                conn.execute(
                    "INSERT INTO code_watch_runs (id, org_id, repo_id, repository, kind, pr_number, head_sha, before_sha, "
                    "head_ref, base_ref, from_fork, action, delivery_id, dedupe_key, status, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?)",
                    (run_id, org_id, repo["id"], repo["repository"], facts["kind"], facts["pr_number"], facts["head_sha"],
                     facts["before_sha"], facts["head_ref"], facts["base_ref"], 1 if facts["from_fork"] else 0,
                     facts["action"], delivery, dedupe, now))
        except INTEGRITY_ERRORS:
            conn.commit()
            return _ignored("commit_already_scanned")
        conn.commit()
    return {"queued": True, "run_id": run_id, "repository": repo["repository"], "kind": facts["kind"]}


# ── Reading the change ──────────────────────────────────────────────────────────────────────────

def _changed_files(cred: Dict[str, Any], run: Dict[str, Any]) -> Tuple[List[Dict[str, str]], bool]:
    """([{filename, patch}], truncated). Text only: what the host says changed, never a checkout."""
    from services.cicd_gate import language_for

    repo = run["repository"]
    files: List[Dict[str, str]] = []
    truncated = False
    total = 0
    file_cap, byte_cap = max_files(), max_diff_bytes()

    def take(items: Any) -> bool:
        nonlocal total, truncated
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            patch = item.get("patch")
            name = str(item.get("filename") or "")
            if not name or not isinstance(patch, str) or str(item.get("status") or "") == "removed":
                continue
            if not language_for(name):      # nothing to match in it: it does not count against the limits
                continue
            if len(files) >= file_cap:
                truncated = True
                return False
            total += len(patch)
            if total > byte_cap:
                truncated = True
                return False
            files.append({"filename": name, "patch": patch})
        return True

    if run["kind"] == "pull_request":
        # A page past the cap is asked for only to learn whether there was more than was read.
        for page in range(1, max_pages() + 1):
            _status, items = _gh("GET", cred, f"/repos/{repo}/pulls/{int(run['pr_number'])}/files?per_page=100&page={page}")
            if not take(items) or not isinstance(items, list) or len(items) < 100:
                break
        else:
            truncated = True
        return files, truncated
    if run["before_sha"]:
        status, data = _gh("GET", cred, f"/repos/{repo}/compare/{run['before_sha']}...{run['head_sha']}?per_page=100",
                           allow=(404,))
        if status == 200 and isinstance(data, dict):
            take(data.get("files"))
            return files, truncated
    _status, data = _gh("GET", cred, f"/repos/{repo}/commits/{run['head_sha']}")
    take(data.get("files") if isinstance(data, dict) else [])
    return files, truncated


def scan_files(files: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """The existing scanner over each changed file. What is kept of a finding is where it is and
    what Morrow says about it: the matched line itself is not stored."""
    from services.cicd_gate import scan_patch

    out: List[Dict[str, Any]] = []
    for item in files:
        for f in scan_patch(item["filename"], item["patch"]):
            out.append({"file": str(f["file"])[:400], "line": int(f["line"]), "severity": f["severity"],
                        "pattern_id": f["pattern_id"], "description": f["description"], "fix": f["fix"],
                        "lang": f["lang"], "automatic": False, "why_not_automatic": WHY_NOT_AUTOMATIC})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    out.sort(key=lambda f: (order.get(f["severity"], 4), f["file"], f["line"]))
    return out


# ── Writing the result back ─────────────────────────────────────────────────────────────────────

def _counts(findings: List[Dict[str, Any]]) -> Tuple[int, int]:
    return (sum(1 for f in findings if f["severity"] == "critical"), sum(1 for f in findings if f["severity"] == "high"))


def _conclusion(findings: List[Dict[str, Any]], block: bool) -> str:
    critical, high = _counts(findings)
    if not findings:
        return "success"
    return "failure" if block and (critical or high) else "neutral"


def _headline(findings: List[Dict[str, Any]], truncated: bool) -> str:
    critical, high = _counts(findings)
    if not findings:
        text = "No quantum-vulnerable cryptography in this change"
    else:
        text = f"{len(findings)} place{'s' if len(findings) != 1 else ''} in this change use quantum-vulnerable cryptography"
        if critical or high:
            text += f" ({critical} critical, {high} high)"
    return text + (" (large change: only part of it was read)" if truncated else "")


def _finding_lines(findings: List[Dict[str, Any]], limit: int) -> List[str]:
    from services.github_pr_review import md_code

    lines = []
    for f in findings[:limit]:
        lines.append(f"- {md_code(f['file'] + ':' + str(f['line']))} **{f['severity']}**: {f['description']}. "
                     f"Replace it: {f['fix']}.")
    if len(findings) > limit:
        lines.append(f"- and {len(findings) - limit} more, listed in Morrow.")
    return lines


def render_summary(findings: List[Dict[str, Any]], truncated: bool, blocking: bool) -> str:
    """Markdown for the check and the comment. Everything that came from the pull request (a file
    name) goes through md_code; the rest is Morrow's own text."""
    lines = [f"**{_headline(findings, truncated)}.**", ""]
    if findings:
        lines += _finding_lines(findings, MAX_COMMENT_FINDINGS)
        lines += ["", "Morrow read the changed lines and matched them against known patterns; it ran nothing. "
                      "It does not rewrite application code: these are for the author to change, and the next push "
                      "is checked again. A line that is a false match is skipped when it carries `pq_gate_ignore`."]
        lines.append("This check fails while a critical or high finding is in the change." if blocking
                     else "This check is advisory: it does not fail the change.")
    else:
        lines.append("Morrow read the changed lines and matched them against known patterns; it ran nothing.")
    return "\n".join(lines)


def _annotations(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [{"path": f["file"], "start_line": max(1, int(f["line"])), "end_line": max(1, int(f["line"])),
             "annotation_level": "failure" if f["severity"] in ("critical", "high") else "warning",
             "title": f"{f['severity'].capitalize()}: {f['description']}"[:255],
             "message": f"{f['description']}. Replace it: {f['fix']}."} for f in findings[:MAX_ANNOTATIONS]]


def _report_check(cred: Dict[str, Any], run: Dict[str, Any], findings: List[Dict[str, Any]], conclusion: str,
                  summary: str, truncated: bool) -> Tuple[str, str, str]:
    """(reported_as, check_run_id, note). One check per head commit: a Check Run from a GitHub App,
    updated if this commit already has one from Morrow; otherwise a commit status, which a personal
    token can set and which replaces itself under the same context."""
    from services import code_hosts

    repo, sha = run["repository"], run["head_sha"]
    note = ""
    if cred["app"]:
        output = {"title": _headline(findings, truncated)[:255], "summary": summary[:60000]}
        annotations = _annotations(findings)
        if annotations:
            output["annotations"] = annotations
        body = {"name": CHECK_NAME, "head_sha": sha, "status": "completed", "conclusion": conclusion,
                "completed_at": _now(), "output": output}
        with feature_conn() as conn:
            earlier = conn.execute(
                "SELECT check_run_id FROM code_watch_runs WHERE org_id = ? AND repo_id = ? AND head_sha = ? "
                "AND check_run_id <> '' ORDER BY created_at DESC LIMIT 1", (run["org_id"], run["repo_id"], sha)).fetchone()
        try:
            if earlier and re.fullmatch(r"[0-9]+", str(earlier["check_run_id"])):
                _gh("PATCH", cred, f"/repos/{repo}/check-runs/{earlier['check_run_id']}",
                    {k: v for k, v in body.items() if k != "head_sha"})
                return "check_run", str(earlier["check_run_id"]), ""
            _status, made = _gh("POST", cred, f"/repos/{repo}/check-runs", body)
            return "check_run", str((made or {}).get("id") or ""), ""
        except code_hosts.CodeHostError as exc:
            note = f"The Check Run was refused ({exc.detail[:160]}); a commit status was set instead. "
    state = "failure" if conclusion == "failure" else "success"
    description = (_headline(findings, truncated) + ("" if conclusion != "neutral" else " (advisory)"))[:140]
    try:
        _gh("POST", cred, f"/repos/{repo}/statuses/{sha}", {"state": state, "context": STATUS_CONTEXT, "description": description})
        return "commit_status", "", note
    except code_hosts.CodeHostError as exc:
        return "", "", note + f"The result could not be written to the commit ({exc.detail[:160]})."


def _newer_run_exists(run: Dict[str, Any]) -> bool:
    with feature_conn() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM code_watch_runs WHERE org_id = ? AND repo_id = ? AND kind = 'pull_request' "
            "AND pr_number = ? AND id <> ? AND created_at > ?",
            (run["org_id"], run["repo_id"], int(run["pr_number"]), run["id"], run["created_at"])).fetchone()
    return int(row["n"] or 0) > 0


def _report_comment(cred: Dict[str, Any], run: Dict[str, Any], findings: List[Dict[str, Any]], summary: str) -> Tuple[str, str]:
    """(comment_id, note). At most one comment per pull request, edited in place.

    The first run that has something to say claims the pull request's one comment (a row whose key
    is the pull request) and posts it; every later run edits that comment. A pull request that never
    had a finding never gets a comment.
    """
    from services import code_hosts

    if _newer_run_exists(run):
        return "", "A newer push to this pull request is being checked; its result goes in the comment."
    key = (run["org_id"], run["repo_id"], int(run["pr_number"]))
    body = f"{COMMENT_MARKER}\n### Morrow: post-quantum check\n\n{summary}\n\n<sub>Commit {run['head_sha'][:12]}. " \
           "This comment is updated on every push.</sub>"
    with feature_conn() as conn:
        row = conn.execute("SELECT comment_id FROM code_watch_pr_comments WHERE org_id = ? AND repo_id = ? AND pr_number = ?",
                           key).fetchone()
        claimed = False
        if not row and findings:
            try:
                with atomic(conn):
                    conn.execute("INSERT INTO code_watch_pr_comments (org_id, repo_id, pr_number, comment_id, updated_at) "
                                 "VALUES (?, ?, ?, '', ?)", (*key, _now()))
                claimed = True
            except INTEGRITY_ERRORS:
                pass
            conn.commit()
    if not row and not findings:
        return "", ""
    repo = run["repository"]
    if claimed:
        try:
            _status, made = _gh("POST", cred, f"/repos/{repo}/issues/{int(run['pr_number'])}/comments", {"body": body})
            comment_id = str((made or {}).get("id") or "")
        except code_hosts.CodeHostError as exc:
            comment_id = ""
            note = f"The comment could not be posted ({exc.detail[:160]})."
        else:
            note = ""
        with feature_conn() as conn:
            if comment_id:
                conn.execute("UPDATE code_watch_pr_comments SET comment_id = ?, updated_at = ? WHERE org_id = ? AND repo_id = ? "
                             "AND pr_number = ?", (comment_id, _now(), *key))
            else:   # nothing was posted: give the claim back, so a later push can try once more
                conn.execute("DELETE FROM code_watch_pr_comments WHERE org_id = ? AND repo_id = ? AND pr_number = ? "
                             "AND comment_id = ''", key)
            conn.commit()
        return comment_id, note
    comment_id = str((row or {"comment_id": ""})["comment_id"] or "")
    for _ in range(3):
        if comment_id:
            break
        time.sleep(1.0)     # another run for this pull request is posting the comment right now
        with feature_conn() as conn:
            again = conn.execute("SELECT comment_id FROM code_watch_pr_comments WHERE org_id = ? AND repo_id = ? "
                                 "AND pr_number = ?", key).fetchone()
        comment_id = str((again or {"comment_id": ""})["comment_id"] or "")
    if not re.fullmatch(r"[0-9]+", comment_id):
        return "", "Another check of this pull request was posting its comment; this one did not add a second."
    try:
        _gh("PATCH", cred, f"/repos/{repo}/issues/comments/{comment_id}", {"body": body})
    except code_hosts.CodeHostError as exc:
        return comment_id, f"The comment could not be updated ({exc.detail[:160]}); a second one is not posted."
    with feature_conn() as conn:
        conn.execute("UPDATE code_watch_pr_comments SET updated_at = ? WHERE org_id = ? AND repo_id = ? AND pr_number = ?",
                     (_now(), *key))
        conn.commit()
    return comment_id, ""


# ── The work, after the webhook has answered ────────────────────────────────────────────────────

def _finish(run: Dict[str, Any], status: str, **fields: Any) -> Dict[str, Any]:
    fields.update(status=status, finished_at=_now())
    if "detail" in fields:
        fields["detail"] = re.sub(r"\s+", " ", str(fields["detail"] or "")).strip()[:1000]
    with feature_conn() as conn:
        conn.execute(f"UPDATE code_watch_runs SET {', '.join(c + ' = ?' for c in fields)} WHERE org_id = ? AND id = ?",  # nosec B608  # column names are keyword names fixed at the _finish call sites; values are bound
                     (*fields.values(), run["org_id"], run["id"]))
        conn.commit()
    return get_run(run["org_id"], run["id"])


def process_run(run_id: str, org_id: str) -> Dict[str, Any]:
    """Scan one queued run and write the result back. Runs once: a run that is no longer queued
    (another worker has it, or it is done) is left alone, and a failure is stored, not retried."""
    with org_context(org_id):
        return _process_run(str(run_id), str(org_id))


def _process_run(run_id: str, org_id: str) -> Dict[str, Any]:
    from services import code_hosts

    _init()
    with feature_conn() as conn:
        taken = conn.execute("UPDATE code_watch_runs SET status = 'running', started_at = ? WHERE org_id = ? AND id = ? "
                             "AND status = 'queued'", (_now(), org_id, run_id))
        conn.commit()
        row = conn.execute("SELECT * FROM code_watch_runs WHERE org_id = ? AND id = ?", (org_id, run_id)).fetchone()
    if not row:
        return {"ok": False, "reason": "no such run"}
    run = dict(row)
    if int(taken.rowcount or 0) != 1:
        return {"ok": True, "already": True, "status": run["status"]}
    try:
        try:
            repo = _repo_row(org_id, run["repo_id"])
            source = _source(org_id, repo["source_id"])
        except WatchError:
            return _finish(run, "skipped", detail="The repository is no longer registered.")
        if not (get_settings(org_id)["watching"] and int(repo["watching"] or 0)):
            return _finish(run, "skipped", detail="Watching was switched off before this change was read.")
        run["repository"] = repo["repository"]
        cred = _credential(org_id, source, repo["repository"])
        files, truncated = _changed_files(cred, run)
        findings = scan_files(files)
        blocking = bool(int(repo["block_on_findings"] or 0))
        conclusion = _conclusion(findings, blocking)
        summary = render_summary(findings, truncated, blocking)
        reported_as, check_run_id, note = _report_check(cred, run, findings, conclusion, summary, truncated)
        comment_id = ""
        if run["kind"] == "pull_request":
            comment_id, comment_note = _report_comment(cred, run, findings, summary)
            note = (note + " " + comment_note).strip()
        critical, high = _counts(findings)
        return _finish(run, "completed", conclusion=conclusion, findings_total=len(findings), critical_count=critical,
                       high_count=high, files_scanned=len(files), truncated=1 if truncated else 0,
                       findings_json=json.dumps(findings[:MAX_STORED_FINDINGS]), detail=note, reported_as=reported_as,
                       check_run_id=check_run_id, comment_id=comment_id)
    except code_hosts.CodeHostError as exc:
        return _finish(run, "failed", detail=str(exc.detail))
    except Exception as exc:  # stored and left: nothing here is retried
        return _finish(run, "failed", detail=f"The change could not be read ({exc.__class__.__name__}).")


# ── Reading results ─────────────────────────────────────────────────────────────────────────────

def _public_run(row: Any, with_findings: bool = False) -> Dict[str, Any]:
    d = dict(row)
    findings_json = d.pop("findings_json", "[]")
    d.pop("dedupe_key", None)
    d["from_fork"] = bool(int(d.get("from_fork") or 0))
    d["truncated"] = bool(int(d.get("truncated") or 0))
    if with_findings:
        try:
            d["findings"] = json.loads(findings_json or "[]")
        except ValueError:
            d["findings"] = []
    return d


STALE_NOTE = ("This change was accepted and then not read: the server restarted or no worker took it. "
              "It is not read late; the next push is.")


def list_runs(org_id: str, repository: str = "", limit: int = 50) -> List[Dict[str, Any]]:
    """The organization's results, newest first. A change accepted over half an hour ago and never
    read is shown as failed with that reason (a server without a scheduler closes it here)."""
    _init()
    limit = max(1, min(int(limit or 50), 500))
    now_dt = _now_dt()
    with feature_conn() as conn:
        conn.execute("UPDATE code_watch_runs SET status = 'failed', finished_at = ?, detail = ? WHERE org_id = ? "
                     "AND status IN ('queued', 'running') AND created_at < ?",
                     (_iso(now_dt), STALE_NOTE, org_id, _iso(now_dt - timedelta(minutes=30))))
        conn.commit()
        if str(repository or "").strip():
            rows = conn.execute("SELECT * FROM code_watch_runs WHERE org_id = ? AND LOWER(repository) = ? "
                                "ORDER BY created_at DESC, id DESC LIMIT ?",
                                (org_id, str(repository).strip().lower(), limit)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM code_watch_runs WHERE org_id = ? ORDER BY created_at DESC, id DESC LIMIT ?",
                                (org_id, limit)).fetchall()
    return [_public_run(r) for r in rows]


def get_run(org_id: str, run_id: str) -> Dict[str, Any]:
    _init()
    with feature_conn() as conn:
        row = conn.execute("SELECT * FROM code_watch_runs WHERE org_id = ? AND id = ?", (org_id, run_id)).fetchone()
    if not row:
        raise WatchError(404, "No such result on this organization.")
    return _public_run(row, with_findings=True)


def prune(days: int = 14, stale_minutes: int = 30) -> Dict[str, int]:
    """Housekeeping, called from the scheduled tick.

    Forgets delivery ids older than ``days`` (a redelivery that late is scanned again, and is still
    stopped by the commit it names). A change that was accepted and then never read, because the
    server restarted or no worker took it, is marked failed with that reason: it is not run late.
    """
    _init()
    now_dt = _now_dt()
    cutoff = _iso(now_dt - timedelta(days=max(1, int(days))))
    stale = _iso(now_dt - timedelta(minutes=max(5, int(stale_minutes))))
    with _platform_scope("code watch: forget old delivery ids and close changes that were never read"):
        with feature_conn() as conn:
            cur = conn.execute("DELETE FROM code_watch_deliveries WHERE received_at < ?", (cutoff,))
            lost = conn.execute(
                "UPDATE code_watch_runs SET status = 'failed', finished_at = ?, detail = ? "
                "WHERE status IN ('queued', 'running') AND created_at < ?",
                (_iso(now_dt), STALE_NOTE, stale))
            conn.commit()
    return {"deliveries_forgotten": int(cur.rowcount or 0), "runs_closed": int(lost.rowcount or 0)}
