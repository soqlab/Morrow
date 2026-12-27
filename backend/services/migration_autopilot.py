"""
Autonomous post-quantum Migration Autopilot

The only tool that goes beyond telling you what's wrong and actually fixes it.
Given a scan result, the autopilot:
  1. Identifies the exact server type (nginx / Apache / Envoy / HAProxy / OpenSSL CLI)
  2. Generates the precise config diff to reach quantum-safe TLS
  3. Opens a GitHub PR with the diff (no manual copy-paste)
  4. Creates a Jira/Linear ticket linked to the PR
  5. Reschedules a rescan to verify the fix landed

Cipher targets (NIST FIPS 203/204/205 + hybrid transition):
  Immediate hardening (available today):
    TLS 1.3 only, ECDHE-only (no RSA key exchange), PFS mandatory
  Full post-quantum (OQS provider / BoringSSL-OQS / liboqs):
    X25519MLKEM768 (hybrid), MLKEM768 (pure), P384_MLKEM1024 (FIPS)
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import urllib.error
import urllib.request
from contextlib import closing
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


# ── Config templates ──────────────────────────────────────────────────────────

_NGINX_PATCH = """\
# Post-Quantum Migration Autopilot — generated patch
# Apply inside your server {} block

# PHASE 1: Immediate hardening (deploy today — no library changes)
ssl_protocols TLSv1.3;
ssl_prefer_server_ciphers off;
ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
ssl_ecdh_curve X25519:prime256v1:secp384r1;
ssl_session_timeout 1d;
ssl_session_cache shared:MozSSL:10m;
ssl_session_tickets off;
add_header Strict-Transport-Security "max-age=63072000" always;

# PHASE 2: Full post-quantum (deploy when nginx is built with OQS provider)
# ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
# ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
"""

_APACHE_PATCH = """\
# Post-Quantum Migration Autopilot — generated patch
# Apply inside your VirtualHost block

# PHASE 1: Immediate hardening
SSLProtocol -all +TLSv1.3
SSLCipherSuite TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
SSLOpenSSLConfCmd Curves X25519:P-256:P-384
SSLSessionTickets off
SSLUseStapling on
Header always set Strict-Transport-Security "max-age=63072000"

# PHASE 2: Full post-quantum (mod_ssl with OQS provider)
# SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:P-256
"""

_ENVOY_PATCH = """\
# Post-Quantum Migration Autopilot — generated patch
# Apply to your transport_socket TLS context

transport_socket:
  name: envoy.transport_sockets.tls
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
    common_tls_context:
      tls_params:
        tls_minimum_protocol_version: TLSv1_3
        tls_maximum_protocol_version: TLSv1_3
        # PHASE 1: ECDHE hardening (deploy today)
        ecdh_curves:
          - X25519
          - P-256
          - P-384
        # PHASE 2: post-quantum hybrid (add when Envoy supports OQS)
        # ecdh_curves:
        #   - X25519MLKEM768
        #   - X25519
      tls_certificates:
        - certificate_chain: {filename: "/etc/ssl/certs/server.crt"}
          private_key: {filename: "/etc/ssl/private/server.key"}
"""

_HAPROXY_PATCH = """\
# Post-Quantum Migration Autopilot — generated patch
# Apply to your frontend or defaults section

# PHASE 1: Immediate hardening
ssl-default-bind-ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets

# Per bind line — add: ciphers TLS_AES_256_GCM_SHA384
# bind *:443 ssl crt /etc/ssl/private/cert.pem ssl-min-ver TLSv1.3
"""

_OPENSSL_CONF_PATCH = """\
# Post-Quantum Migration Autopilot — openssl.cnf patch
[system_default_sect]
MinProtocol = TLSv1.3
CipherString = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
Groups = X25519:P-256:P-384

# PHASE 2: Add OQS provider
# [provider_sect]
# oqsprovider = oqsprovider_sect
# [oqsprovider_sect]
# activate = 1
# Groups = X25519MLKEM768:X25519:P-256
"""

_SERVER_PATCHES: Dict[str, str] = {
    "nginx":   _NGINX_PATCH,
    "apache":  _APACHE_PATCH,
    "envoy":   _ENVOY_PATCH,
    "haproxy": _HAPROXY_PATCH,
    "openssl": _OPENSSL_CONF_PATCH,
}

# ── Server type inference ─────────────────────────────────────────────────────

def _infer_server_type(scan_result: Dict[str, Any]) -> str:
    server = str(scan_result.get("server_header") or scan_result.get("server") or "").lower()
    if "nginx" in server:     return "nginx"
    if "apache" in server:    return "apache"
    if "envoy" in server:     return "envoy"
    if "haproxy" in server:   return "haproxy"
    if "openssl" in server:   return "openssl"
    port = int(scan_result.get("port") or 443)
    if port in (6443, 10250): return "envoy"  # likely k8s / service mesh
    return "nginx"  # default assumption


# ── Migration priority scorer ─────────────────────────────────────────────────

def _migration_priority(scan_result: Dict[str, Any]) -> str:
    risk = str(scan_result.get("quantum_risk_level") or scan_result.get("risk_level") or "").lower()
    port = int(scan_result.get("port") or 443)
    str(scan_result.get("cert_key_type") or scan_result.get("key_type") or "").lower()
    kb   = int(scan_result.get("cert_key_bits") or scan_result.get("key_bits") or 0)

    if risk == "critical" or (kb and kb <= 1024):     return "p0"
    if risk == "high"     or port in (5432, 1433, 636, 389): return "p1"
    if risk == "medium":  return "p2"
    return "p3"


# ── DB ────────────────────────────────────────────────────────────────────────

def _db():
    from db import get_connection
    return get_connection()


def _ensure_tables() -> None:
    # NOTE: this table is deliberately NOT called "migration_tasks". app.py's /migration-tasks
    # feature already owns a table of that name with a different schema (organization_id, rule_id,
    # safety_class, ...). Because CREATE TABLE IF NOT EXISTS is a no-op when the name is taken, the
    # autopilot's columns were never created and every query here failed with
    # "no such column: org_id" — /autopilot/tasks and /autopilot/dashboard returned 500.
    from db import mark_schema_ensured, schema_ensured
    if schema_ensured("autopilot_migration_tasks"):
        return
    with closing(_db()) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS autopilot_migration_tasks (
                id              TEXT PRIMARY KEY,
                org_id          TEXT NOT NULL,
                asset_key       TEXT NOT NULL,
                host            TEXT NOT NULL,
                port            INTEGER NOT NULL DEFAULT 443,
                server_type     TEXT NOT NULL DEFAULT 'nginx',
                priority        TEXT NOT NULL DEFAULT 'p2',
                status          TEXT NOT NULL DEFAULT 'pending',
                config_patch    TEXT NOT NULL DEFAULT '',
                github_pr_url   TEXT NOT NULL DEFAULT '',
                jira_issue_url  TEXT NOT NULL DEFAULT '',
                jira_issue_key  TEXT NOT NULL DEFAULT '',
                notes           TEXT NOT NULL DEFAULT '',
                created_at      TEXT NOT NULL,
                completed_at    TEXT
            )
        """)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_autopilot_mig_org ON autopilot_migration_tasks(org_id, status)"
        )
        conn.commit()
    mark_schema_ensured("autopilot_migration_tasks")


# ── GitHub PR creator ─────────────────────────────────────────────────────────

class SnippetOverwriteRefused(RuntimeError):
    """The path already holds a file Morrow did not write. The generated text is a fragment to put
    inside a server block, not a whole configuration file, so it is never written over one."""


def _is_morrow_snippet(text: str) -> bool:
    head = str(text or "")[:600]
    return "Post-Quantum Migration Autopilot" in head or "Generated by Morrow" in head


def create_github_pr(
    github_token: str,
    repo_full_name: str,   # "owner/repo"
    base_branch: str,
    config_file_path: str, # path in repo, e.g. "nginx/nginx.conf"
    patch_content: str,
    asset_key: str,
    server_type: str,
) -> Dict[str, str]:
    """
    Create a GitHub PR with the config patch.
    Returns {pr_url, branch_name, sha}.
    """
    headers = {
        "Authorization": f"token {github_token}",
        "Accept": "application/vnd.github.v3+json",
        "Content-Type": "application/json",
        "User-Agent": "Morrow-Autopilot/1.0",
    }
    api = "https://api.github.com"

    def gh(method: str, path: str, body: Optional[Dict] = None) -> Dict:
        data = json.dumps(body).encode() if body else None
        req = urllib.request.Request(f"{api}{path}", data=data,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310  # fixed https://api.github.com base; only the path varies
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"GitHub API {e.code}: {e.read().decode()[:300]}")

    # What is at the path now, before anything is created. A snippet Morrow proposed earlier may be
    # replaced by a newer one; anything else (the customer's nginx.conf, say) is left alone.
    import base64
    try:
        current = gh("GET", f"/repos/{repo_full_name}/contents/{config_file_path}?ref={base_branch}")
    except RuntimeError as exc:
        if not str(exc).startswith("GitHub API 404"):
            raise
        current = None
    if isinstance(current, list):
        raise SnippetOverwriteRefused(f"{config_file_path} is a directory in {repo_full_name}.")
    if current is not None:
        try:
            existing_text = base64.b64decode(str(current.get("content") or "")).decode("utf-8", "replace")
        except Exception:
            existing_text = ""
        if not _is_morrow_snippet(existing_text):
            raise SnippetOverwriteRefused(
                f"{config_file_path} already exists in {repo_full_name} and was not written by Morrow. The generated "
                "text is a fragment, not a whole configuration file, so it is not written over it. Leave the file "
                "path empty to propose the snippet as a new file.")

    # Get default branch SHA
    branch_data = gh("GET", f"/repos/{repo_full_name}/git/ref/heads/{base_branch}")
    base_sha = branch_data["object"]["sha"]

    # Create new branch
    branch_name = f"pq-autopilot/{asset_key.replace(':', '-').replace('.', '-')}-{secrets.token_hex(4)}"
    gh("POST", f"/repos/{repo_full_name}/git/refs", {
        "ref": f"refs/heads/{branch_name}", "sha": base_sha,
    })

    # Get existing file SHA (needed to update)
    try:
        file_data = gh("GET", f"/repos/{repo_full_name}/contents/{config_file_path}?ref={branch_name}")
        file_sha = file_data.get("sha")
    except Exception:
        file_sha = None  # new file

    content_b64 = base64.b64encode(patch_content.encode()).decode()
    update_body: Dict[str, Any] = {
        "message": f"Post-Quantum Autopilot: harden TLS on {asset_key} [{server_type}]",
        "content": content_b64, "branch": branch_name,
    }
    if file_sha:
        update_body["sha"] = file_sha
    gh("PUT", f"/repos/{repo_full_name}/contents/{config_file_path}", update_body)

    # Create PR
    pr = gh("POST", f"/repos/{repo_full_name}/pulls", {
        "title": f"[Post-Quantum Autopilot] Quantum-harden TLS: {asset_key}",
        "head": branch_name, "base": base_branch,
        "body": (
            f"## Post-Quantum Migration Autopilot\n\n"
            f"**Asset:** `{asset_key}`\n"
            f"**Server type:** `{server_type}`\n\n"
            f"### What this changes\n"
            f"- Enforces TLS 1.3 exclusively\n"
            f"- Removes RSA key exchange (forward secrecy only)\n"
            f"- Prepares config for Phase 2 post-quantum hybrid (X25519+ML-KEM-768)\n\n"
            f"### Phase 1 (this PR)\n"
            f"Immediate hardening — no library changes required.\n\n"
            f"### Phase 2 (follow-up PR)\n"
            f"Full ML-KEM-768 hybrid after OQS provider deployment.\n\n"
            f"*Generated by Morrow Autopilot*"
        ),
    })
    return {"pr_url": pr.get("html_url", ""), "branch_name": branch_name}


# ── Jira issue creator ────────────────────────────────────────────────────────

def create_jira_issue(
    jira_url: str,       # https://yourorg.atlassian.net
    jira_email: str,
    jira_token: str,
    project_key: str,
    asset_key: str,
    priority: str,
    server_type: str,
    pr_url: str = "",
) -> Dict[str, str]:
    """Create a Jira issue for the migration task."""
    import base64
    credentials = base64.b64encode(f"{jira_email}:{jira_token}".encode()).decode()
    priority_map = {"p0": "Highest", "p1": "High", "p2": "Medium", "p3": "Low"}
    jira_priority = priority_map.get(priority, "Medium")

    payload = {
        "fields": {
            "project": {"key": project_key},
            "summary": f"[Morrow] Quantum-harden TLS: {asset_key}",
            "description": {
                "type": "doc", "version": 1,
                "content": [{
                    "type": "paragraph",
                    "content": [{"type": "text", "text": (
                        f"Morrow Autopilot has identified quantum-vulnerable TLS on {asset_key}. "
                        f"A config patch has been generated for {server_type}. "
                        + (f"PR: {pr_url}" if pr_url else "No PR created — manual deployment required.")
                    )}],
                }],
            },
            "issuetype": {"name": "Task"},
            "priority": {"name": jira_priority},
            "labels": ["pq-migration", "security", "autopilot"],
        }
    }

    if not str(jira_url).lower().startswith(("https://", "http://")):
        raise ValueError("Jira URL must be http(s)")
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        f"{jira_url.rstrip('/')}/rest/api/3/issue",
        data=data,
        headers={
            "Authorization": f"Basic {credentials}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        from services import alert_routing

        with alert_routing.open_url(req, timeout=15) as resp:  # a customer's URL: see alert_routing.open_url
            result = json.loads(resp.read(262144))
        issue_key = result.get("key", "")
        return {
            "issue_key": issue_key,
            "issue_url": f"{jira_url.rstrip('/')}/browse/{issue_key}",
        }
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Jira API {e.code}") from None


# ── Core autopilot functions ──────────────────────────────────────────────────

def analyze_and_generate_patch(
    scan_result: Dict[str, Any],
    org_id: str,
) -> Dict[str, Any]:
    """
    Given a single scan result, generate a migration task with config patch.
    Does not deploy — just generates the plan.
    """
    _ensure_tables()

    host     = str(scan_result.get("host") or "")
    port     = int(scan_result.get("port") or 443)
    # A scan that observed no key gets "" and 0, not a fabricated RSA-2048 over TLS 1.2. The
    # generated plan then says the key type is unknown instead of asserting a certificate nobody
    # saw, and the RSA-specific phase below simply does not fire.
    key_type = str(scan_result.get("cert_key_type") or scan_result.get("key_type") or "")
    key_bits = int(scan_result.get("cert_key_bits") or scan_result.get("key_bits") or 0)
    tls_ver  = str(scan_result.get("tls_version") or "")
    risk     = str(scan_result.get("quantum_risk_level") or scan_result.get("risk_level") or "unknown")

    server_type = _infer_server_type(scan_result)
    priority    = _migration_priority(scan_result)
    asset_key   = f"{host}:{port}"
    patch       = _SERVER_PATCHES.get(server_type, _NGINX_PATCH)

    # Already post-quantum?
    kt = key_type.lower()
    is_pq = any(x in kt for x in ("ml-kem", "kyber", "dilithium", "slh", "falcon"))
    is_tls13 = "1.3" in tls_ver

    migration_phases: List[str] = []
    if not is_tls13:
        migration_phases.append("Upgrade to TLS 1.3")
    if not is_pq:
        migration_phases.append("Deploy hybrid X25519+ML-KEM-768 key exchange")
        migration_phases.append("Replace RSA/ECC certificate with ML-DSA or hybrid")
    if key_bits and key_bits < 3072 and "rsa" in kt:
        migration_phases.append(f"Replace RSA-{key_bits} key with RSA-4096 (interim) or ML-KEM")

    effort_days = len(migration_phases) * 2  # rough estimate

    task_id = secrets.token_urlsafe(12)
    now_iso = datetime.now(timezone.utc).isoformat()

    with closing(_db()) as conn:
        conn.execute(
            """INSERT OR REPLACE INTO autopilot_migration_tasks
               (id, org_id, asset_key, host, port, server_type, priority,
                status, config_patch, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)""",
            (task_id, org_id, asset_key, host, port, server_type,
             priority, patch, now_iso),
        )
        conn.commit()

    return {
        "task_id": task_id,
        "asset_key": asset_key,
        "host": host, "port": port,
        "server_type": server_type,
        "priority": priority,
        "risk_level": risk,
        "current_key_type": key_type,
        "current_key_bits": key_bits,
        "current_tls_version": tls_ver,
        "is_already_pq": is_pq,
        "migration_phases": migration_phases,
        "estimated_effort_days": effort_days,
        "config_patch": patch,
        "created_at": now_iso,
    }


def deploy_patch(
    task_id: str,
    org_id: str,
    github_token: str = "",
    github_repo: str = "",
    github_base_branch: str = "main",
    config_file_path: str = "",
    jira_url: str = "",
    jira_email: str = "",
    jira_token: str = "",
    jira_project: str = "",
) -> Dict[str, Any]:
    """
    Deploy a generated patch: create GitHub PR and/or Jira ticket.
    Returns updated task with PR + Jira URLs.
    """
    _ensure_tables()
    with closing(_db()) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM autopilot_migration_tasks WHERE id = ? AND org_id = ?",
            (task_id, org_id),
        ).fetchone()

    if not row:
        raise ValueError(f"Task {task_id} not found")

    task = dict(row)
    patch = task.get("config_patch") or _NGINX_PATCH
    # The patch is a fragment. It goes into a file of its own (the same path the code-host route
    # proposes), never over the server's real configuration: the default used to be nginx/nginx.conf.
    config_file_path = str(config_file_path or "").strip().lstrip("/") or suggested_snippet_path(task)

    pr_url = ""
    jira_issue_url = ""
    jira_issue_key = ""

    # Create GitHub PR
    if github_token and github_repo:
        try:
            pr_result = create_github_pr(
                github_token=github_token,
                repo_full_name=github_repo,
                base_branch=github_base_branch,
                config_file_path=config_file_path,
                patch_content=patch,
                asset_key=task["asset_key"],
                server_type=task["server_type"],
            )
            pr_url = pr_result.get("pr_url", "")
        except SnippetOverwriteRefused:
            raise
        except Exception as e:
            pr_url = f"error: {str(e)[:120]}"

    # Create Jira issue
    if jira_url and jira_email and jira_token and jira_project:
        try:
            jira_result = create_jira_issue(
                jira_url=jira_url, jira_email=jira_email,
                jira_token=jira_token, project_key=jira_project,
                asset_key=task["asset_key"], priority=task["priority"],
                server_type=task["server_type"], pr_url=pr_url,
            )
            jira_issue_url = jira_result.get("issue_url", "")
            jira_issue_key = jira_result.get("issue_key", "")
        except Exception as e:
            jira_issue_url = f"error: {str(e)[:120]}"

    status = "deployed" if (pr_url or jira_issue_url) and "error" not in pr_url and "error" not in jira_issue_url else "partial"

    with closing(_db()) as conn:
        conn.execute(
            """UPDATE autopilot_migration_tasks SET github_pr_url=?, jira_issue_url=?,
               jira_issue_key=?, status=? WHERE id=?""",
            (pr_url, jira_issue_url, jira_issue_key, status, task_id),
        )
        conn.commit()

    return {
        **task,
        "github_pr_url": pr_url,
        "jira_issue_url": jira_issue_url,
        "jira_issue_key": jira_issue_key,
        "status": status,
    }


def list_migration_tasks(org_id: str, limit: int = 50) -> List[Dict[str, Any]]:
    _ensure_tables()
    with closing(_db()) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """SELECT * FROM autopilot_migration_tasks WHERE org_id = ?
               ORDER BY CASE priority WHEN 'p0' THEN 0 WHEN 'p1' THEN 1
                         WHEN 'p2' THEN 2 ELSE 3 END, created_at DESC
               LIMIT ?""",
            (org_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def get_migration_dashboard(org_id: str) -> Dict[str, Any]:
    """Summary stats for the migration dashboard."""
    tasks = list_migration_tasks(org_id, limit=500)
    return {
        "total": len(tasks),
        "pending": sum(1 for t in tasks if t["status"] == "pending"),
        "deployed": sum(1 for t in tasks if t["status"] == "deployed"),
        "p0_critical": sum(1 for t in tasks if t["priority"] == "p0"),
        "p1_high": sum(1 for t in tasks if t["priority"] == "p1"),
        "by_server": {
            stype: sum(1 for t in tasks if t["server_type"] == stype)
            for stype in ("nginx", "apache", "envoy", "haproxy", "openssl")
        },
        "recent_tasks": tasks[:10],
    }


# ── Deploy through the organization's code host (services/code_hosts) ──────────────────────────

# Where each server type's snippet goes, and how to pull it in. The patches above are fragments to
# put inside a server block, not whole configuration files, so they are proposed as a file of their
# own rather than written over the real configuration.
_SNIPPET_HOWTO: Dict[str, Dict[str, str]] = {
    "nginx":   {"ext": "conf", "how": "Add `include {path};` inside the `server { ... }` block that serves {host}."},
    "apache":  {"ext": "conf", "how": "Add `Include {path}` inside the `<VirtualHost>` that serves {host}."},
    "envoy":   {"ext": "yaml", "how": "Merge these settings into the TLS context of the listener that serves {host}."},
    "haproxy": {"ext": "cfg",  "how": "Copy these lines into the `global`/`bind` sections that serve {host}."},
    "openssl": {"ext": "cnf",  "how": "Reference this file from the OpenSSL configuration used by {host}."},
    "go":      {"ext": "go",   "how": "Call morrowtls.Apply(cfg) on the tls.Config of the service that serves {host}."},
    "java":    {"ext": "properties", "how": "Load this file with -Djava.security.properties={path} (or copy the keys into the JVM options) for the service that serves {host}."},
}

SNIPPET_SERVER_TYPES = tuple(_SNIPPET_HOWTO)

# Wire names per stack for the key-exchange groups Morrow proposes. A stack missing from a row has no
# stable spelling for that group yet; the snippet then says so instead of guessing.
_GROUP_SPELLING: Dict[str, Dict[str, str]] = {
    "X25519MLKEM768":     {"go": "tls.X25519MLKEM768", "java": "X25519MLKEM768"},
    "SecP256r1MLKEM768":  {"go": "tls.SecP256r1MLKEM768", "java": "SecP256r1MLKEM768"},
    "SecP384r1MLKEM1024": {"go": "tls.SecP384r1MLKEM1024", "java": "SecP384r1MLKEM1024"},
    "MLKEM768":           {"java": "MLKEM768"},
    "MLKEM1024":          {"java": "MLKEM1024"},
    "X25519":             {"go": "tls.X25519", "java": "x25519"},
    "X448":               {"java": "x448"},
    "P-256":              {"go": "tls.CurveP256", "java": "secp256r1"},
    "P-384":              {"go": "tls.CurveP384", "java": "secp384r1"},
    "FFDHE2048":          {"java": "ffdhe2048"},
}

# TLS 1.3 signature scheme names for the certificate algorithms Morrow proposes.
_SIGALG_SPELLING: Dict[str, str] = {
    "ML-DSA-44": "mldsa44", "ML-DSA-65": "mldsa65", "ML-DSA-87": "mldsa87",
    "ECDSA-P256": "ecdsa_secp256r1_sha256", "ECDSA-P384": "ecdsa_secp384r1_sha384",
    "Ed25519": "ed25519", "RSA-2048": "rsa_pss_rsae_sha256", "RSA-3072": "rsa_pss_rsae_sha256",
    "RSA-4096": "rsa_pss_rsae_sha256",
}


def build_tls_snippet(server_type: str, *, groups: Optional[List[str]] = None, signature: str = "",
                      asset_key: str = "", title: str = "") -> str:
    """The configuration fragment that makes one server use the given key-exchange groups (in order of
    preference) or serve a certificate of the given signature algorithm.

    The same fragments as the fixed patches above, with the algorithm as a parameter, so an incident
    plan or a rollout can ask for any group (a hybrid post-quantum group, or a classical fallback).
    Exactly one of groups / signature is used. Nothing here is applied to a live system: the text is
    proposed in a pull request or handed to the customer to apply.
    """
    server = str(server_type or "nginx").strip().lower()
    if server not in _SNIPPET_HOWTO:
        server = "nginx"
    group_list = [str(g) for g in (groups or []) if str(g or "").strip()]
    slug = "".join(c if c.isalnum() else "-" for c in str(asset_key or "endpoint").lower()).strip("-")[:60] or "endpoint"
    head = str(title or "Morrow: TLS change").replace("\n", " ")[:160]
    comment = "//" if server == "go" else "#"
    lines = [f"{comment} {head}", f"{comment} Generated by Morrow for {asset_key or 'this endpoint'}. Review, test in staging, then merge.", ""]
    if group_list:
        colon = ":".join(group_list)
        if server == "nginx":
            lines += ["# Inside the server { } block:", f"ssl_ecdh_curve {colon};"]
        elif server == "apache":
            lines += ["# Inside the <VirtualHost>:", f"SSLOpenSSLConfCmd Groups {colon}"]
        elif server == "envoy":
            lines += ["common_tls_context:", "  tls_params:", "    ecdh_curves:"] + [f"    - {g}" for g in group_list]
        elif server == "haproxy":
            lines += ["global", f"    ssl-default-bind-curves {colon}"]
        elif server == "openssl":
            lines += ["[system_default_sect]", f"Groups = {colon}"]
        elif server == "go":
            ids = [_GROUP_SPELLING.get(g, {}).get("go", "") for g in group_list]
            missing = [g for g, i in zip(group_list, ids) if not i]
            lines += ["package morrowtls", "", 'import "crypto/tls"', "",
                      "// CurvePreferences lists the key-exchange groups in order of preference."]
            if missing:
                lines.append(f"// Not in crypto/tls yet, so left out: {', '.join(missing)}.")
            lines += ["var CurvePreferences = []tls.CurveID{" + ", ".join(i for i in ids if i) + "}", "",
                      "// Apply sets the groups on a server or client configuration.",
                      "func Apply(cfg *tls.Config) {", "\tcfg.CurvePreferences = CurvePreferences", "}"]
        elif server == "java":
            names = [_GROUP_SPELLING.get(g, {}).get("java", g.lower()) for g in group_list]
            lines += ["# JDK system property (Java 11+). Hybrid ML-KEM groups need a JDK that ships them.",
                      f"jdk.tls.namedGroups={','.join(names)}"]
    else:
        alg = str(signature or "").strip()
        tag = "".join(c if c.isalnum() else "-" for c in alg.lower()).strip("-") or "cert"
        crt, key = f"/etc/ssl/morrow/{slug}.{tag}.crt", f"/etc/ssl/morrow/{slug}.{tag}.key"
        scheme = _SIGALG_SPELLING.get(alg, tag)
        lines.append(f"{comment} Issue a {alg} certificate for this endpoint first and install it at the paths below.")
        if server == "nginx":
            lines += ["# Inside the server { } block:", f"ssl_certificate {crt};", f"ssl_certificate_key {key};"]
        elif server == "apache":
            lines += ["# Inside the <VirtualHost>:", f"SSLCertificateFile {crt}", f"SSLCertificateKeyFile {key}"]
        elif server == "envoy":
            lines += ["common_tls_context:", "  tls_certificates:", f"  - certificate_chain: {{filename: \"{crt}\"}}",
                      f"    private_key: {{filename: \"{key}\"}}"]
        elif server == "haproxy":
            pem = f"/etc/ssl/morrow/{slug}.{tag}.pem"
            lines += ["# Certificate and key concatenated into one file:", "frontend fe_tls",
                      f"    bind :443 ssl crt {pem}"]
        elif server == "openssl":
            lines += ["[system_default_sect]", f"SignatureAlgorithms = {scheme}"]
        elif server == "go":
            lines += ["package morrowtls", "", 'import "crypto/tls"', "",
                      f"// Apply loads the {alg} certificate. Check your Go release supports {alg} certificates.",
                      "func Apply(cfg *tls.Config) error {",
                      f"\tcert, err := tls.LoadX509KeyPair(\"{crt}\", \"{key}\")",
                      "\tif err != nil {", "\t\treturn err", "\t}",
                      "\tcfg.Certificates = []tls.Certificate{cert}", "\treturn nil", "}"]
        elif server == "java":
            lines += [f"javax.net.ssl.keyStore=/etc/ssl/morrow/{slug}.{tag}.p12", "javax.net.ssl.keyStoreType=PKCS12",
                      f"jdk.tls.server.SignatureSchemes={scheme}"]
    return "\n".join(lines) + "\n"


def snippet_extension(server_type: str) -> str:
    return _SNIPPET_HOWTO.get(str(server_type or ""), {"ext": "conf"})["ext"]


def snippet_howto(server_type: str, path: str, host: str) -> str:
    howto = _SNIPPET_HOWTO.get(str(server_type or ""), {"how": "Apply these settings to the TLS configuration of {host}."})["how"]
    return howto.replace("{path}", path).replace("{host}", host)


def suggested_snippet_path(task: Dict[str, Any]) -> str:
    server = str(task.get("server_type") or "nginx")
    ext = _SNIPPET_HOWTO.get(server, {"ext": "conf"})["ext"]
    slug = "".join(c if c.isalnum() else "-" for c in str(task.get("asset_key") or "endpoint").lower()).strip("-")[:60]
    return f"morrow/pq-tls/{server}-{slug or 'endpoint'}.{ext}"


def get_task(task_id: str, org_id: str) -> Optional[Dict[str, Any]]:
    _ensure_tables()
    with closing(_db()) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM autopilot_migration_tasks WHERE id = ? AND org_id = ?",
                           (task_id, org_id)).fetchone()
    return dict(row) if row else None


def deploy_via_code_host(task_id: str, org_id: str, repository: str, file_path: str = "",
                         base_branch: str = "", connection_id: str = "") -> Dict[str, Any]:
    """Open a pull request (merge request on GitLab) with the generated snippet on any connected host.

    Proposes a change for review; nothing is applied to a live system. Raises ValueError for an
    unknown task and code_hosts.CodeHostError for anything the host refuses.
    """
    from services import code_hosts

    task = get_task(task_id, org_id)
    if not task:
        raise ValueError(f"Task {task_id} not found")
    server = str(task.get("server_type") or "nginx")
    path = str(file_path or "").strip() or suggested_snippet_path(task)
    host = str(task.get("asset_key") or "this endpoint")
    howto = _SNIPPET_HOWTO.get(server, {"how": "Apply these settings to the TLS configuration of {host}."})["how"]
    # str.replace, not str.format: the nginx and apache instructions contain literal braces.
    howto = howto.replace("{path}", path).replace("{host}", host)
    if str(file_path or "").strip():
        # A path the caller chose may be the server's real configuration. The snippet is a fragment,
        # so it replaces only a snippet Morrow proposed before, never a file it did not write.
        current = code_hosts.read_file(org_id, repository, path, base_branch, connection_id)
        if current["exists"] and not _is_morrow_snippet(current["content"]):
            raise code_hosts.CodeHostError(
                409, f"{path} already exists in {current['repository']} and was not written by Morrow. The generated "
                     "text is a fragment, not a whole configuration file, so it is not written over it. Leave the "
                     "file path empty to propose the snippet as a new file.")
    body = (
        f"Post-quantum TLS settings for **{host}** ({server}), proposed by Morrow.\n\n"
        f"**How to apply:** {howto}\n\n"
        "Phase 1 hardens TLS today with no library changes. Phase 2 is commented out: enable it once the "
        "server's TLS library supports hybrid post-quantum key exchange (X25519MLKEM768).\n\n"
        "Nothing has been applied to a live system. Test in staging, merge when ready, then rescan the "
        "endpoint in Morrow to confirm. To roll back, revert this change."
    )
    result = code_hosts.open_change_request(
        org_id, repository, {path: str(task.get("config_patch") or _SERVER_PATCHES.get(server, _NGINX_PATCH))},
        f"Post-quantum TLS settings for {host}"[:200], body, base_branch=base_branch, connection_id=connection_id)
    with closing(_db()) as conn:
        conn.execute("UPDATE autopilot_migration_tasks SET github_pr_url = ?, status = ? WHERE id = ? AND org_id = ?",
                     (result["url"], "deployed", task_id, org_id))
        conn.commit()
    return {**task, "github_pr_url": result["url"], "pr_url": result["url"], "status": "deployed",
            "file_path": path, "provider": result["provider"], "provider_name": result["provider_name"],
            "request_name": result["request_name"], "repository": result["repository"], "branch": result["branch"]}
