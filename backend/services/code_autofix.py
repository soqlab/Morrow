"""Changing: the pull requests Morrow opens by itself.

Off until an administrator switches it on for the organization, names the classes it may act on, and
switches it on for the repository (services/code_watch.py holds the switches). Then:

  config          a fix to a configuration file that a person approved and that passed validation
                  opens its pull request without anyone pressing the button;
  drift           when a merged fix is undone in the repository, the follow-up that puts the
                  validated content back opens its pull request;
  rollout         post-quantum rollouts an admin created in automatic mode are evaluated on a
                  schedule (services/pq_rollout.py);
  crypto_switch   kill switch incidents an admin approved are refreshed on a schedule
                  (services/crypto_switch.py).

What it never does:

  * merge. A person at the customer merges every request;
  * rewrite application code. A finding in a source file stays a finding with an explanation;
  * ask the language model for anything. The content of a request is what a person approved and the
    validator accepted, or the validated content a drifted file had before;
  * try again. One automatic attempt per remediation: when it fails, the reason is stored on the
    list of change requests and the button is still there for a person.

Every gate the button has still applies (the ``github_pr_creation`` flag, readiness, the IAM/firewall
guardrail on the lines the change touches), plus an hourly ceiling per organization. The actor in
the audit log is ``morrow:automatic`` with the role ``system``.
"""
from __future__ import annotations

import difflib
import hashlib
import logging
import os
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from services import code_hosts, code_watch
from services.remediation_workflow import (
    build_remediation_branch_name,
    build_remediation_pr_title,
    guardrail_reason,
    guardrail_reason_for_change,
    pr_readiness,
    remediation_link_url,
    remediation_safety_label,
    resolve_remediation_updated_content,
)

log = logging.getLogger(__name__)

ACTOR_ID = "morrow:automatic"
ACTOR: Dict[str, str] = {"actor_id": ACTOR_ID, "actor_role": "system"}
PR_FLAG = "github_pr_creation"
BRANCH_PREFIX = code_hosts.AUTOMATIC_BRANCH_PREFIX + "/remediation"
STALE_CLAIM_MINUTES = 30

#: Starts the rescan a merged kill-switch request asks for. The server sets it (app.py); a worker
#: has none, and the rescan is then requested by the next refresh that runs in the server.
RESCAN: Optional[Callable[[List[str]], str]] = None


def max_requests_per_hour() -> int:
    """How many requests Morrow may open by itself for one organization within an hour."""
    try:
        value = int(str(os.getenv("MORROW_CODE_AUTO_MAX_REQUESTS_PER_HOUR", "") or "").strip() or 10)
    except ValueError:
        value = 10
    return max(1, min(value, 1000))


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _no(reason: str, detail: str = "") -> Dict[str, Any]:
    return {"opened": False, "reason": reason, "detail": detail}


def _audit(action: str, remediation_id: int, decision: str, reason: str, details: Dict[str, Any]) -> None:
    try:
        from db import append_audit_log

        append_audit_log(actor_id=ACTOR_ID, actor_role="system", action=action, resource_type="remediation",
                         resource_id=str(remediation_id), decision=decision, reason=str(reason)[:512], details=details)
    except Exception:
        log.warning("automatic request: audit entry not written", exc_info=True)


# ── The flag the button obeys ───────────────────────────────────────────────────────────────────

def feature_enabled(org_id: str, flag: str = PR_FLAG) -> bool:
    """The tenant kill switch for opening pull requests, read the way the button's route reads it.

    In the server the server's own check answers. A worker does not load the server, so it reads the
    flag row itself; a flag that cannot be read counts as off, because nobody is there to ask.
    """
    app = sys.modules.get("app")
    check = getattr(app, "_feature_enabled_for_org", None) if app is not None else None
    if callable(check):
        return bool(check(org_id, flag))
    strict = str(os.getenv("MORROW_FEATURE_FLAGS_STRICT", "0") or "0").strip().lower() in {"1", "true", "yes", "on"}
    try:
        value = _flag_row(org_id, flag)
    except Exception as exc:
        text = str(exc).lower()
        if "no such table" in text or "does not exist" in text:
            value = None    # the flag table is created on first use: no flag was ever set
        else:
            return False
    if value is None:
        return not strict
    return bool(value)


def _flag_row(org_id: str, flag: str) -> Optional[bool]:
    from db import get_connection, postgres_main_db_requested

    if postgres_main_db_requested():
        from db_postgres import pg_product_conn

        with pg_product_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT enabled FROM platform_feature_flags WHERE organization_id=%s AND flag_key=%s", (org_id, flag))
                row = cur.fetchone()
        if row is None:
            return None
        return bool(row["enabled"] if isinstance(row, dict) else row[0])
    with closing(get_connection()) as conn:
        row = conn.execute("SELECT enabled FROM platform_feature_flags WHERE organization_id=? AND flag_key=?",
                           (org_id, flag)).fetchone()
    return None if row is None else bool(row[0])


# ── One remediation ─────────────────────────────────────────────────────────────────────────────

def finding_key(repository: str, row: Dict[str, Any]) -> str:
    """The same finding, however many remediations were written for it: repository, file, asset and
    vulnerability."""
    parts = [str(repository or "").strip().lower(), str(row.get("file_path") or "").strip(),
             str(row.get("asset_key") or "").strip().lower(), str(row.get("vulnerability") or "").strip().lower()]
    return "rem:" + hashlib.sha256("\x1f".join(parts).encode("utf-8", errors="ignore")).hexdigest()[:48]


def _same(a: str, b: str) -> bool:
    return str(a or "").replace("\r\n", "\n").rstrip("\n") == str(b or "").replace("\r\n", "\n").rstrip("\n")


def _change(file_path: str, before: str, after: str) -> str:
    return "\n".join(difflib.unified_diff(str(before or "").replace("\r\n", "\n").splitlines(),
                                          str(after or "").replace("\r\n", "\n").splitlines(),
                                          fromfile=file_path, tofile=file_path, lineterm=""))


def _no_blind_apply(_original: str, _diff: str) -> str:
    raise ValueError("there is no validated file content to propose")


def _body(row: Dict[str, Any], file_path: str, remediation_id: int, cls: str) -> str:
    """The description of an automatic request. Fixed sentences and the remediation's own fields in
    code spans; nothing here comes from a pull request or a model."""
    from services.github_pr_review import md_code

    why = ("A person approved this fix in Morrow and it passed validation." if cls == "config" else
           "A fix that was merged earlier has been undone in this file. This puts the validated content back.")
    lines = [
        "Opened by Morrow by itself (automatic changes are switched on for this repository).",
        "",
        why,
        "",
        f"- Asset: {md_code(row.get('asset_key'))}",
        f"- Finding: {md_code(row.get('vulnerability'))}",
        f"- File: {md_code(file_path)}",
        "",
        "Morrow does not merge. Review it, and merge it or close it; a closed request is not opened again.",
    ]
    url = remediation_link_url(int(remediation_id))
    if url:
        lines += ["", f"Morrow remediation: {url}"]
    return "\n".join(lines) + "\n"


def _gate(org_id: str, row: Dict[str, Any], cls: str, validation: Optional[Dict[str, Any]], default_branch: str) -> str:
    """Why this remediation may not open its request by itself, or "" when it may."""
    from db import get_latest_validation_job_for_remediation, get_remediation, list_remediations

    if not feature_enabled(org_id):
        return f"Opening pull requests is switched off for this organization (feature flag {PR_FLAG})."
    file_path = str(row.get("file_path") or "").strip()
    if not file_path:
        return "The remediation names no file."
    safety = remediation_safety_label(file_path)
    if safety["level"] != "safe_config":
        return ("This file is not a configuration file Morrow changes by itself. " + code_watch.WHY_NOT_AUTOMATIC
                if safety["level"] == "app_code" else
                "This file is not a configuration file Morrow changes by itself; a person opens this request.")
    blocked = guardrail_reason("\n".join([str(row.get("vulnerability") or ""), file_path]))
    if blocked:
        return blocked
    ref = ""
    if cls == "config":
        ready = pr_readiness(row, validation, allow_unvalidated=False, actor_role="system")
        if not ready.get("ok"):
            return str(ready.get("reason") or "The remediation is not ready.")
        ref = str((validation or {}).get("git_ref") or "").strip()
    else:
        if str(row.get("origin_kind") or "") != "drift_followup" or str(row.get("status") or "").lower() != "pending":
            return "Only an untouched drift follow-up is opened by itself."
        parent = get_remediation(int(row.get("parent_remediation_id") or 0)) or {}
        if str(parent.get("status") or "").lower() not in ("merged", "verified_closed"):
            return "The fix this follow-up restores was never merged."
        passed = get_latest_validation_job_for_remediation(int(parent.get("id") or 0), passed_only=True) or {}
        if str(passed.get("status") or "").lower() != "passed":
            return "The fix this follow-up restores has no passed validation."
        expected = str((passed.get("details") or {}).get("normalized_content") or parent.get("suggested_content") or "")
        if not expected.strip() or not _same(expected, str(row.get("suggested_content") or "")):
            return "The follow-up does not hold exactly the content that was validated."
        ref = str(passed.get("git_ref") or (passed.get("details") or {}).get("git_ref") or "").strip()
    if ref and default_branch and ref != default_branch:
        return f"The fix was validated against {ref[:80]}, not the default branch; a person opens this request."
    for other in list_remediations(status="pr_created", repo_id=int(row.get("repo_id") or 0), limit=500):
        if (int(other.get("id") or 0) != int(row.get("id") or 0)
                and str(other.get("file_path") or "").strip() == file_path
                and str(other.get("asset_key") or "") == str(row.get("asset_key") or "")
                and str(other.get("vulnerability") or "") == str(row.get("vulnerability") or "")):
            return f"A request for the same finding is already open (remediation {int(other.get('id') or 0)})."
    since = _iso(datetime.now(timezone.utc) - timedelta(hours=1))
    if code_hosts.automatic_requests_since(org_id, since) >= max_requests_per_hour():
        return (f"Morrow had already opened {max_requests_per_hour()} requests by itself within the hour "
                "(MORROW_CODE_AUTO_MAX_REQUESTS_PER_HOUR); a person opens this one.")
    return ""


def _earlier_request_is_over(org_id: str, key: str) -> bool:
    """The finding already has a reserved or open request. Is it really still open?"""
    from db import get_remediation

    existing = code_hosts.open_request_for_finding(org_id, key)
    if not existing:
        return True
    if existing["state"] == "opening":
        stale = _iso(datetime.now(timezone.utc) - timedelta(minutes=STALE_CLAIM_MINUTES))
        if str(existing.get("updated_at") or "") < stale:
            code_hosts.finish_change_request(org_id, existing["id"], "failed", "The attempt did not complete.")
            return True
        return False
    if existing["source"] == "remediation" and str(existing["source_id"]).isdigit():
        other = get_remediation(int(existing["source_id"])) or {}
        if not other or str(other.get("status") or "").lower() in ("merged", "verified_closed", "rejected"):
            code_hosts.release_finding(org_id, key)
            return True
    return False


def _try_remediation(remediation_id: int, cls: str) -> Dict[str, Any]:
    from db import (
        current_organization_id,
        get_latest_validation_job_for_remediation,
        get_remediation,
        get_repository_by_id,
        set_remediation_pr,
    )

    org_id = current_organization_id()
    settings = code_watch.get_settings(org_id)
    if not settings["changing"] or cls not in settings["auto_classes"]:
        return _no("changing_is_off")
    row = get_remediation(int(remediation_id)) if int(remediation_id or 0) > 0 else None
    if not row:
        return _no("remediation_not_found")
    if str(row.get("pr_url") or "").strip():
        return _no("already_has_a_request")
    repo_row = get_repository_by_id(int(row.get("repo_id") or 0)) if int(row.get("repo_id") or 0) else None
    repo_name = str((repo_row or {}).get("name") or "").strip()
    watched = code_watch.repo_by_name(org_id, repo_name) if repo_name else None
    if not watched or not int(watched.get("changing") or 0):
        return _no("repository_changing_is_off")

    # From here on the organization asked for this, so a refusal is written down (once) where the
    # console lists change requests.
    validation = get_latest_validation_job_for_remediation(int(remediation_id), passed_only=False)
    default_branch = str(watched.get("default_branch") or "").strip()
    reason = _gate(org_id, row, cls, validation, default_branch)
    if reason:
        code_hosts.record_not_opened(org_id, source="remediation", source_id=str(int(remediation_id)),
                                     repository=repo_name, detail=reason, actor=ACTOR_ID)
        return _no("gate", reason)

    file_path = str(row.get("file_path") or "").strip()
    title = build_remediation_pr_title(row)
    key = finding_key(repo_name, row)

    def claim() -> Optional[str]:
        return code_hosts.claim_change_request(org_id, source="remediation", source_id=str(int(remediation_id)),
                                               finding_key=key, actor=ACTOR_ID, repository=repo_name, title=title)

    record_id = claim()
    if record_id is None and _earlier_request_is_over(org_id, key):
        record_id = claim()
    if record_id is None:
        # Already tried for this remediation, or the finding has a request that is still open.
        return _no("already_requested")

    details = {"repository": repo_name, "file_path": file_path, "class": cls, "automatic": True}
    try:
        source = code_watch._source(org_id, watched["source_id"])
        cred = code_watch._credential(org_id, source, repo_name)
        if cred["connection_id"]:
            current = code_hosts.read_file(org_id, repo_name, file_path, default_branch, cred["connection_id"])
        else:
            current = code_hosts.read_file_with_token(cred["token"], repo_name, file_path, default_branch)
        if not current["exists"]:
            raise code_hosts.CodeHostError(400, f"{file_path} was not found on {current['ref']}.")
        try:
            updated = resolve_remediation_updated_content(row, validation if cls == "config" else None,
                                                          current["content"], _no_blind_apply)
        except ValueError as exc:
            raise code_hosts.CodeHostError(400, f"The fix could not be resolved: {exc}.") from None
        if _same(updated, current["content"]):
            code_hosts.finish_change_request(org_id, record_id, "skipped", "The file already has this content.")
            return _no("nothing_to_change")
        blocked = guardrail_reason_for_change(_change(file_path, current["content"], updated))
        if blocked:
            code_hosts.finish_change_request(org_id, record_id, "skipped", blocked)
            _audit("remediation.auto_request_refused", int(remediation_id), "deny", blocked, details)
            return _no("gate", blocked)
        branch = build_remediation_branch_name(BRANCH_PREFIX, int(remediation_id))
        body = _body(row, file_path, int(remediation_id), cls)
        with code_hosts.request_origin("remediation", str(int(remediation_id)), actor=ACTOR_ID, automatic=True,
                                       record_id=record_id):
            if cred["connection_id"]:
                result = code_hosts.open_change_request(org_id, repo_name, {file_path: updated}, title, body,
                                                        base_branch=current["ref"], connection_id=cred["connection_id"],
                                                        branch=branch)
            else:
                result = code_hosts.open_change_request_with_token(org_id, cred["token"], repo_name, {file_path: updated},
                                                                   title, body, base_branch=current["ref"], branch=branch)
    except Exception as exc:
        # Stored and left. The attempt is not repeated; the button is still there for a person.
        detail = (str(exc.detail) if isinstance(exc, (code_hosts.CodeHostError, code_watch.WatchError))
                  else f"The request could not be opened ({exc.__class__.__name__}).")
        code_hosts.finish_change_request(org_id, record_id, "failed", detail)
        _audit("remediation.auto_request_failed", int(remediation_id), "deny", detail, details)
        return _no("failed", detail)

    set_remediation_pr(int(remediation_id), result["url"], status="pr_created", branch=result["branch"],
                       base_branch=result["base"], github_credential_id=int(cred.get("vault_id") or 0))
    details.update(pr_url=result["url"], branch=result["branch"], base_branch=result["base"], change_request_id=record_id)
    _audit("remediation.auto_request_opened", int(remediation_id), "allow",
           "opened without the button: the organization allowed this class and every gate passed", details)
    return {"opened": True, "url": result["url"], "branch": result["branch"], "change_request_id": record_id}


def _quietly(fn: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    """The callers are a validation job and a drift check. Neither may fail because of this."""
    try:
        return fn()
    except Exception:
        log.warning("automatic request: stopped", exc_info=True)
        return _no("error")


def after_validation(remediation_id: int, job: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """A validation job has just finished. Does nothing unless it passed and changing is on."""
    if job is not None and str(job.get("status") or "").strip().lower() != "passed":
        return _no("validation_not_passed")
    return _quietly(lambda: _try_remediation(int(remediation_id or 0), "config"))


def after_drift_followup(followup: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """A drift check found a merged fix undone and has a follow-up for it."""
    return _quietly(lambda: _try_remediation(int((followup or {}).get("id") or 0), "drift"))


# ── The schedule ────────────────────────────────────────────────────────────────────────────────

def _tick_rollouts(org_id: str) -> List[Dict[str, Any]]:
    from services import pq_rollout

    out: List[Dict[str, Any]] = []
    since = _iso(datetime.now(timezone.utc) - timedelta(hours=1))
    for rollout in pq_rollout.list_rollouts(org_id):
        if rollout.get("status") != "in_progress" or rollout.get("mode") != "automatic":
            continue
        entry: Dict[str, Any] = {"id": rollout["id"]}
        out.append(entry)
        opens_requests = bool(rollout.get("repository")) and not rollout.get("dry_run")
        if opens_requests:
            watched = code_watch.repo_by_name(org_id, str(rollout.get("repository") or ""))
            if watched and not int(watched.get("changing") or 0):
                entry["skipped"] = "Changing is switched off for this repository."
                continue
            if not feature_enabled(org_id):
                entry["skipped"] = f"Opening pull requests is switched off (feature flag {PR_FLAG})."
                continue
            if code_hosts.automatic_requests_since(org_id, since) >= max_requests_per_hour():
                entry["skipped"] = "The hourly ceiling for automatic requests was reached."
                continue
        try:
            with code_hosts.request_origin("pq_rollout", rollout["id"], actor=ACTOR_ID, automatic=True):
                result = pq_rollout.evaluate(org_id, rollout["id"], dict(ACTOR))
            entry["result"] = str((result.get("tick") or {}).get("result") or "")
        except pq_rollout.RolloutError as exc:
            entry["error"] = str(exc.detail)[:200]
        except Exception as exc:
            entry["error"] = exc.__class__.__name__
    return out


def _tick_incidents(org_id: str) -> List[Dict[str, Any]]:
    from db import latest_scan_results_for_assets
    from services import crypto_switch

    out: List[Dict[str, Any]] = []
    for incident in crypto_switch.list_incidents(org_id):
        if incident.get("status") not in ("approved", "executing") or incident.get("dry_run"):
            continue
        entry: Dict[str, Any] = {"id": incident["id"]}
        out.append(entry)
        try:
            status = crypto_switch.refresh_incident(org_id, incident["id"], dict(ACTOR),
                                                    latest_facts=latest_scan_results_for_assets, request_rescan=RESCAN)
            entry["changes"] = len(status.get("refresh_changes") or [])
            entry["status"] = str(status.get("status") or "")
        except crypto_switch.SwitchError as exc:
            entry["error"] = str(exc.detail)[:200]
        except Exception as exc:
            entry["error"] = exc.__class__.__name__
    return out


def tick_org(org_id: str) -> Dict[str, Any]:
    """One organization's scheduled pass. Returns what was looked at; stores it as the last tick."""
    summary: Dict[str, Any] = {"rollouts": [], "incidents": []}
    with code_watch.org_context(org_id):
        settings = code_watch.get_settings(org_id)
        if not settings["changing"]:
            return {"changing": False}
        if "rollout" in settings["auto_classes"]:
            summary["rollouts"] = _tick_rollouts(org_id)
        if "crypto_switch" in settings["auto_classes"]:
            summary["incidents"] = _tick_incidents(org_id)
        code_watch.record_tick(org_id, summary)
    return summary


def tick() -> Dict[str, Any]:
    """The scheduled pass over every organization that switched changing on. Nothing else is visited,
    so a server where nobody switched it on does one small query and stops."""
    out: Dict[str, Any] = {"organizations": 0, "rollouts": 0, "incidents": 0, "errors": 0}
    for org_id in code_watch.orgs_with_changing():
        out["organizations"] += 1
        try:
            summary = tick_org(org_id)
        except Exception:
            log.warning("automatic changes: the scheduled pass stopped for one organization", exc_info=True)
            out["errors"] += 1
            continue
        out["rollouts"] += len(summary.get("rollouts") or [])
        out["incidents"] += len(summary.get("incidents") or [])
    try:
        out.update(code_watch.prune())
    except Exception:
        log.warning("code watch: housekeeping stopped", exc_info=True)
    return out


if __name__ == "__main__":      # without a worker and scheduler: python -m services.code_autofix --tick
    import json

    if "--tick" in sys.argv:
        print(json.dumps(tick(), indent=2))
