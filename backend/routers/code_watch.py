"""Watching and changing (/code-watch/...), and the list of change requests Morrow opened.

Logic lives in services/code_watch.py, services/code_autofix.py and services/code_hosts.py. Reading
needs a role in the organization; every switch, source and repository is an administrator's to
change, and each change is written to the audit log with what it was before and after.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from db import current_organization_id
from services import code_autofix, code_hosts, code_watch

RequireRole = Callable[..., Dict[str, Any]]

ADMIN = ["admin"]


class SettingsBody(BaseModel):
    watching: Optional[bool] = None
    changing: Optional[bool] = None
    auto_classes: Optional[List[str]] = Field(None, max_length=10)


class SourceBody(BaseModel):
    kind: str = Field(..., min_length=1, max_length=20, description="connection (a code-host connection) or vault (a vault credential)")
    ref: str = Field(..., min_length=1, max_length=64, description="The connection's id, or the vault credential's number")
    label: str = Field("", max_length=80)


class RepoBody(BaseModel):
    source_id: str = Field(..., min_length=1, max_length=64)
    repository: str = Field(..., min_length=3, max_length=300, description="owner/name")
    watching: bool = False
    changing: bool = False
    block_on_findings: bool = False


class RepoPatch(BaseModel):
    watching: Optional[bool] = None
    changing: Optional[bool] = None
    block_on_findings: Optional[bool] = None


def _org(request: Request) -> str:
    return str(getattr(request.state, "org_id", "") or current_organization_id())


def _switches(value: Dict[str, Any]) -> Dict[str, Any]:
    return {k: value.get(k) for k in ("watching", "changing", "auto_classes", "block_on_findings") if k in value}


def create_code_watch_router(require_role: RequireRole, require_reader: Callable[..., Dict[str, Any]],
                             audit: Callable[..., None]) -> APIRouter:
    router = APIRouter(tags=["Code watch"])

    def admin(request: Request, action: str, rtype: str, rid: str = "") -> Dict[str, Any]:
        return require_role(request, allowed_roles=ADMIN, action=action, resource_type=rtype, resource_id=rid or _org(request))

    def run(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (code_watch.WatchError, code_hosts.CodeHostError) as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    def note(request: Request, actor: Dict[str, Any], action: str, rtype: str, rid: str, details: Dict[str, Any]) -> None:
        audit(request, action=action, resource_type=rtype, resource_id=rid, decision="allow", details=details, actor=actor)

    @router.get("/code-watch")
    def api_code_watch(request: Request):
        """The two switches, the sources, the repositories, and what each automatic class does."""
        require_reader(request, "code_watch.read", "organization", _org(request))
        org_id = _org(request)
        return {"api_version": "v1", "provider": code_watch.PROVIDER, "settings": code_watch.get_settings(org_id),
                "classes": [{"id": key, "description": text} for key, text in code_watch.AUTO_CLASSES.items()],
                "sources": code_watch.list_sources(org_id), "repos": code_watch.list_repos(org_id),
                "limits": {**code_watch.limits(), "automatic_requests_per_hour": code_autofix.max_requests_per_hour()},
                "webhook_events": ["pull_request", "push"], "automatic_branch_prefix": code_hosts.AUTOMATIC_BRANCH_PREFIX + "/",
                "merges": False}

    @router.put("/code-watch/settings")
    def api_code_watch_settings(body: SettingsBody, request: Request):
        """Switch watching or changing on or off for the organization, and name the classes Morrow may act on."""
        actor = admin(request, "code_watch.settings", "organization")
        org_id = _org(request)
        before, after = run(code_watch.set_settings, org_id, str(actor.get("actor_id") or ""), watching=body.watching,
                            changing=body.changing, auto_classes=body.auto_classes)
        if _switches(before) != _switches(after):
            note(request, actor, "code_watch.settings_changed", "organization", org_id,
                 {"before": _switches(before), "after": _switches(after)})
        return {"api_version": "v1", "settings": after}

    @router.post("/code-watch/sources")
    def api_code_watch_add_source(body: SourceBody, request: Request):
        """Name a stored credential Morrow reads changes with. Answers with the webhook address and,
        this once, its secret."""
        actor = admin(request, "code_watch.source_add", "code_watch_source")
        org_id = _org(request)
        source = run(code_watch.create_source, org_id, str(actor.get("actor_id") or ""), body.kind, body.ref, body.label)
        note(request, actor, "code_watch.source_added", "code_watch_source", source["id"],
             {"kind": source["kind"], "ref": source["ref"], "label": source["label"]})
        return {"api_version": "v1", "source": source}

    @router.post("/code-watch/sources/{source_id}/rotate-secret")
    def api_code_watch_rotate(source_id: str, request: Request):
        """A new webhook secret for this source. The old one stops working at once."""
        actor = admin(request, "code_watch.source_rotate", "code_watch_source", source_id)
        source = run(code_watch.rotate_secret, _org(request), source_id)
        note(request, actor, "code_watch.source_secret_rotated", "code_watch_source", source_id, {})
        return {"api_version": "v1", "source": source}

    @router.delete("/code-watch/sources/{source_id}")
    def api_code_watch_remove_source(source_id: str, request: Request):
        """Remove a source and the repositories registered under it. Its webhook address stops answering."""
        actor = admin(request, "code_watch.source_remove", "code_watch_source", source_id)
        removed = run(code_watch.remove_source, _org(request), source_id)
        note(request, actor, "code_watch.source_removed", "code_watch_source", source_id, removed)
        return {"api_version": "v1", "removed": removed}

    @router.post("/code-watch/repos")
    def api_code_watch_add_repo(body: RepoBody, request: Request):
        """Register a repository under a source. Morrow asks the host, with that source's credential,
        whether the credential really reaches it."""
        actor = admin(request, "code_watch.repo_add", "repository", body.repository[:120])
        org_id = _org(request)
        repo = run(code_watch.add_repo, org_id, str(actor.get("actor_id") or ""), body.source_id, body.repository,
                   watching=body.watching, changing=body.changing, block_on_findings=body.block_on_findings)
        note(request, actor, "code_watch.repo_added", "repository", repo["repository"][:120],
             {"repo_id": repo["id"], "source_id": repo["source_id"], "after": _switches(repo)})
        return {"api_version": "v1", "repo": repo}

    @router.patch("/code-watch/repos/{repo_id}")
    def api_code_watch_update_repo(repo_id: str, body: RepoPatch, request: Request):
        """Switch watching or changing on or off for one repository, or make its check blocking."""
        actor = admin(request, "code_watch.repo_update", "repository", repo_id)
        before, after = run(code_watch.update_repo, _org(request), repo_id, watching=body.watching,
                            changing=body.changing, block_on_findings=body.block_on_findings)
        if _switches(before) != _switches(after):
            note(request, actor, "code_watch.repo_changed", "repository", after["repository"][:120],
                 {"repo_id": repo_id, "before": _switches(before), "after": _switches(after)})
        return {"api_version": "v1", "repo": after}

    @router.delete("/code-watch/repos/{repo_id}")
    def api_code_watch_remove_repo(repo_id: str, request: Request):
        actor = admin(request, "code_watch.repo_remove", "repository", repo_id)
        removed = run(code_watch.remove_repo, _org(request), repo_id)
        note(request, actor, "code_watch.repo_removed", "repository", removed["repository"][:120],
             {"repo_id": repo_id, "before": _switches(removed)})
        return {"api_version": "v1", "removed": removed}

    @router.get("/code-watch/runs")
    def api_code_watch_runs(request: Request, repository: str = Query("", max_length=300),
                            limit: int = Query(50, ge=1, le=500)):
        """What Morrow found in the pull requests and pushes it read, newest first."""
        require_reader(request, "code_watch.runs", "organization", _org(request))
        return {"api_version": "v1", "runs": code_watch.list_runs(_org(request), repository, limit)}

    @router.get("/code-watch/runs/{run_id}")
    def api_code_watch_run(run_id: str, request: Request):
        """One result with its findings: what each is and what to replace it with."""
        require_reader(request, "code_watch.run", "code_watch_run", run_id)
        return {"api_version": "v1", "run": run(code_watch.get_run, _org(request), run_id)}

    @router.get("/code-hosts/change-requests")
    def api_change_requests(request: Request, state: str = Query("", max_length=20), source: str = Query("", max_length=40),
                            automatic: Optional[bool] = Query(None), limit: int = Query(100, ge=1, le=500)):
        """The pull and merge requests Morrow opened through a code host, by a person or by itself,
        and the automatic ones it tried and did not open (with the reason)."""
        require_reader(request, "code_hosts.change_requests", "organization", _org(request))
        return {"api_version": "v1",
                "change_requests": code_hosts.list_change_requests(_org(request), limit=limit, state=state,
                                                                   automatic=automatic, source=source)}

    return router
