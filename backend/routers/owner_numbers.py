"""GET /api/owner/numbers: the owner's site-wide numbers (services/visits.py), for a page of the owner's own.

Read-only. The credential is MORROW_MONITOR_KEY in the X-Monitor-Key header and nothing else: it opens
this one address, and no other key, session or role opens it. 404 while the setting is absent.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import JSONResponse

from services import visits


def create_owner_numbers_router(deps: Any) -> APIRouter:
    router = APIRouter(tags=["owner-numbers"])

    @router.get("/api/owner/numbers")
    def owner_numbers(days: int = Query(30, ge=1, le=365), x_monitor_key: str = Header("", max_length=200)):
        if not visits.monitor_key():
            raise HTTPException(404, "Not found")
        if not visits.key_matches(x_monitor_key):
            raise HTTPException(401, "Wrong monitor key")
        return JSONResponse(visits.numbers(days, deps.issuer_db, deps.organizations), headers={"Cache-Control": "no-store"})

    return router
