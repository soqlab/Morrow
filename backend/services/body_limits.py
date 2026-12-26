"""A ceiling on the size of a request body, held before anything else looks at the request.

Most handlers read the whole body into memory before they look at it (``await request.json()``, a
Pydantic model, an upload), and the public ones do that for anybody. On a small server a handful
of large bodies sent together is all the memory there is. :class:`BodyLimit` is one ASGI
middleware, outside authentication and every other middleware that reads a body, that refuses a
body over the route's ceiling with 413:

  * by ``Content-Length``, before a byte of the body is read;
  * by counting the bytes as they arrive when no length is given (chunked transfer). When the count
    passes the ceiling the 413 is sent, the application is told the client went away, and nothing
    more is read.

The ceilings
------------
``MORROW_MAX_BODY_BYTES``        1 MiB    every route not listed below
``MORROW_MAX_BULK_BODY_BYTES``   8 MiB    signed-in routes that take source files, manifests or
                                          batches of records as JSON (``_BULK``)
``MORROW_MAX_UPLOAD_BYTES``      100 MiB  file uploads whose handler has no smaller limit of its own

A route that already had its own limit keeps exactly that limit as its ceiling here (plus room
for multipart framing where it takes a form): the paste box, CBOM ingest and import, passive
ingest, signature upload, binary scans. The handlers still check for themselves; this is the
earlier, cheaper refusal. Each listed path is the path as the router dispatches it (after the
``/v1`` alias is resolved), compared exactly, so an odd spelling of a path gets the default.

Raising a ceiling is an environment variable; adding a route is a line in ``_allowances``. A test
(test_secpass_batch_b_avail.py) holds every listed path to a route that exists.
"""

from __future__ import annotations

import json
import os
from typing import Any, Callable, Dict

KIB = 1024
MIB = 1024 * 1024
#: Room for the boundary lines and part headers of a one-file multipart form.
FORM_FRAMING = 64 * KIB


def _env_bytes(name: str, default: int, low: int = KIB, high: int = 1024 * MIB) -> int:
    try:
        value = int(float(os.getenv(name, "") or default))
    except ValueError:
        value = default
    return max(low, min(high, value))


def default_limit() -> int:
    return _env_bytes("MORROW_MAX_BODY_BYTES", MIB)


def bulk_limit() -> int:
    return max(default_limit(), _env_bytes("MORROW_MAX_BULK_BODY_BYTES", 8 * MIB))


def upload_limit() -> int:
    return max(default_limit(), _env_bytes("MORROW_MAX_UPLOAD_BYTES", 100 * MIB)) + FORM_FRAMING


def _paste() -> int:
    from services import paste_anything

    return paste_anything.MAX_BODY_BYTES


def _cbom_ingest() -> int:
    from services import cbom_webhook

    return cbom_webhook.max_body_bytes()


def _bom_import() -> int:
    from services import sbom_import

    return sbom_import.MAX_IMPORT_BYTES + FORM_FRAMING


def _passive_ingest() -> int:
    from services import passive_ingest

    return passive_ingest.max_body_bytes()


def _signature_upload() -> int:
    from routers import pq_signing

    return pq_signing.MAX_UPLOAD_BODY


def _binary_scan() -> int:
    # The handlers refuse a file over 100 MB; an operator can only lower that here.
    return min(100 * MIB + FORM_FRAMING, upload_limit())


#: Signed-in routes whose JSON carries source files, manifests, diffs or batches of records.
_BULK = (
    "/airlock/evidence", "/airlock/flight-recorder/submit", "/assets/import-csv", "/cicd-gate/scan-diff",
    "/cicd-gate/scan-file", "/cicd-gate/webhook", "/code-hosts/change-requests", "/crypto-anomaly/detect",
    "/crypto-anomaly/siem-package", "/dep-scan", "/enterprise/bulk-onboard", "/firmware/proof",
    "/hardware/crypto-drift/enforce", "/iac/security/check", "/integrations/findings/ingest",
    "/privacy-cbom/fingerprint", "/sast/scan-file", "/sast/scan-repo", "/secrets-scanner/env",
    "/supply-chain/scan", "/v1/code/crypto-discovery", "/v1/runtime/traffic/import",
    "/zk-compliance/continuous-proof",
)

_allowances: Dict[str, Callable[[], int]] = {
    "/api/public/paste": _paste,                    # services/paste_anything.MAX_BODY_BYTES
    "/cbom/ingest": _cbom_ingest,                   # MORROW_CBOM_INGEST_MAX_BYTES
    "/v1/runtime/cbom/ingest": _cbom_ingest,
    "/cbom/import": _bom_import,                    # MORROW_BOM_IMPORT_MAX_BYTES
    "/sbom/import": _bom_import,
    "/v1/runtime/passive/ingest": _passive_ingest,  # MORROW_PASSIVE_MAX_BODY_BYTES
    "/pq-signing/signatures": _signature_upload,    # routers/pq_signing.MAX_UPLOAD_BODY
    "/binary/scan": _binary_scan,
    "/binary/entropy-hunt": _binary_scan,
    "/mobile-iot/scan": upload_limit,
}
_allowances.update({path: bulk_limit for path in _BULK})


def allowances() -> Dict[str, int]:
    """Every route with a ceiling of its own, and that ceiling in bytes."""
    return {path: int(limit()) for path, limit in _allowances.items()}


def limit_for(path: str) -> int:
    """The ceiling for one dispatched path. Never below the default."""
    chooser = _allowances.get(path)
    if chooser is None:
        return default_limit()
    try:
        return max(default_limit(), int(chooser()))
    except Exception:  # a limit that cannot be read must not open the route up
        return default_limit()


def _declared_length(scope: Dict[str, Any]) -> Any:
    for key, value in scope.get("headers") or ():
        if key == b"content-length":
            text = value.decode("latin-1").strip()
            return int(text) if text.isdigit() else None
    return None


class BodyLimit:
    """See the module docstring. ``route_of(path)`` gives the path the router will dispatch."""

    def __init__(self, app: Any, route_of: Callable[[str], str] = lambda path: path):
        self.app = app
        self.route_of = route_of

    @staticmethod
    async def _refuse(send: Any, limit: int) -> None:
        body = json.dumps({"error": "too_large",
                           "detail": f"The request body is larger than this route reads ({limit} bytes)."}).encode()
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                (b"cache-control", b"no-store"), (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        limit = limit_for(self.route_of(str(scope.get("path") or "/")))
        declared = _declared_length(scope)
        if declared is not None and declared > limit:
            return await self._refuse(send, limit)
        state = {"seen": 0, "refused": False, "answered": False}

        async def counted_receive() -> Dict[str, Any]:
            if state["refused"]:
                return {"type": "http.disconnect"}
            message = await receive()
            if message.get("type") == "http.request":
                state["seen"] += len(message.get("body") or b"")
                if state["seen"] > limit:
                    state["refused"] = True
                    if not state["answered"]:
                        await self._refuse(send, limit)
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: Dict[str, Any]) -> None:
            if state["refused"]:
                return          # the 413 has gone out; whatever the application says now is dropped
            if message.get("type") == "http.response.start":
                state["answered"] = True
            await send(message)

        await self.app(scope, counted_receive, guarded_send)
