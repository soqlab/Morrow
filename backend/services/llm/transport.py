"""The single HTTP boundary for every model provider.

One function opens a socket in this package: `_open`. Every adapter goes
through `post_json` or `post_lines`, which means the test suite mocks exactly
one seam and no test can reach a network by accident.

Standard library only. No proxy is inherited (an ambient HTTPS_PROXY must not
receive a model credential) and no redirect is followed (a 302 would move the
request off the destination the tenant approved).
"""

from __future__ import annotations

import contextvars
import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Iterator, List, Optional, Tuple

from services.llm.base import (
    AUTH, BAD_REQUEST, CONNECTION, LLMError, NOT_FOUND, RATE_LIMIT, SERVER, TIMEOUT,
)

#: A model response larger than this is refused rather than buffered.
MAX_RESPONSE_BYTES = 8_000_000
#: A stream longer than this many lines is refused.
MAX_STREAM_LINES = 200_000


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any):  # noqa: D102
        raise LLMError(BAD_REQUEST, "The provider redirected the request.",
                       remedy="Point the base URL straight at the API endpoint; redirects are not followed.")


#: The checked address the next `_open` connects to, when the endpoint is one an organization
#: supplied (see `_attempt`). None for the operator's own endpoint: connect by name, as configured.
_PINNED_ADDRESS: "contextvars.ContextVar[Optional[str]]" = contextvars.ContextVar("llm_pinned_address", default=None)


def _opener() -> urllib.request.OpenerDirector:
    # ProxyHandler({}) disables proxy discovery for this opener only.
    handlers: List[Any] = [urllib.request.ProxyHandler({}), _NoRedirect()]
    address = _PINNED_ADDRESS.get()
    if address:
        from services import alert_routing

        handlers += alert_routing.pinned_handlers(address)
    return urllib.request.build_opener(*handlers)


def _checked_address(url: str, provider: str) -> Optional[str]:
    """The one address to connect to for an endpoint an organization supplied, or an LLMError.

    An organization's administrator writes this URL, so it gets the same check as a webhook
    (services/alert_routing.vet_destination): https, the standard port, and a host that resolves
    only to public addresses. An installation that sets MORROW_ALLOW_PRIVATE_DESTINATIONS=1 keeps
    its model server inside its own network; None then means connect by name.
    """
    from services import alert_routing

    try:
        return alert_routing.vet_destination(url)[1]
    except alert_routing.DestinationRefused as refused:
        raise LLMError(BAD_REQUEST, f"The model endpoint was refused: {refused.reason}.", provider=provider,
                       remedy="Use an https endpoint on the public internet, or run Morrow inside your own "
                              "network with MORROW_ALLOW_PRIVATE_DESTINATIONS=1.") from None


def _open(url: str, body: bytes, headers: Dict[str, str], timeout: float, method: str = "POST"):
    """The only socket in this package. Tests replace this.

    Returns the open response object; callers must read and close it.
    """
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    return _opener().open(request, timeout=timeout)  # noqa: S310 - operator-configured endpoint


def classify(status: int, provider: str, detail: str = "") -> LLMError:
    """Map an HTTP status onto a typed error with an operator remedy.

    The body is deliberately not echoed: a provider error body can contain the
    request it is complaining about.
    """
    if status in (401, 403):
        return LLMError(AUTH, f"{provider or 'The provider'} rejected the credential (HTTP {status}).",
                        provider=provider, status=status,
                        remedy="Check the API key for this provider, and that the account is active.")
    if status == 404:
        return LLMError(NOT_FOUND, f"{provider or 'The provider'} does not expose this model or path (HTTP 404).",
                        provider=provider, status=status,
                        remedy="Check the model name and the base URL path.")
    if status == 429:
        return LLMError(RATE_LIMIT, f"{provider or 'The provider'} rate limited the request.",
                        provider=provider, status=status, remedy="Retry shortly, or raise the account's limit.")
    if status in (408, 504):
        return LLMError(TIMEOUT, f"{provider or 'The provider'} timed out (HTTP {status}).",
                        provider=provider, status=status, remedy="Raise MORROW_LLM_TIMEOUT or shorten the question.")
    if 400 <= status < 500:
        return LLMError(BAD_REQUEST, f"{provider or 'The provider'} refused the request (HTTP {status}).",
                        provider=provider, status=status,
                        remedy="The request shape is wrong for this provider; check the adapter's settings.")
    return LLMError(SERVER, f"{provider or 'The provider'} returned HTTP {status}.",
                    provider=provider, status=status, remedy="Check the provider's status page, then retry.")


def _backoff(attempt: int) -> float:
    # 0.5s, 1s, 2s, capped. Deterministic, so a test can assert the schedule.
    return min(8.0, 0.5 * (2 ** attempt))


_sleep = time.sleep  # a seam, so retry tests do not actually wait


def _attempt(url: str, body: bytes, headers: Dict[str, str], timeout: float,
             provider: str, tenant: bool = False) -> Tuple[int, Any]:
    address = _checked_address(url, provider) if tenant else None
    token = _PINNED_ADDRESS.set(address)
    try:
        return 200, _open(url, body, headers, timeout)
    except urllib.error.HTTPError as exc:
        status = int(getattr(exc, "code", 0) or 0)
        try:
            exc.read(65536)
        except Exception:
            pass
        raise classify(status, provider) from None
    except LLMError:
        raise
    except socket.timeout:
        raise LLMError(TIMEOUT, f"{provider or 'The provider'} did not answer within {int(timeout)}s.",
                       provider=provider, remedy="Raise MORROW_LLM_TIMEOUT, or use a smaller model.") from None
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, socket.timeout) or "timed out" in str(reason).lower():
            raise LLMError(TIMEOUT, f"{provider or 'The provider'} did not answer within {int(timeout)}s.",
                           provider=provider, remedy="Raise MORROW_LLM_TIMEOUT, or use a smaller model.") from None
        raise LLMError(CONNECTION, f"Could not reach {provider or 'the provider'}.", provider=provider,
                       remedy="Check the base URL, DNS and outbound network from this host.") from None
    except Exception:
        raise LLMError(CONNECTION, f"Could not reach {provider or 'the provider'}.", provider=provider,
                       remedy="Check the base URL, DNS and outbound network from this host.") from None
    finally:
        _PINNED_ADDRESS.reset(token)


def _with_retries(call, retries: int):
    last: Optional[LLMError] = None
    for attempt in range(max(0, int(retries)) + 1):
        try:
            return call()
        except LLMError as exc:
            last = exc
            if not exc.retryable or attempt >= max(0, int(retries)):
                raise
            _sleep(_backoff(attempt))
    raise last if last else LLMError(SERVER, "The provider call did not run.")


def post_json(url: str, payload: Dict[str, Any], *, headers: Optional[Dict[str, str]] = None,
              timeout: float = 60, retries: int = 2, provider: str = "", tenant: bool = False) -> Dict[str, Any]:
    """POST JSON, return parsed JSON. Retries rate limits, timeouts and 5xx.

    ``tenant`` is True when the settings came from an organization rather than from this
    installation's environment: the endpoint is then checked and pinned (see `_checked_address`).
    """
    body = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
    sent = {"Content-Type": "application/json", "Accept": "application/json", **(headers or {})}

    def once() -> Dict[str, Any]:
        response = _attempt(url, body, sent, timeout, provider, tenant)[1]
        try:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        finally:
            try:
                response.close()
            except Exception:
                pass
        if len(raw) > MAX_RESPONSE_BYTES:
            raise LLMError(BAD_REQUEST, "The provider response exceeds the response-size limit.",
                           provider=provider, remedy="Lower the maximum output tokens.")
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace") or "{}")
        except ValueError:
            raise LLMError(BAD_REQUEST, f"{provider or 'The provider'} did not return JSON.",
                           provider=provider,
                           remedy="Check that the base URL points at the chat-completions API, not a web page.") from None
        if not isinstance(parsed, dict):
            raise LLMError(BAD_REQUEST, f"{provider or 'The provider'} returned an unexpected JSON shape.",
                           provider=provider, remedy="Check the base URL and API version.")
        return parsed

    return _with_retries(once, retries)


def post_lines(url: str, payload: Dict[str, Any], *, headers: Optional[Dict[str, str]] = None,
               timeout: float = 60, retries: int = 2, provider: str = "", tenant: bool = False) -> List[str]:
    """POST JSON and return the response's decoded lines.

    Used for the providers' streaming wire protocols. The lines are collected
    rather than yielded, because the tenant's data boundary scans a complete
    response for credential patterns before any of it is released; see
    docs/AI_PROVIDERS.md.
    """
    body = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
    sent = {"Content-Type": "application/json", "Accept": "text/event-stream", **(headers or {})}

    def once() -> List[str]:
        response = _attempt(url, body, sent, timeout, provider, tenant)[1]
        lines: List[str] = []
        total = 0
        try:
            for raw in response:
                total += len(raw)
                if total > MAX_RESPONSE_BYTES or len(lines) > MAX_STREAM_LINES:
                    raise LLMError(BAD_REQUEST, "The provider stream exceeds the response-size limit.",
                                   provider=provider, remedy="Lower the maximum output tokens.")
                lines.append(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
        finally:
            try:
                response.close()
            except Exception:
                pass
        return lines

    return _with_retries(once, retries)


def sse_data(lines: List[str]) -> Iterator[Dict[str, Any]]:
    """Yield the JSON objects carried by `data:` lines of an SSE stream."""
    for line in lines:
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload or payload == "[DONE]":
            continue
        try:
            parsed = json.loads(payload)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            yield parsed


def json_lines(lines: List[str]) -> Iterator[Dict[str, Any]]:
    """Yield objects from a newline-delimited JSON stream (Ollama's shape)."""
    for line in lines:
        text = line.strip()
        if not text:
            continue
        try:
            parsed = json.loads(text)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            yield parsed
