"""One computed value, built by one thread at a time and served while it is being rebuilt.

The public lists (services/not_ready.py, league.py, changes.py, sector_report.py) and the public
counts (public_grade.stats) are each one pass over stored grades. Before this module each of them
was rebuilt inside whichever request found it out of date, and by every such request at once: a
few visitors arriving together each ran the whole pass, on a server with one small CPU.

:class:`Built` keeps one value per store and gives every reader the same rules:

  * the first reader builds it; readers arriving meanwhile wait for that one build and share it;
  * after that a reader never waits. When the value is out of date (older than ``ttl`` seconds, or
    its ``version`` no longer matches the store) one background thread rebuilds it and everybody
    is answered from the copy in hand until the new one is ready;
  * after a change there is at most one rebuild every ``rebuild_seconds()``, however many grades
    are stored in between;
  * a rebuild that fails keeps the copy in hand and is tried again after the same interval.

``MORROW_PUBLIC_LISTS_REBUILD_SECONDS`` (default 30) is that interval. 0 means: rebuild inside the
next read after any change, and make that reader wait for it. That is how the lists behaved before
and it is what the test suite uses, so a test can store a grade and read the list on the next line;
it still builds once, however many readers arrive together.

The cache is per process. Several API workers each keep their own copy and each notice a change
through ``version`` (one small query, asked at most every ``PROBE_SECONDS``), so a grade stored by
the worker process, or by another API process, reaches every copy within about one interval.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any, Callable, Dict, Optional

logger = logging.getLogger(__name__)

#: How often a value asks its store whether anything changed, when rebuilds are not inline.
PROBE_SECONDS = 2.0
_DEFAULT_REBUILD_SECONDS = 30.0

_registry: "list[Built]" = []


def rebuild_seconds() -> float:
    try:
        value = float(os.getenv("MORROW_PUBLIC_LISTS_REBUILD_SECONDS", "") or _DEFAULT_REBUILD_SECONDS)
    except ValueError:
        value = _DEFAULT_REBUILD_SECONDS
    return max(0.0, min(3600.0, value))


def store_identity() -> str:
    """Which store this process is reading. A value built from one store is never served for another."""
    return (f"{os.getenv('MORROW_FEATURE_STORE_BACKEND', '')}|{os.getenv('MORROW_SCANNER_DB', '')}|"
            f"{os.getenv('DATABASE_URL', '')[:12]}")


class Built:
    """See the module docstring. ``build()`` returns the value; ``version()`` returns anything
    comparable that changes when the value should be rebuilt (None: only ``ttl`` decides)."""

    def __init__(self, name: str, build: Callable[[], Any], ttl: float = 300.0,
                 version: Optional[Callable[[], Any]] = None):
        self.name = name
        self.ttl = float(ttl)
        self._build = build
        self._version = version
        self._building = threading.Lock()
        self._state: Optional[Dict[str, Any]] = None
        self._epoch = 0
        #: Completed builds, for tests and for the timing report.
        self.builds = 0
        _registry.append(self)

    # ── reading ──

    def get(self) -> Any:
        identity = store_identity()
        state = self._state
        if state is None or state["identity"] != identity:
            return self._build_inline(identity, None)
        now = time.monotonic()
        interval = rebuild_seconds()
        if not self._due(state, now, interval):
            return state["value"]
        if interval <= 0:
            return self._build_inline(identity, state)
        if now - max(state["built_at"], state["tried_at"]) >= interval:
            self._build_behind(identity)
        return state["value"]

    def _due(self, state: Dict[str, Any], now: float, interval: float) -> bool:
        if now - state["built_at"] > self.ttl:
            return True
        if self._version is None:
            return False
        if not state["dirty"] and (interval <= 0 or now - state["probed_at"] >= min(interval, PROBE_SECONDS)):
            state["probed_at"] = now
            try:
                state["dirty"] = self._version() != state["version"]
            except Exception:
                logger.warning("%s: could not ask the store for its version; serving the copy in hand", self.name)
        return bool(state["dirty"])

    # ── building ──

    def _fresh_state(self, identity: str) -> Dict[str, Any]:
        version = self._version() if self._version is not None else None
        value = self._build()
        now = time.monotonic()
        return {"identity": identity, "value": value, "version": version, "built_at": now, "probed_at": now,
                "tried_at": 0.0, "dirty": False}

    def _build_inline(self, identity: str, seen: Optional[Dict[str, Any]]) -> Any:
        """Build in this thread. Readers that arrive during a build wait for it and take its value."""
        epoch = self._epoch
        with self._building:
            state = self._state
            if state is not None and state is not seen and state["identity"] == identity:
                # Somebody else built it while this reader waited: theirs is as new as ours would be,
                # unless the store has moved on again since they started.
                if not self._due(state, time.monotonic(), 0.0):
                    return state["value"]
            state = self._fresh_state(identity)
            self.builds += 1
            if epoch == self._epoch:
                self._state = state
            return state["value"]

    def _build_behind(self, identity: str) -> None:
        if not self._building.acquire(blocking=False):
            return          # one rebuild is already running
        epoch = self._epoch
        state = self._state
        if state is not None:
            state["tried_at"] = time.monotonic()

        def work() -> None:
            try:
                fresh = self._fresh_state(identity)
                self.builds += 1
                if epoch == self._epoch and store_identity() == identity:
                    self._state = fresh
            except Exception:
                logger.warning("%s: the rebuild failed; serving the copy in hand and trying again later", self.name,
                               exc_info=True)
            finally:
                self._building.release()

        try:
            threading.Thread(target=work, name=f"rebuild-{self.name}", daemon=True).start()
        except Exception:
            self._building.release()
            raise

    # ── telling it something changed ──

    def mark_dirty(self) -> None:
        """Something this value is built from changed in this process: rebuild at the next chance."""
        state = self._state
        if state is not None:
            state["dirty"] = True

    def clear(self) -> None:
        """Forget the value. A build that is running now is thrown away when it finishes."""
        self._epoch += 1
        self._state = None

    def age(self) -> Optional[float]:
        state = self._state
        return None if state is None else time.monotonic() - state["built_at"]


def clear_all() -> None:
    """Forget every value in this process (tests; a restore from backup)."""
    for item in list(_registry):
        item.clear()
