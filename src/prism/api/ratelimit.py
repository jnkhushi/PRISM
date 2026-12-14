"""Request limits, kept in memory.

PRISM runs one API process (D-18), so a shared store would add a service without adding
protection. If a second process is ever added, the limits apply per process.
"""

import threading
import time
from collections import OrderedDict
from collections.abc import Callable

WINDOW_SECONDS = 60.0
MAX_KEYS = 10_000


class RateLimiter:
    """At most ``limit`` hits per key in each one-minute window."""

    def __init__(self, limit: int, clock: Callable[[], float] = time.monotonic) -> None:
        self._limit = limit
        self._clock = clock
        self._windows: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = self._clock()
        with self._lock:
            started, count = self._windows.get(key, (now, 0))
            if now - started >= WINDOW_SECONDS:
                started, count = now, 0
                self._windows.pop(key, None)  # re-inserted below at the newest end
            self._windows[key] = (started, count + 1)
            while len(self._windows) > MAX_KEYS:
                self._windows.popitem(last=False)
            return count < self._limit
