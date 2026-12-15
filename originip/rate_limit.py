"""Thread-safe token-bucket rate limiting."""

from __future__ import annotations

import threading
import time
from typing import Callable


class RateLimiter:
    """Simple blocking token bucket.

    ``rate`` is tokens per second.  ``rate <= 0`` disables limiting.  The
    bucket holds at most one token so calls are evenly spaced, which is
    friendlier to providers than bursts.
    """

    def __init__(
        self,
        rate: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.rate = max(0.0, float(rate))
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def acquire(self) -> float:
        """Block until a request may be made; return the waited seconds."""

        if self.rate <= 0:
            return 0.0
        interval = 1.0 / self.rate
        with self._lock:
            now = self._clock()
            wait = max(0.0, self._next_allowed - now)
            self._next_allowed = max(now, self._next_allowed) + interval
        if wait > 0:
            self._sleep(wait)
        return wait


class HostRateLimiter:
    """Per-host limiter used by the HTTP client.

    A single shared limiter is also useful for providers with a global quota
    (for example Shodan's one request per second).
    """

    def __init__(self, rate: float):
        self.rate = rate
        self._lock = threading.Lock()
        self._limiters: dict[str, RateLimiter] = {}

    def acquire(self, host: str) -> float:
        if self.rate <= 0:
            return 0.0
        with self._lock:
            limiter = self._limiters.get(host)
            if limiter is None:
                limiter = RateLimiter(self.rate)
                self._limiters[host] = limiter
        return limiter.acquire()
