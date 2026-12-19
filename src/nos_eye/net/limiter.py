"""Request rate limits."""

from __future__ import annotations

import asyncio
import math
from collections import deque
from dataclasses import dataclass, field

from nos_eye.net.clock import Clock
from nos_eye.net.errors import RateLimitedError

# The longest a scan waits for room in a source's rate. A longer wait, such as for a
# source that allows a few requests an hour, ends the request instead of the scan
# standing still.
MAX_WAIT = 180.0


@dataclass(frozen=True)
class Rate:
    """At most `requests` requests in any window of `per_seconds` seconds."""

    requests: int
    per_seconds: float = field(kw_only=True)

    def __post_init__(self) -> None:
        if isinstance(self.requests, bool) or self.requests < 1:
            raise ValueError("A rate must allow at least one request.")
        if not (self.per_seconds > 0 and math.isfinite(self.per_seconds)):
            raise ValueError("A rate window must be a positive number of seconds.")


class RateLimiter:
    """A sliding-window limiter: waits until another request fits the rate.

    With `max_wait`, a request that would have to wait longer is refused with
    `RateLimitedError` and does not count against the rate.
    """

    def __init__(self, rate: Rate, clock: Clock, *, max_wait: float | None = None) -> None:
        self._rate = rate
        self._clock = clock
        self._max_wait = max_wait
        self._starts: deque[float] = deque()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = self._clock.monotonic()
                window_start = now - self._rate.per_seconds
                while self._starts and self._starts[0] <= window_start:
                    self._starts.popleft()
                if len(self._starts) < self._rate.requests:
                    self._starts.append(now)
                    return
                wait = self._starts[0] + self._rate.per_seconds - now
                if self._max_wait is not None and wait > self._max_wait:
                    raise RateLimitedError(
                        f"This source allows {self._rate.requests} requests in"
                        f" {self._rate.per_seconds:g} seconds. The next one fits in about"
                        f" {math.ceil(wait / 60)} minutes, so it was not sent."
                    )
                await self._clock.sleep(wait)
