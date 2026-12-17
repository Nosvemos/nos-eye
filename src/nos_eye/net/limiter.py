"""Request rate limits."""

from __future__ import annotations

import asyncio
import math
from collections import deque
from dataclasses import dataclass, field

from nos_eye.net.clock import Clock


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
    """A sliding-window limiter: waits until another request fits the rate."""

    def __init__(self, rate: Rate, clock: Clock) -> None:
        self._rate = rate
        self._clock = clock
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
                await self._clock.sleep(self._starts[0] + self._rate.per_seconds - now)
