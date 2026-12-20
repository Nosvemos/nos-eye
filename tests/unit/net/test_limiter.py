"""Tests for the rate limiter."""

from __future__ import annotations

import asyncio

import pytest
from fakes import FakeClock

from nos_eye.net.errors import RateLimitedError
from nos_eye.net.limiter import Rate, RateLimiter


def test_one_per_second_spaces_requests() -> None:
    clock = FakeClock()
    limiter = RateLimiter(Rate(1, per_seconds=1), clock)
    started: list[float] = []

    async def scenario() -> None:
        for _ in range(3):
            await limiter.acquire()
            started.append(clock.monotonic())

    asyncio.run(scenario())

    assert started == [0.0, 1.0, 2.0]


def test_window_allows_burst_then_waits() -> None:
    clock = FakeClock()
    limiter = RateLimiter(Rate(4, per_seconds=60), clock)
    started: list[float] = []

    async def scenario() -> None:
        for _ in range(5):
            await limiter.acquire()
            started.append(clock.monotonic())

    asyncio.run(scenario())

    assert started == [0.0, 0.0, 0.0, 0.0, 60.0]


def test_no_wait_after_the_window_has_passed() -> None:
    clock = FakeClock()
    limiter = RateLimiter(Rate(1, per_seconds=1), clock)

    async def scenario() -> None:
        await limiter.acquire()
        clock.advance(5)
        await limiter.acquire()

    asyncio.run(scenario())

    assert clock.sleeps == []


@pytest.mark.parametrize(("requests", "per_seconds"), [(0, 1), (1, 0), (-1, 1), (1, -5)])
def test_invalid_rate_is_rejected(requests: int, per_seconds: float) -> None:
    with pytest.raises(ValueError):
        Rate(requests, per_seconds=per_seconds)


def test_a_wait_longer_than_the_bound_is_refused_and_not_counted() -> None:
    clock = FakeClock()
    limiter = RateLimiter(Rate(2, per_seconds=3600), clock, max_wait=180)

    async def scenario() -> None:
        await limiter.acquire()
        await limiter.acquire()
        with pytest.raises(RateLimitedError, match="60 minutes"):
            await limiter.acquire()
        assert clock.monotonic() == 0.0
        # Near the end of the window the wait is short enough again.
        await clock.sleep(3500)
        await limiter.acquire()
        assert clock.monotonic() == 3600.0

    asyncio.run(scenario())
