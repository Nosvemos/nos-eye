"""Site verification (PLAN.md section 9, "Building the list").

A site becomes `verified` when its known username is `found` and a random
username is `not_found`. The false-positive check sends more random names to
verified sites; a site that reports any of them as found is marked `failed`.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from nos_eye.models import Outcome
from nos_eye.net.clock import Clock
from nos_eye.net.errors import GatewayError
from nos_eye.net.gateway import Gateway, SourceHttp
from nos_eye.username.checker import Decision, SiteConnector, probe, random_username
from nos_eye.username.schema import HealthState, Site, with_health

DEFAULT_CONCURRENCY = 16


@dataclass(frozen=True)
class SiteCheck:
    site: Site
    outcomes: tuple[Outcome, ...]
    note: str


async def _probe(site: Site, username: str, http: SourceHttp) -> Decision:
    try:
        return await probe(site, username, http)
    except GatewayError as error:
        return Decision(error.outcome, str(error))


def _http(gateway: Gateway, site: Site) -> SourceHttp:
    policy = SiteConnector(site).meta.policy()
    assert policy is not None
    return gateway.for_source(policy)


async def verify_sites(
    gateway: Gateway,
    sites: Sequence[Site],
    clock: Clock,
    *,
    concurrency: int = DEFAULT_CONCURRENCY,
    progress: Callable[[SiteCheck], None] | None = None,
) -> list[SiteCheck]:
    """Check each site with its known username and one random username."""
    slots = asyncio.Semaphore(concurrency)

    async def check(site: Site) -> SiteCheck:
        async with slots:
            http = _http(gateway, site)
            known = await _probe(site, site.known_username, http)
            state: HealthState
            if known.outcome is not Outcome.FOUND:
                outcomes: tuple[Outcome, ...] = (known.outcome,)
                state, note = "failed", f"known username: {known.outcome}. {known.reason}"
            else:
                random = await _probe(site, random_username(site), http)
                outcomes = (known.outcome, random.outcome)
                if random.outcome is Outcome.NOT_FOUND:
                    state, note = "verified", "known username found, random username not found"
                else:
                    state, note = "failed", f"random username: {random.outcome}. {random.reason}"
            result = SiteCheck(with_health(site, state, clock.now(), note), outcomes, note)
            if progress is not None:
                progress(result)
            return result

    return list(await asyncio.gather(*(check(site) for site in sites)))


async def false_positive_check(
    gateway: Gateway,
    sites: Sequence[Site],
    clock: Clock,
    *,
    names: int = 5,
    concurrency: int = DEFAULT_CONCURRENCY,
    progress: Callable[[SiteCheck], None] | None = None,
) -> list[SiteCheck]:
    """Send `names` random usernames to each site. Any `found` fails the site."""
    slots = asyncio.Semaphore(concurrency)
    shared = [random_username() for _ in range(names)]

    async def check(site: Site) -> SiteCheck:
        async with slots:
            http = _http(gateway, site)
            outcomes = []
            for name in shared:
                username = name if site.accepts(name) else random_username(site)
                outcomes.append((await _probe(site, username, http)).outcome)
            if Outcome.FOUND in outcomes:
                note = f"a random username was found ({outcomes.count(Outcome.FOUND)} of {names})"
                checked = with_health(site, "failed", clock.now(), note)
            else:
                note = "no random username was found"
                checked = site
            result = SiteCheck(checked, tuple(outcomes), note)
            if progress is not None:
                progress(result)
            return result

    return list(await asyncio.gather(*(check(site) for site in sites)))
