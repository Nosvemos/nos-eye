"""Site verification (PLAN.md section 9, "Building the list").

A site becomes `verified` when its known username is `found` and a random
username is `not_found`. A network error or a refusal (`blocked`) proves nothing
about the site's signals, so the site stays `unverified` and the next run checks
it again; a site that errors or refuses on two runs in a row is marked `failed`,
because it cannot be checked as listed. The
false-positive check sends more random names to verified sites; a site that
reports any of them as found is marked `failed`.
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
_ERROR_NOTE = "could not be checked"
# Outcomes that say nothing about whether the site's signals work.
_RETRY = frozenset({Outcome.ERROR, Outcome.BLOCKED})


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


def _after_error(site: Site, reason: str) -> tuple[HealthState, str]:
    earlier = site.health.note or ""
    if site.health.state == "unverified" and earlier.startswith(_ERROR_NOTE):
        return "failed", f"{_ERROR_NOTE} on two runs in a row: {reason}"
    return "unverified", f"{_ERROR_NOTE}: {reason}"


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
            if known.outcome in _RETRY:
                outcomes: tuple[Outcome, ...] = (known.outcome,)
                state, note = _after_error(site, known.reason)
            elif known.outcome is not Outcome.FOUND:
                outcomes = (known.outcome,)
                state, note = "failed", f"known username: {known.outcome}. {known.reason}"
            else:
                try:
                    name = random_username(site)
                except ValueError:
                    outcomes = (known.outcome,)
                    state = "failed"
                    note = "no random username fits the site's rule, so it cannot be checked"
                else:
                    random = await _probe(site, name, http)
                    outcomes = (known.outcome, random.outcome)
                    if random.outcome in _RETRY:
                        state, note = _after_error(site, random.reason)
                    elif random.outcome is Outcome.NOT_FOUND:
                        state, note = "verified", "known username found, random username not found"
                    else:
                        state = "failed"
                        note = f"random username: {random.outcome}. {random.reason}"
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
            try:
                for name in shared:
                    username = name if site.accepts(name) else random_username(site)
                    outcomes.append((await _probe(site, username, http)).outcome)
            except ValueError:
                note = "no random username fits the site's rule, so it cannot be checked"
                checked = with_health(site, "failed", clock.now(), note)
            else:
                checked, note = _false_positive_result(site, outcomes, names, clock)
            result = SiteCheck(checked, tuple(outcomes), note)
            if progress is not None:
                progress(result)
            return result

    return list(await asyncio.gather(*(check(site) for site in sites)))


def _false_positive_result(
    site: Site, outcomes: list[Outcome], names: int, clock: Clock
) -> tuple[Site, str]:
    if Outcome.FOUND in outcomes:
        note = f"a random username was found ({outcomes.count(Outcome.FOUND)} of {names})"
        return with_health(site, "failed", clock.now(), note), note
    return site, "no random username was found"
