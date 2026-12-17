"""Site verification and the false-positive check, against mocked sites."""

from __future__ import annotations

import asyncio
from typing import Any

import respx
from fakes import FakeClock
from scanning import pinned, source_resolver
from sites import make_site

from nos_eye.models import Outcome
from nos_eye.net.gateway import Gateway
from nos_eye.username.schema import Health, Site
from nos_eye.username.verify import SiteCheck, false_positive_check, verify_sites

UNVERIFIED = make_site(health=Health())


def run(coroutine_factory: Any) -> list[SiteCheck]:
    async def main() -> list[SiteCheck]:
        async with Gateway(resolver=source_resolver(), clock=FakeClock()) as gateway:
            result: list[SiteCheck] = await coroutine_factory(gateway)
            return result

    return asyncio.run(main())


def answer(mock: respx.MockRouter, known: Any, other: Any) -> None:
    host = pinned("social.example")
    mock.get(scheme="https", host=host, path="/u/known_user").respond(**known)
    mock.get(scheme="https", host=host).respond(**other)


def verify(site: Site = UNVERIFIED) -> SiteCheck:
    [check] = run(lambda gateway: verify_sites(gateway, [site], FakeClock()))
    return check


def test_known_found_and_random_missing_is_verified() -> None:
    with respx.mock(assert_all_called=False) as mock:
        answer(mock, {"status_code": 200, "text": '"profile"'}, {"status_code": 404})
        check = verify()
    assert check.site.health.state == "verified"
    assert check.site.health.checked_at is not None
    assert check.outcomes == (Outcome.FOUND, Outcome.NOT_FOUND)


def test_site_that_finds_everyone_fails() -> None:
    with respx.mock(assert_all_called=False) as mock:
        answer(
            mock,
            {"status_code": 200, "text": '"profile"'},
            {"status_code": 200, "text": '"profile"'},
        )
        check = verify()
    assert check.site.health.state == "failed"
    assert "random username: found" in check.note


def test_blocked_site_fails_and_says_why() -> None:
    with respx.mock(assert_all_called=False) as mock:
        answer(mock, {"status_code": 403}, {"status_code": 403})
        check = verify()
    assert check.site.health.state == "failed"
    assert check.outcomes == (Outcome.BLOCKED,)


def test_network_errors_do_not_crash_the_check() -> None:
    with respx.mock(assert_all_called=False) as mock:
        answer(mock, {"status_code": 429}, {"status_code": 429})
        check = verify()
    assert check.outcomes == (Outcome.BLOCKED,)


def test_false_positive_check_fails_a_site_that_finds_random_names() -> None:
    with respx.mock(assert_all_called=False) as mock:
        answer(mock, {"status_code": 404}, {"status_code": 200, "text": '"profile"'})
        [check] = run(
            lambda gateway: false_positive_check(gateway, [make_site()], FakeClock(), names=5)
        )
    assert check.outcomes == (Outcome.FOUND,) * 5
    assert check.site.health.state == "failed"


def test_false_positive_check_keeps_a_good_site() -> None:
    with respx.mock(assert_all_called=False) as mock:
        answer(mock, {"status_code": 404}, {"status_code": 404})
        [check] = run(
            lambda gateway: false_positive_check(gateway, [make_site()], FakeClock(), names=5)
        )
    assert check.outcomes == (Outcome.NOT_FOUND,) * 5
    assert check.site.health.state == "verified"
