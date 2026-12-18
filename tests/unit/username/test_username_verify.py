"""Site verification and the false-positive check, against mocked sites."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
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


def test_a_blocked_site_is_rechecked_before_it_fails() -> None:
    # A refusal says nothing about the site's signals, so one block is not enough.
    with respx.mock(assert_all_called=False) as mock:
        answer(mock, {"status_code": 403}, {"status_code": 403})
        check = verify()
    assert check.site.health.state == "unverified"
    assert check.outcomes == (Outcome.BLOCKED,)
    assert check.note.startswith("could not be checked")
    with respx.mock(assert_all_called=False) as mock:
        answer(mock, {"status_code": 403}, {"status_code": 403})
        again = verify(check.site)
    assert again.site.health.state == "failed"
    assert again.note.startswith("could not be checked on two runs in a row")
    assert "403" in again.note


def test_a_cloudflare_script_on_a_normal_page_is_not_a_block() -> None:
    page = '"profile"<script src="/cdn-cgi/challenge-platform/h/b/scripts/jsd/main.js"></script>'
    with respx.mock(assert_all_called=False) as mock:
        answer(mock, {"status_code": 200, "text": page}, {"status_code": 404})
        check = verify()
    assert check.site.health.state == "verified"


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


def test_site_without_a_fitting_random_name_fails_instead_of_crashing() -> None:
    site = make_site(health=Health(), username_regex=r"^known_user$")
    with respx.mock(assert_all_called=False) as mock:
        answer(mock, {"status_code": 200, "text": '"profile"'}, {"status_code": 404})
        check = verify(site)
    assert check.site.health.state == "failed"
    assert check.outcomes == (Outcome.FOUND,)
    assert "no random username" in check.note


def test_a_network_error_leaves_the_site_unverified() -> None:
    with respx.mock(assert_all_called=False) as mock:
        host = pinned("social.example")
        mock.get(scheme="https", host=host).mock(side_effect=httpx.ConnectError("down"))
        check = verify()
    assert check.outcomes == (Outcome.ERROR,)
    assert check.site.health.state == "unverified"
    assert "could not be checked" in check.note


def test_an_error_on_the_random_name_leaves_the_site_unverified() -> None:
    with respx.mock(assert_all_called=False) as mock:
        host = pinned("social.example")
        mock.get(scheme="https", host=host, path="/u/known_user").respond(
            status_code=200, text='"profile"'
        )
        mock.get(scheme="https", host=host).mock(side_effect=httpx.ConnectError("down"))
        check = verify()
    assert check.outcomes == (Outcome.FOUND, Outcome.ERROR)
    assert check.site.health.state == "unverified"


def test_a_second_error_in_a_row_fails_the_site() -> None:
    earlier = make_site(health=Health(note="could not be checked: social.example timed out."))
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("social.example")).mock(
            side_effect=httpx.ConnectError("down")
        )
        check = verify(earlier)
    assert check.site.health.state == "failed"
    assert check.note.startswith("could not be checked on two runs in a row")


def test_false_positive_check_survives_a_site_no_random_name_fits() -> None:
    narrow = make_site(health=Health(state="verified"), username_regex="^known_user$")
    [check] = run(lambda gateway: false_positive_check(gateway, [narrow], FakeClock(), names=2))
    assert check.site.health.state == "failed"
    assert "random username" in check.note
