"""Entries the importer leaves out, with the reason it reports. All data is invented."""

from __future__ import annotations

from typing import Any

import pytest

from nos_eye.username.importer import ImportReport, build_site_list
from nos_eye.username.schema import SiteList

SHA = "c" * 40


def sherlock_site(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "errorType": "status_code",
        "url": "https://site.example/{}",
        "urlMain": "https://site.example/",
        "username_claimed": "known",
    }
    entry.update(overrides)
    return entry


def maigret_site(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "tags": ["coding"],
        "checkType": "message",
        "presenseStrs": ["profile-header"],
        "absenceStrs": ["Page not found"],
        "alexaRank": 500,
        "urlMain": "https://site.example/",
        "url": "{urlMain}/people/{username}",
        "usernameClaimed": "known",
    }
    entry.update(overrides)
    return entry


def build(
    *, sherlock: dict[str, Any] | None = None, maigret: dict[str, Any] | None = None
) -> tuple[SiteList, ImportReport]:
    return build_site_list(
        sherlock=sherlock,
        sherlock_commit=SHA,
        maigret=None if maigret is None else {"sites": maigret},
        maigret_commit=SHA,
    )


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"errorType": "message", "errorMsg": [1, 2]}, "unexpected string list"),
        ({"errorType": "message", "errorMsg": []}, "message check without strings"),
        ({"errorType": "captcha_wall"}, "unsupported check type"),
        ({"errorCode": "404"}, "unexpected status list"),
        ({"errorCode": True}, "unexpected status list"),
        ({"regexCheck": 5}, "unexpected regex"),
        ({"username_claimed": ""}, "no known username"),
        ({"username_claimed": None}, "no known username"),
        ({"request_payload": {"q": "{}"}}, "not a plain GET"),
        ({"urlProbe": "https://api.site.example/{}/{region}"}, "unknown placeholder"),
        ({"url": "http://site.example/{}"}, "does not fit the schema (for example, not https)"),
    ],
)
def test_sherlock_entry_is_left_out_with_its_reason(overrides: dict[str, Any], reason: str) -> None:
    sites, report = build(sherlock={"Site": sherlock_site(**overrides)})
    assert sites.sites == ()
    assert dict(report.skipped) == {f"sherlock: {reason}": 1}
    assert not report.imported


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"requestMethod": "POST"}, "not a plain GET"),
        ({"ignore403": True}, "unreliable check"),
        ({"similarSearch": True}, "unreliable check"),
        ({"type": "gaia_id"}, "not a username check"),
        ({"usernameClaimed": None}, "no known username"),
        ({"requestHeadOnly": True}, "uses requestHeadOnly"),
        ({"absenceStrs": [], "presenseStrs": []}, "message check without strings"),
        ({"absenceStrs": {"a": 1}}, "unexpected string list"),
    ],
)
def test_maigret_entry_is_left_out_with_its_reason(overrides: dict[str, Any], reason: str) -> None:
    sites, report = build(maigret={"Site": maigret_site(**overrides)})
    assert sites.sites == ()
    assert dict(report.skipped) == {f"maigret: {reason}": 1}


def test_status_codes_of_a_missing_account_are_taken_from_the_entry() -> None:
    sites, _ = build(
        sherlock={
            "One": sherlock_site(url="https://one.example/{}", errorCode=404),
            "Many": sherlock_site(url="https://many.example/{}", errorCode=[404, 410, 451]),
        }
    )
    by_id = {site.id: site for site in sites.sites}
    assert by_id["one"].missing.status == (404,)
    assert by_id["many"].missing.status == (404, 410, 451)


def test_single_string_is_read_as_a_list_of_one() -> None:
    sites, _ = build(sherlock={"Site": sherlock_site(errorType="message", errorMsg="No such user")})
    assert sites.sites[0].missing.body_any == ("No such user",)


def test_redirect_check_without_its_own_address_probes_the_profile_address() -> None:
    sites, _ = build(sherlock={"Site": sherlock_site(errorType="response_url")})
    probe = sites.sites[0].probe
    assert probe is not None
    assert probe.url == "https://site.example/{username}"
    assert probe.follow_redirects is False


def test_two_names_that_become_one_id_are_imported_once() -> None:
    sites, report = build(
        maigret={
            "Code Place": maigret_site(urlMain="https://one.example/"),
            "code-place": maigret_site(urlMain="https://two.example/"),
        }
    )
    assert [site.id for site in sites.sites] == ["code-place"]
    assert sites.sites[0].profile_url == "https://one.example/people/{username}"
    assert report.skipped["maigret: duplicate id"] == 1


def test_two_names_for_one_address_are_imported_once() -> None:
    sites, report = build(
        maigret={
            "First": maigret_site(urlMain="https://www.site.example/"),
            "Second": maigret_site(urlMain="https://SITE.example"),
        }
    )
    assert [site.id for site in sites.sites] == ["first"]
    assert report.skipped["maigret: same probe URL as another site"] == 1
    assert report.imported == {"maigret": 1}


def test_entries_that_are_not_site_definitions_are_ignored() -> None:
    sites, report = build(sherlock={"$schema": {"url": "x"}, "Note": "not a site"})
    assert sites.sites == ()
    assert not report.skipped and not report.imported
