"""Converting Sherlock- and Maigret-shaped entries (invented data) to the site schema."""

from __future__ import annotations

from typing import Any

import pytest

from nos_eye.username.importer import build_site_list
from nos_eye.username.schema import Health, SiteList

SHA_A = "a" * 40
SHA_B = "b" * 40

SHERLOCK: dict[str, Any] = {
    "$schema": "ignored",
    "Codeplace": {
        "errorType": "status_code",
        "url": "https://codeplace.example/{}",
        "urlMain": "https://codeplace.example/",
        "username_claimed": "known",
        "regexCheck": "^[a-z]+$",
    },
    "Chatroom": {
        "errorType": "message",
        "errorMsg": ["No such user", "User was removed"],
        "url": "https://chat.example/u/{}",
        "urlMain": "https://chat.example/",
        "username_claimed": "known",
    },
    "Redirector": {
        "errorType": "response_url",
        "errorUrl": "https://redirect.example/",
        "url": "https://redirect.example/{}",
        "urlProbe": "https://api.redirect.example/{}",
        "urlMain": "https://redirect.example/",
        "username_claimed": "known",
    },
    "Adult": {
        "errorType": "status_code",
        "isNSFW": True,
        "url": "https://x.example/{}",
        "urlMain": "https://x.example/",
        "username_claimed": "a",
    },
    "Poster": {
        "errorType": "status_code",
        "request_method": "POST",
        "url": "https://p.example/{}",
        "urlMain": "https://p.example/",
        "username_claimed": "a",
    },
    "Keyed": {
        "errorType": "status_code",
        "headers": {"Authorization": "Bearer x"},
        "url": "https://k.example/{}",
        "urlMain": "https://k.example/",
        "username_claimed": "a",
    },
    "Plain": {
        "errorType": "status_code",
        "url": "http://plain.example/{}",
        "urlMain": "http://plain.example/",
        "username_claimed": "a",
    },
    "Shared": {
        "errorType": "status_code",
        "url": "https://shared.example/{}",
        "urlMain": "https://shared.example/",
        "username_claimed": "a",
    },
}


def maigret_site(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "tags": ["coding", "us"],
        "checkType": "message",
        "presenseStrs": ["profile-header"],
        "absenceStrs": ["Page not found"],
        "alexaRank": 500,
        "urlMain": "https://shared.example/",
        "url": "{urlMain}/people/{username}",
        "usernameClaimed": "known",
        "usernameUnclaimed": "noonewouldeverusethis7",
        "errors": {"Please solve the captcha": "Captcha detected", "Oops": "Site error"},
    }
    entry.update(overrides)
    return entry


MAIGRET: dict[str, Any] = {
    "sites": {
        "Shared": maigret_site(),
        "Forum": maigret_site(engine="phpBB"),
        "Off": maigret_site(disabled=True),
        "Guarded": maigret_site(protection=["cf_js_challenge"]),
        "Dating": maigret_site(tags=["dating"]),
        "Faith": maigret_site(tags=["religion"]),
        "Obscure": maigret_site(alexaRank=5_000_000),
        "Unranked": maigret_site(alexaRank=None),
        "Tokened": maigret_site(headers={"x-token": "abc"}),
        "GitHub": maigret_site(),
        "HudsonRock": maigret_site(),
        "Odd": maigret_site(url="https://odd.example/{username}/{lang}"),
    }
}


def build(existing: SiteList | None = None) -> tuple[SiteList, Any]:
    return build_site_list(
        sherlock=SHERLOCK,
        sherlock_commit=SHA_A,
        maigret=MAIGRET,
        maigret_commit=SHA_B,
        existing=existing,
    )


def test_only_allowed_entries_are_imported() -> None:
    sites, report = build()
    assert [site.id for site in sites.sites] == ["chatroom", "codeplace", "redirector", "shared"]
    assert report.imported == {"sherlock": 3, "maigret": 1}
    reasons = set(report.skipped)
    assert {
        "maigret: shared forum engine",
        "maigret: disabled upstream",
        "maigret: protection label",
        "maigret: excluded category",
        "maigret: unranked or low rank",
        "maigret: uses headers",
        "maigret: has a dedicated connector",
        "maigret: searches leaked data",
        "maigret: unknown placeholder",
        "sherlock: adult content",
        "sherlock: not a plain GET",
        "sherlock: custom headers",
        "sherlock: also in maigret",
    } <= reasons
    assert all(site.health.state == "unverified" for site in sites.sites)
    assert "MIT" in sites.attribution


def test_signals_follow_the_check_type() -> None:
    sites = {site.id: site for site in build()[0].sites}

    code = sites["codeplace"]
    assert code.found.status == (200,) and code.missing.status == (404, 410)
    assert code.profile_url == "https://codeplace.example/{username}"
    assert code.username_regex == "^[a-z]+$"
    assert code.source.project == "sherlock" and code.source.commit == SHA_A

    chat = sites["chatroom"]
    assert chat.found.body_none == ("No such user", "User was removed")
    assert chat.missing.body_any == ("No such user", "User was removed")

    redirect = sites["redirector"]
    assert redirect.probe is not None
    assert redirect.probe.url == "https://api.redirect.example/{username}"
    assert redirect.probe.follow_redirects is False
    assert 302 in redirect.missing.status

    shared = sites["shared"]
    assert shared.source.project == "maigret"
    assert shared.profile_url == "https://shared.example/people/{username}"
    assert shared.found.body_any == ("profile-header",)
    assert shared.found.body_none == ("Page not found",)
    assert shared.missing.body_any == ("Page not found",)
    assert shared.blocked_body_any == ("Please solve the captcha",)
    assert shared.category == "coding"


def test_unchanged_entries_keep_their_health() -> None:
    first, _ = build()
    verified = Health(state="verified", note="checked")
    existing = SiteList(
        attribution=first.attribution,
        sites=tuple(
            site.model_copy(update={"health": verified}) if site.id == "codeplace" else site
            for site in first.sites
        ),
    )
    again, _ = build(existing)
    states = {site.id: site.health.state for site in again.sites}
    assert states["codeplace"] == "verified"
    assert states["chatroom"] == "unverified"


def test_changed_entries_are_unverified_again() -> None:
    first, _ = build()
    old = first.sites[1].model_copy(
        update={"health": Health(state="verified"), "known_username": "someone-else"}
    )
    existing = SiteList(
        attribution=first.attribution, sites=(first.sites[0], old, *first.sites[2:])
    )
    again, _ = build(existing)
    assert again.sites[1].health.state == "unverified"


def test_entries_with_turkish_letters_are_left_out() -> None:
    message = "Kullan" + chr(0x0131) + "c" + chr(0x0131) + " yok"
    data = {"Local": {**SHERLOCK["Chatroom"], "errorMsg": message}}
    sites, report = build_site_list(
        sherlock=data, sherlock_commit=SHA_A, maigret=None, maigret_commit=""
    )
    assert sites.sites == ()
    assert report.skipped["sherlock: contains Turkish-specific letters"] == 1


@pytest.mark.parametrize("bad_regex", ["(unclosed", "(?<!a+)b"])
def test_regex_that_python_cannot_compile_is_skipped(bad_regex: str) -> None:
    data = {"Codeplace": {**SHERLOCK["Codeplace"], "regexCheck": bad_regex}}
    sites, report = build_site_list(
        sherlock=data, sherlock_commit=SHA_A, maigret=None, maigret_commit=""
    )
    assert sites.sites == ()
    assert report.skipped["sherlock: regex does not compile in Python"] == 1


def test_shipped_site_list_is_valid() -> None:
    from nos_eye.username.schema import load_sites

    sites = load_sites()
    assert sites.sites
    for site in sites.sites:
        assert site.source.license == "MIT"
        assert len(site.source.commit) == 40
