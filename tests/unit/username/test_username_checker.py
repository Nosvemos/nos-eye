"""The username decision rule (PLAN.md section 9) and the site connector."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned
from sites import make_site

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, RequestTimeoutError, TargetRejectedError
from nos_eye.net.gateway import Response
from nos_eye.username.checker import SiteConnector, decide, random_username
from nos_eye.username.schema import Health, Site


def response(status: int, body: str = "", **headers: str) -> Response:
    return Response(
        status=status, headers=headers, body=body.encode(), url="https://social.example/"
    )


SITE = make_site()


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (200, '{"profile": 1}', Outcome.FOUND),
        (404, "", Outcome.NOT_FOUND),
        (200, "<html>home page</html>", Outcome.UNKNOWN),
        (500, "", Outcome.UNKNOWN),
        (404, '{"profile": 1}', Outcome.NOT_FOUND),
        (403, '{"profile": 1}', Outcome.BLOCKED),
        (429, "", Outcome.BLOCKED),
        (200, "<title>Just a moment...</title>", Outcome.BLOCKED),
        (404, "<title>Just a moment...</title>", Outcome.BLOCKED),
    ],
)
def test_decision_rule(status: int, body: str, expected: Outcome) -> None:
    assert decide(SITE, response(status, body)).outcome is expected


def test_both_signals_is_unknown() -> None:
    site = make_site(missing={"status": [200], "body_any": ["not here"]})
    decision = decide(site, response(200, '"profile" but not here'))
    assert decision.outcome is Outcome.UNKNOWN
    assert "both signals" in decision.reason


def test_body_none_condition() -> None:
    site = make_site(
        found={"status": [200], "body_none": ["User not found"]},
        missing={"body_any": ["User not found"]},
    )
    assert decide(site, response(200, "Welcome")).outcome is Outcome.FOUND
    assert decide(site, response(200, "User not found")).outcome is Outcome.NOT_FOUND


def test_challenge_header_and_site_markers_are_blocked() -> None:
    assert decide(SITE, response(200, "{}", **{"cf-mitigated": "challenge"})).outcome is (
        Outcome.BLOCKED
    )
    site = make_site(blocked_body_any=["Please verify you are human"])
    assert decide(site, response(404, "Please verify you are human")).outcome is Outcome.BLOCKED


def probe_route(mock: respx.MockRouter, name: str = "sample_user") -> respx.Route:
    return mock.get(scheme="https", host=pinned("social.example"), path=f"/u/{name}")


def run(site: Site, name: str = "sample_user") -> list[Any]:
    return ConnectorHarness().run(SiteConnector(site), make_entity(EntityType.USERNAME, name))


def test_found_account_is_linked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        probe_route(mock).respond(200, text='{"profile": true}')
        [result] = run(SITE)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "account"
    assert finding.data["site"] == "social"
    assert finding.evidence_url == "https://social.example/u/sample_user"
    assert finding.confidence is Confidence.LIKELY
    assert "does not mean the same person" in finding.confidence_reason
    assert finding.links == (
        Link(
            "has_account", EntityRef.of(EntityType.ACCOUNT, "https://social.example/u/sample_user")
        ),
    )


def test_unverified_site_gives_weak_confidence() -> None:
    with respx.mock(assert_all_called=False) as mock:
        probe_route(mock).respond(200, text='{"profile": true}')
        [result] = run(make_site(health=Health()))
    assert result.findings[0].confidence is Confidence.WEAK


def test_missing_account() -> None:
    with respx.mock(assert_all_called=False) as mock:
        probe_route(mock).respond(404)
        [result] = run(SITE)
    assert result.outcome is Outcome.NOT_FOUND
    assert not result.findings


def test_empty_response_is_unknown() -> None:
    with respx.mock(assert_all_called=False) as mock:
        probe_route(mock).respond(200, content=b"")
        [result] = run(SITE)
    assert result.outcome is Outcome.UNKNOWN


def test_rate_limit_is_blocked_never_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        probe_route(mock).respond(429)
        with pytest.raises(BlockedError):
            run(SITE)


def test_forbidden_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        probe_route(mock).respond(403, text="Forbidden")
        [result] = run(SITE)
    assert result.outcome is Outcome.BLOCKED


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        probe_route(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run(SITE)


def test_username_outside_the_site_rule_sends_nothing() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = mock.get(scheme="https", host=pinned("social.example"))
        [result] = run(SITE, "No-Caps!")
    assert result.outcome is Outcome.SKIPPED
    assert not sent.called


def test_probe_url_and_unfollowed_redirect() -> None:
    site = make_site(
        probe={"url": "https://api.social.example/users/{username}", "follow_redirects": False},
        found={"status": [200]},
        missing={"status": [302]},
    )
    with respx.mock(assert_all_called=False) as mock:
        mock.get(
            scheme="https", host=pinned("api.social.example"), path="/users/sample_user"
        ).respond(302, headers={"location": "https://social.example/"})
        [result] = run(site)
    assert result.outcome is Outcome.NOT_FOUND


def test_redirect_to_another_site_is_an_error_not_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        probe_route(mock).respond(302, headers={"location": "https://elsewhere.example.net/login"})
        with pytest.raises(TargetRejectedError):
            run(SITE)


def test_username_in_the_host_name() -> None:
    site = make_site(
        id="blog",
        profile_url="https://{username}.blog.example/",
        username_regex=None,
    )
    assert site.base_hosts == frozenset({"blog.example"})
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("sample.blog.example"), path="/").respond(
            200, text='"profile"'
        )
        [result] = run(site, "sample")
    assert result.outcome is Outcome.FOUND
    # A name that cannot be a host label is never sent.
    assert not site.accepts("bad_name")


def test_leading_at_sign_is_dropped() -> None:
    with respx.mock(assert_all_called=False) as mock:
        probe_route(mock).respond(404)
        [result] = run(SITE, "@sample_user")
    assert result.outcome is Outcome.NOT_FOUND


def test_username_is_url_encoded() -> None:
    site = make_site(username_regex=None)
    assert site.url_for(site.profile_url, "a/b?c") == "https://social.example/u/a%2Fb%3Fc"


def test_random_usernames_fit_the_site() -> None:
    names = {random_username(SITE) for _ in range(20)}
    assert len(names) == 20
    assert all(SITE.accepts(name) for name in names)


@pytest.mark.parametrize(
    "overrides",
    [
        {"profile_url": "http://social.example/u/{username}"},
        {"profile_url": "https://social.example/u/"},
        {"profile_url": "https://user:pw@social.example/{username}"},
        {"id": "Bad Id"},
        {"username_regex": "(unclosed"},
        {"found": {}},
        {"probe": {"url": "https://social.example/{username}", "method": "POST"}},
    ],
)
def test_invalid_sites_are_rejected(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        make_site(**overrides)


@pytest.mark.parametrize(
    "regex",
    [
        r"^[A-Za-z0-9]{4,12}$",
        r"^[0-9]+$",
        r"\w+_\w+",
        r"^(?! )[\w -]{1,12}(?<! )$",
        r"^[a-zA-Z]{1,35}$",
    ],
)
def test_random_usernames_fit_narrow_rules(regex: str) -> None:
    site = make_site(username_regex=regex)
    names = {random_username(site) for _ in range(10)}
    assert len(names) == 10
    assert all(site.accepts(name) for name in names)


def test_random_username_refuses_an_impossible_rule() -> None:
    site = make_site(username_regex=r"^x$")
    with pytest.raises(ValueError, match="No random username"):
        random_username(site)


def test_a_site_rule_must_fit_the_whole_name_and_dots_are_never_a_name() -> None:
    site = SITE.model_copy(update={"username_regex": "[a-z0-9]{4,8}"})
    assert site.accepts("sample1")
    # A longer name only contains a piece that fits.
    assert not site.accepts("sample-name-too-long")
    assert not SITE.accepts(".") and not SITE.accepts("..")
