"""GitHub connector: the five cases of PLAN.md section 14, and the token."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.github import GitHubConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

USER = make_entity(EntityType.USERNAME, "sample-user")
# An invented value shaped like a token. It is not a real token.
TOKEN = "ghp_test0000000000000000000000000000000"

ACCOUNT = {
    "login": "sample-user",
    "id": 1234,
    "type": "User",
    "html_url": "https://github.com/sample-user",
    "name": "Sample Person",
    "location": "Example City",
    "email": "sample@example.com",
    "bio": "Invented profile",
    "created_at": "2020-01-02T03:04:05Z",
    "updated_at": "2026-01-02T03:04:05Z",
    "public_repos": 7,
    "site_admin": False,
    "blog": "blog.example",
    "followers": 3,
    "following": 4,
    "avatar_url": "https://avatars.example/u/1234",
    "twitter_username": "sample_tw",
}
SOCIAL = [{"provider": "mastodon", "url": "https://social.example/@sample"}]


def route(mock: respx.MockRouter) -> respx.Route:
    mock.get(
        scheme="https", host=pinned("api.github.com"), path="/users/sample-user/social_accounts"
    ).respond(json=SOCIAL)
    return mock.get(scheme="https", host=pinned("api.github.com"), path="/users/sample-user")


def test_normal_response_keeps_account_facts_and_profile() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=ACCOUNT)
        [result, profile] = ConnectorHarness().run(GitHubConnector(), USER)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "github_account"
    assert finding.data == {
        "login": "sample-user",
        "id": 1234,
        "type": "User",
        "html_url": "https://github.com/sample-user",
        "created_at": "2020-01-02T03:04:05Z",
        "updated_at": "2026-01-02T03:04:05Z",
        "public_repos": 7,
    }
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.evidence_url == "https://github.com/sample-user"
    assert finding.links == (
        Link("has_account", EntityRef.of(EntityType.ACCOUNT, "https://github.com/sample-user")),
    )
    summary, *links = profile.findings
    assert summary.kind == "profile"
    assert summary.data == {
        "site": "GitHub",
        "url": "https://github.com/sample-user",
        "uid": "1234",
        "username": "sample-user",
        "fullname": "Sample Person",
        "bio": "Invented profile",
        "location": "Example City",
        "website": "https://blog.example",
        "email": "sample@example.com",
        "image": "https://avatars.example/u/1234",
        "followers": 3,
        "following": 4,
        "created_at": "2020-01-02T03:04:05+00:00",
        "links": [
            "https://blog.example",
            "https://social.example/@sample",
            "https://twitter.com/sample_tw",
        ],
    }
    assert Link("lists_email", EntityRef.of(EntityType.EMAIL, "sample@example.com")) in (
        summary.links
    )
    assert [link.kind for link in links] == ["linked_account"] * 3
    assert all(link.confidence is Confidence.WEAK for link in links)
    assert all(link.data["verified"] is False for link in links)


def test_failed_social_accounts_call_keeps_the_account_and_the_profile() -> None:
    results: list = []
    with respx.mock(assert_all_called=False) as mock:
        mock.get(
            scheme="https",
            host=pinned("api.github.com"),
            path="/users/sample-user/social_accounts",
        ).mock(side_effect=httpx.ReadTimeout("slow"))
        mock.get(scheme="https", host=pinned("api.github.com"), path="/users/sample-user").respond(
            json=ACCOUNT
        )
        with pytest.raises(RequestTimeoutError):
            ConnectorHarness().run(GitHubConnector(), USER, into=results)
    # The profile from the first answer is not lost with the second call.
    account, profile = results
    assert account.findings[0].kind == "github_account"
    assert profile.outcome is Outcome.FOUND and profile.findings


def test_missing_account_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(404, json={"message": "Not Found"})
        [result] = ConnectorHarness().run(GitHubConnector(), USER)
    assert result.outcome is Outcome.NOT_FOUND


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429)
        with pytest.raises(BlockedError):
            ConnectorHarness().run(GitHubConnector(), USER)


def test_used_up_hourly_limit_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(403, headers={"x-ratelimit-remaining": "0"})
        with pytest.raises(BlockedError, match="GITHUB_TOKEN"):
            ConnectorHarness().run(GitHubConnector(), USER)


@pytest.mark.parametrize(
    "body",
    [
        b"<html></html>",
        b"[]",
        b'{"login": 5}',
        b'{"login": "someone-else", "html_url": "https://github.com/someone-else"}',
        b'{"login": "sample-user", "html_url": "https://evil.example/sample-user"}',
    ],
)
def test_malformed_response(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(200, content=body)
        with pytest.raises(MalformedResponseError):
            ConnectorHarness().run(GitHubConnector(), USER)


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            ConnectorHarness().run(GitHubConnector(), USER)


def test_token_is_sent_when_set() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock).respond(json=ACCOUNT)
        ConnectorHarness(api_key=TOKEN).run(GitHubConnector(), USER)
    assert sent.calls.last.request.headers["authorization"] == f"Bearer {TOKEN}"


def test_invalid_name_is_skipped_without_a_request() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = mock.get(scheme="https", host=pinned("api.github.com"))
        [result] = ConnectorHarness().run(
            GitHubConnector(), make_entity(EntityType.USERNAME, "no_underscores")
        )
    assert result.outcome is Outcome.SKIPPED
    assert not sent.called
