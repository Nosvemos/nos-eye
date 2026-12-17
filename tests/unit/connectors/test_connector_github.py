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
}


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("api.github.com"), path="/users/sample-user")


def test_normal_response_keeps_no_personal_details() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=ACCOUNT)
        [result] = ConnectorHarness().run(GitHubConnector(), USER)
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
