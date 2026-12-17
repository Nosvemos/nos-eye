"""GitLab connector: the five cases of PLAN.md section 14."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.gitlab import GitLabConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

USER = make_entity(EntityType.USERNAME, "sample-user")
ACCOUNT = {
    "id": 42,
    "username": "sample-user",
    "name": "Sample Person",
    "state": "active",
    "avatar_url": "https://gitlab.com/uploads/avatar.png",
    "web_url": "https://gitlab.com/sample-user",
}


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("gitlab.com"), path="/api/v4/users")


def run(entity=USER):  # type: ignore[no-untyped-def]
    return ConnectorHarness().run(GitLabConnector(), entity)


def test_normal_response_keeps_no_personal_details() -> None:
    with respx.mock(assert_all_called=False) as mock:
        r = route(mock)
        r.respond(json=[ACCOUNT])
        [result] = run()
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "gitlab_account"
    assert finding.data == {
        "username": "sample-user",
        "web_url": "https://gitlab.com/sample-user",
        "id": 42,
        "state": "active",
    }
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.links == (
        Link("has_account", EntityRef.of(EntityType.ACCOUNT, "https://gitlab.com/sample-user")),
    )
    assert r.calls.last.request.url.params["username"] == "sample-user"


def test_empty_list_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=[])
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429)
        with pytest.raises(BlockedError):
            run()


@pytest.mark.parametrize(
    "body",
    [
        b"<html></html>",
        b"{}",
        b'[{"username": "someone-else", "web_url": "https://gitlab.com/someone-else"}]',
        b'[{"username": "sample-user", "web_url": "https://evil.example/sample-user"}]',
    ],
)
def test_malformed_response(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(200, content=body)
        with pytest.raises(MalformedResponseError):
            run()


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run()


def test_invalid_name_is_skipped() -> None:
    [result] = run(make_entity(EntityType.USERNAME, "-bad"))
    assert result.outcome is Outcome.SKIPPED
