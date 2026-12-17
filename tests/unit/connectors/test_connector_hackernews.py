"""Hacker News connector: the five cases of PLAN.md section 14."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.hackernews import HackerNewsConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

USER = make_entity(EntityType.USERNAME, "sample_user")
PROFILE = "https://news.ycombinator.com/user?id=sample_user"


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(
        scheme="https", host=pinned("hacker-news.firebaseio.com"), path="/v0/user/sample_user.json"
    )


def run(entity=USER):  # type: ignore[no-untyped-def]
    return ConnectorHarness().run(HackerNewsConnector(), entity)


def test_normal_response_keeps_no_about_text() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(
            json={
                "id": "sample_user",
                "created": 1700000000,
                "karma": 123,
                "about": "Invented text with personal details",
                "submitted": [1, 2, 3],
            }
        )
        [result] = run()
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "hackernews_account"
    assert finding.data == {
        "id": "sample_user",
        "profile_url": PROFILE,
        "created_at": "2023-11-14T22:13:20+00:00",
        "karma": 123,
    }
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.links == (Link("has_account", EntityRef.of(EntityType.ACCOUNT, PROFILE)),)


def test_null_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(200, content=b"null")
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429)
        with pytest.raises(BlockedError):
            run()


@pytest.mark.parametrize("body", [b"<html></html>", b"[]", b'{"id": "Sample_User"}'])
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
    [result] = run(make_entity(EntityType.USERNAME, "has.dot"))
    assert result.outcome is Outcome.SKIPPED
