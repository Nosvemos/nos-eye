"""Wayback Machine connector: the five cases of PLAN.md section 14."""

from __future__ import annotations

import json

import httpx
import pytest
import respx
from scanning import ConnectorHarness, fixture, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.wayback import WaybackConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("web.archive.org"), path="/cdx/search/cdx")


def test_normal_response() -> None:
    with respx.mock(assert_all_called=False) as mock:
        call = route(mock).respond(json=fixture("wayback_example.json"))
        [result] = ConnectorHarness().run(WaybackConnector(), DOMAIN)
    params = call.calls.last.request.url.params
    assert params["url"] == "example.com"
    assert params["matchType"] == "domain"
    assert params["limit"] == "100"

    assert result.outcome is Outcome.FOUND
    first, login, about = result.findings
    assert first.kind == "archived_url"
    assert first.data["captured_at"] == "2002-01-20T14:25:10+00:00"
    assert first.evidence_url == "https://web.archive.org/web/20020120142510/http://example.com/"
    assert first.confidence is Confidence.WEAK
    # The archived URL equals the target's name, so no separate host is linked.
    assert [link.type for link in first.links] == ["archived_url"]
    # Query strings can carry tokens; they are never stored.
    assert login.data["url"] == "https://www.example.com/login"
    assert "abc123" not in json.dumps([f.data for f in result.findings])
    assert Link("archived_host", EntityRef(EntityType.HOST, "www.example.com")) in login.links
    assert [link.type for link in about.links] == ["archived_url"]


@pytest.mark.parametrize("body", [b"[]", b'[["original", "timestamp", "statuscode", "mimetype"]]'])
def test_empty_response_is_not_found(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(200, content=body)
        [result] = ConnectorHarness().run(WaybackConnector(), DOMAIN)
    assert result.outcome is Outcome.NOT_FOUND


def test_blank_body_is_unknown() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(200, content=b"")
        [result] = ConnectorHarness().run(WaybackConnector(), DOMAIN)
    assert result.outcome is Outcome.UNKNOWN


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429, headers={"retry-after": "1"})
        with pytest.raises(BlockedError):
            ConnectorHarness().run(WaybackConnector(), DOMAIN)


@pytest.mark.parametrize(
    "body",
    [
        b"<html>",
        b"{}",
        b'[["url"], ["x"]]',
        b'[["original", "timestamp", "statuscode", "mimetype"], [1]]',
    ],
)
def test_malformed_response(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(200, content=body)
        with pytest.raises(MalformedResponseError):
            ConnectorHarness().run(WaybackConnector(), DOMAIN)


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            ConnectorHarness().run(WaybackConnector(), DOMAIN)
