"""RubyGems connector: the five cases of PLAN.md section 14. Every answer is invented."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.rubygems import MAX_GEMS, RubyGemsConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

USER = make_entity(EntityType.USERNAME, "sample-user")
PROFILE = "https://rubygems.org/profiles/sample-user"


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(
        scheme="https", host=pinned("rubygems.org"), path="/api/v1/owners/sample-user/gems.json"
    )


def run(entity=USER):  # type: ignore[no-untyped-def]
    return ConnectorHarness().run(RubyGemsConnector(), entity)


def gem(name: str) -> dict[str, object]:
    return {
        "name": name,
        "version": "1.2.3",
        "version_created_at": "2026-01-02T03:04:05.000Z",
        "downloads": 1234,
        "authors": "Sample Person",
        "info": "Invented gem",
        "metadata": {"source_code_uri": "https://example.com/source"},
        "sha": "0" * 64,
    }


def test_normal_response_keeps_gem_names_and_no_authors() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock).respond(json=[gem("sample_tool")])
        [result] = run()
    assert sent.calls.last.request.headers["accept"] == "application/json"
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "rubygems_gems"
    assert finding.data == {
        "username": "sample-user",
        "profile_url": PROFILE,
        "gems": [
            {
                "name": "sample_tool",
                "url": "https://rubygems.org/gems/sample_tool",
                "version": "1.2.3",
                "date": "2026-01-02T03:04:05.000Z",
                "downloads": 1234,
            }
        ],
    }
    assert "Sample Person" not in str(finding.data)
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.links == (Link("has_account", EntityRef.of(EntityType.ACCOUNT, PROFILE)),)


def test_long_lists_are_capped_with_the_total() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=[gem(f"gem{index}") for index in range(MAX_GEMS + 5)])
        [result] = run()
    data = result.findings[0].data
    assert len(data["gems"]) == MAX_GEMS
    assert data["total"] == MAX_GEMS + 5


def test_unknown_handle_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(404, text="Owner could not be found.")
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND
    assert result.message == "RubyGems has no account with this name."


def test_empty_response_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=[])
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND
    assert result.message == "The RubyGems account owns no gems."


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429)
        with pytest.raises(BlockedError):
            run()


@pytest.mark.parametrize("body", [b"<html></html>", b"{}", b"[1]", b'[{"name": 5}]'])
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


@pytest.mark.parametrize("name", ["1leading-digit", "has.dot", "x", "has+plus"])
def test_invalid_name_is_skipped(name: str) -> None:
    [result] = run(make_entity(EntityType.USERNAME, name))
    assert result.outcome is Outcome.SKIPPED
