"""npm registry connector: the five cases of PLAN.md section 14."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.npm import NpmConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

USER = make_entity(EntityType.USERNAME, "sample-user")
PROFILE = "https://www.npmjs.com/~sample-user"


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("registry.npmjs.org"), path="/-/v1/search")


def run(entity=USER):  # type: ignore[no-untyped-def]
    return ConnectorHarness().run(NpmConnector(), entity)


def package(name: str, maintainer: str) -> dict[str, object]:
    return {
        "package": {
            "name": name,
            "version": "1.2.3",
            "date": "2026-01-02T03:04:05.000Z",
            "description": "Invented package",
            "publisher": {"username": maintainer, "email": f"{maintainer}@example.com"},
            "maintainers": [{"username": maintainer, "email": f"{maintainer}@example.com"}],
        }
    }


def test_normal_response_keeps_only_maintained_packages_and_no_email() -> None:
    with respx.mock(assert_all_called=False) as mock:
        search = route(mock).respond(
            json={
                "objects": [
                    package("@sample/tool", "sample-user"),
                    package("other-thing", "someone-else"),
                ],
                "total": 2,
            }
        )
        [result] = run()
    assert search.calls.last.request.url.params["text"] == "maintainer:sample-user"
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "npm_packages"
    assert finding.data == {
        "username": "sample-user",
        "profile_url": PROFILE,
        "packages": [
            {
                "name": "@sample/tool",
                "url": "https://www.npmjs.com/package/@sample/tool",
                "version": "1.2.3",
                "date": "2026-01-02T03:04:05.000Z",
            }
        ],
    }
    assert "@example.com" not in str(finding.data)
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.links == (Link("has_account", EntityRef.of(EntityType.ACCOUNT, PROFILE)),)


def test_empty_response_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json={"objects": [], "total": 0})
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429)
        with pytest.raises(BlockedError):
            run()


@pytest.mark.parametrize(
    "body", [b"<html></html>", b"[]", b'{"objects": {}}', b'{"objects": [{"package": 1}]}']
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


@pytest.mark.parametrize("name", ["Sample_User", "has+plus", "-leading"])
def test_invalid_name_is_skipped(name: str) -> None:
    [result] = run(make_entity(EntityType.USERNAME, name))
    assert result.outcome is Outcome.SKIPPED
