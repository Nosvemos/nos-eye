"""HIBP connector: the five cases of PLAN.md section 14, the key, and stored fields."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.hibp import HibpConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

ADDRESS = make_entity(EntityType.EMAIL, "someone@example.com")
# HIBP's documented test key format: 32 hexadecimal characters. Not a real key.
KEY = "0" * 32
BREACHES = [
    {
        "Name": "ExampleShop",
        "Title": "Example Shop",
        "Domain": "shop.example",
        "BreachDate": "2019-05-01",
        "PwnCount": 1000,
        "Description": "<a href='https://evil.example'>Invented breach</a>",
        "DataClasses": ["Email addresses", "Passwords"],
        "IsVerified": True,
        "IsFabricated": False,
    },
    {
        "Name": "Doubtful",
        "BreachDate": "2020-01-01",
        "DataClasses": ["Email addresses"],
        "IsVerified": False,
    },
]


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(
        scheme="https",
        host=pinned("haveibeenpwned.com"),
        path="/api/v3/breachedaccount/someone@example.com",
    )


def run() -> list:  # type: ignore[type-arg]
    return ConnectorHarness(api_key=KEY).run(HibpConnector(), ADDRESS)


def test_normal_response_keeps_only_catalog_fields() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock).respond(json=BREACHES)
        [result] = run()
    assert result.outcome is Outcome.FOUND
    first, second = result.findings
    assert first.data == {
        "title": "Example Shop",
        "breach_date": "2019-05-01",
        "data_classes": ["Email addresses", "Passwords"],
        "exposes_credentials": True,
        "accounts": 1000,
        "name": "ExampleShop",
        "domain": "shop.example",
        "added_date": None,
        "flags": ["Verified"],
    }
    assert second.data["exposes_credentials"] is False
    assert second.data["title"] == "Doubtful"
    assert first.evidence_url == "https://haveibeenpwned.com/api/v3/breach/ExampleShop"
    assert first.confidence is Confidence.CONFIRMED
    assert second.confidence is Confidence.WEAK
    assert "haveibeenpwned.com" in first.confidence_reason
    request = sent.calls.last.request
    assert request.headers["hibp-api-key"] == KEY
    assert request.headers["user-agent"].startswith("nos-eye/")
    assert request.url.params["truncateResponse"] == "false"
    assert b"/breachedaccount/someone%40example.com" in request.url.raw_path


def test_no_breach_is_not_found_without_claiming_too_much() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(404)
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND
    assert "does not prove" in (result.message or "")


def test_empty_list_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=[])
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429, headers={"retry-after": "2"}, json={"statusCode": 429})
        with pytest.raises(BlockedError):
            run()


def test_rejected_key_is_blocked_with_a_hint() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(401, text="Access denied due to invalid hibp-api-key.")
        with pytest.raises(BlockedError, match="HIBP_API_KEY"):
            run()


@pytest.mark.parametrize("body", [b"<html></html>", b"{}", b'[{"Title": "no name"}]', b"[1]"])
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
