"""HIBP breach catalog connector: the five cases of PLAN.md section 14 and stored fields."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.hibpcatalog import HibpCatalogConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")
BREACHES = [
    {
        "Name": "ExampleCom",
        "Title": "Example",
        "Domain": "example.com",
        "BreachDate": "2021-03-04",
        "AddedDate": "2021-05-01T00:00:00Z",
        "PwnCount": 1234,
        "Description": "<a href='https://evil.example'>Invented breach</a>",
        "DataClasses": ["Email addresses", "Passwords"],
        "IsVerified": True,
        "IsFabricated": False,
        "IsStealerLog": False,
    },
    {
        "Name": "ExampleComList",
        "Domain": "example.com",
        "BreachDate": "2022-01-01",
        "DataClasses": ["Email addresses"],
        "IsVerified": False,
        "IsSpamList": True,
    },
]


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("haveibeenpwned.com"), path="/api/v3/breaches")


def run() -> list:  # type: ignore[type-arg]
    return ConnectorHarness().run(HibpCatalogConnector(), DOMAIN)


def test_meta_needs_no_key_and_no_authorization() -> None:
    meta = HibpCatalogConnector.meta
    assert not meta.key_required
    assert meta.api_key_env is None
    assert not meta.needs_authorization


def test_normal_response_keeps_catalog_fields_only() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock).respond(json=BREACHES)
        [result] = run()
    assert result.outcome is Outcome.FOUND
    first, second = result.findings
    assert first.kind == "service_breach"
    assert first.data == {
        "name": "ExampleCom",
        "title": "Example",
        "breach_date": "2021-03-04",
        "added_date": "2021-05-01T00:00:00Z",
        "accounts": 1234,
        "data_classes": ["Email addresses", "Passwords"],
        "exposes_credentials": True,
        "domain": "example.com",
        "flags": ["Verified"],
    }
    assert "description" not in first.data
    assert first.confidence is Confidence.CONFIRMED
    assert first.evidence_url == "https://haveibeenpwned.com/api/v3/breach/ExampleCom"
    assert second.confidence is Confidence.WEAK
    assert second.data["flags"] == ["SpamList"]
    assert "haveibeenpwned.com" in first.confidence_reason
    request = sent.calls.last.request
    assert request.url.params["Domain"] == "example.com"
    assert "hibp-api-key" not in request.headers
    assert request.headers["user-agent"].startswith("nos-eye/")


def test_empty_response_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=[])
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND
    assert "no breach" in (result.message or "")


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429, headers={"retry-after": "2"}, json={"statusCode": 429})
        with pytest.raises(BlockedError):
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
