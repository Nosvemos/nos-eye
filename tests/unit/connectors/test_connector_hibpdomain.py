"""HIBP domain and stealer log connectors: PLAN.md section 14, the key, and the scope rule."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import Connector
from nos_eye.connectors.hibpdomain import (
    MAX_ACCOUNTS,
    HibpDomainConnector,
    HibpStealerConnector,
)
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")
# HIBP's documented test key format: 32 hexadecimal characters. Not a real key.
KEY = "0" * 32

CASES: list[tuple[type[Connector], str, str, str]] = [
    (HibpDomainConnector, "/api/v3/breacheddomain/example.com", "breached_accounts", "breaches"),
    (
        HibpStealerConnector,
        "/api/v3/stealerlogsbyemaildomain/example.com",
        "stealer_log_accounts",
        "websites",
    ),
]
BODIES = {
    "breaches": {"alice": ["ExampleShop"], "bob": ["ExampleShop", "OtherSite"]},
    "websites": {"alice": ["login.example.net"], "bob": ["login.example.net", "mail.example"]},
}


def route(mock: respx.MockRouter, path: str) -> respx.Route:
    return mock.get(scheme="https", host=pinned("haveibeenpwned.com"), path=path)


def run(connector: type[Connector]) -> list[Any]:
    return ConnectorHarness(api_key=KEY).run(connector(), DOMAIN)


@pytest.mark.parametrize(("connector", "path", "kind", "field"), CASES)
def test_meta_needs_key_and_authorized_scope(
    connector: type[Connector], path: str, kind: str, field: str
) -> None:
    assert connector.meta.key_required
    assert connector.meta.api_key_env == "HIBP_API_KEY"
    assert connector.meta.needs_authorization


@pytest.mark.parametrize(("connector", "path", "kind", "field"), CASES)
def test_normal_response_keeps_aliases_and_names_only(
    connector: type[Connector], path: str, kind: str, field: str
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, path).respond(json=BODIES[field])
        [result] = run(connector)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == kind
    names = BODIES[field]["bob"]
    assert finding.data == {
        "accounts": 2,
        field: {names[0]: 2, names[1]: 1},
        "aliases": [
            {"alias": "alice", field: BODIES[field]["alice"]},
            {"alias": "bob", field: names},
        ],
        "truncated": False,
    }
    assert finding.confidence is Confidence.CONFIRMED
    assert "haveibeenpwned.com" in finding.confidence_reason
    assert finding.evidence_url == f"https://haveibeenpwned.com{path}"
    request = sent.calls.last.request
    assert request.headers["hibp-api-key"] == KEY
    assert request.headers["user-agent"].startswith("nos-eye/")


@pytest.mark.parametrize(("connector", "path", "kind", "field"), CASES)
def test_many_aliases_are_capped(
    connector: type[Connector], path: str, kind: str, field: str
) -> None:
    body = {f"user{i:05d}": ["ExampleShop"] for i in range(MAX_ACCOUNTS + 5)}
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).respond(json=body)
        [result] = run(connector)
    data = result.findings[0].data
    assert data["accounts"] == MAX_ACCOUNTS + 5
    assert len(data["aliases"]) == MAX_ACCOUNTS
    assert data["truncated"] is True


@pytest.mark.parametrize(("connector", "path", "kind", "field"), CASES)
@pytest.mark.parametrize("answer", [{"status_code": 404}, {"json": {}}])
def test_empty_response_is_not_found(
    connector: type[Connector], path: str, kind: str, field: str, answer: dict[str, Any]
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).respond(**answer)
        [result] = run(connector)
    assert result.outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize(("connector", "path", "kind", "field"), CASES)
def test_rate_limited_is_blocked(
    connector: type[Connector], path: str, kind: str, field: str
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).respond(429, headers={"retry-after": "2"}, json={"statusCode": 429})
        with pytest.raises(BlockedError):
            run(connector)


@pytest.mark.parametrize(("connector", "path", "kind", "field"), CASES)
def test_rejected_key_is_blocked_with_a_hint(
    connector: type[Connector], path: str, kind: str, field: str
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).respond(401, text="Access denied due to invalid hibp-api-key.")
        with pytest.raises(BlockedError, match="HIBP_API_KEY"):
            run(connector)


@pytest.mark.parametrize(("connector", "path", "kind", "field"), CASES)
def test_unverified_domain_is_blocked_with_a_hint(
    connector: type[Connector], path: str, kind: str, field: str
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).respond(403, text="Forbidden")
        with pytest.raises(BlockedError, match=r"(?i)verif"):
            run(connector)


@pytest.mark.parametrize(("connector", "path", "kind", "field"), CASES)
@pytest.mark.parametrize(
    "body", [b"<html></html>", b"[]", b'{"alice": "ExampleShop"}', b'{"alice": [1]}']
)
def test_malformed_response(
    connector: type[Connector], path: str, kind: str, field: str, body: bytes
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).respond(200, content=body)
        with pytest.raises(MalformedResponseError):
            run(connector)


@pytest.mark.parametrize(("connector", "path", "kind", "field"), CASES)
def test_timeout(connector: type[Connector], path: str, kind: str, field: str) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run(connector)
