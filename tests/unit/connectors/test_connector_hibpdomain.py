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
    HibpStealerCustomersConnector,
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


# HIBP's public breach catalog, which hibp-domain joins the breach names with.
CATALOG = [
    {
        "Name": "ExampleShop",
        "Title": "Example Shop",
        "Domain": "shop.example",
        "BreachDate": "2019-05-01",
        "AddedDate": "2019-06-01T00:00:00Z",
        "PwnCount": 1000,
        "Description": "Invented.",
        "DataClasses": ["Email addresses", "Passwords"],
        "IsVerified": True,
    },
    {
        "Name": "OtherSite",
        "Title": "Other Site",
        "BreachDate": "2021-02-03",
        "DataClasses": ["Email addresses", "Names"],
        "IsVerified": False,
    },
]


def route(mock: respx.MockRouter, path: str) -> respx.Route:
    catalog(mock).respond(json=CATALOG)
    return mock.get(scheme="https", host=pinned("haveibeenpwned.com"), path=path)


def catalog(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("haveibeenpwned.com"), path="/api/v3/breaches")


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
    finding = result.findings[0]
    assert finding.kind == kind
    names = BODIES[field]["bob"]
    assert finding.data["accounts"] == 2
    assert finding.data[field] == {names[0]: 2, names[1]: 1}
    assert [(row["alias"], row[field]) for row in finding.data["aliases"]] == [
        ("alice", BODIES[field]["alice"]),
        ("bob", names),
    ]
    assert finding.data["truncated"] is False
    assert finding.confidence is Confidence.CONFIRMED
    assert "haveibeenpwned.com" in finding.confidence_reason
    assert finding.evidence_url == f"https://haveibeenpwned.com{path}"
    request = sent.calls.last.request
    assert request.headers["hibp-api-key"] == KEY
    assert request.headers["user-agent"].startswith("nos-eye/")


def test_domain_search_marks_addresses_with_sign_in_data_exposed() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, CASES[0][1]).respond(
            json={"alice": ["OtherSite"], "bob": ["ExampleShop", "OtherSite"]}
        )
        [result] = run(HibpDomainConnector)
    summary = result.findings[0]
    assert summary.data["credential_accounts"] == 1
    assert summary.data["latest_breach"] == {"name": "OtherSite", "breach_date": "2021-02-03"}
    exposed = {row["alias"]: row["exposes_credentials"] for row in summary.data["aliases"]}
    assert exposed == {"alice": False, "bob": True}


def test_domain_search_gives_each_breach_its_own_finding() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, CASES[0][1]).respond(
            json={"alice": ["OtherSite"], "bob": ["ExampleShop", "OtherSite", "Gone"]}
        )
        [result] = run(HibpDomainConnector)
    breaches = {f.data["name"]: f for f in result.findings if f.kind == "domain_breach"}
    assert list(breaches) == ["OtherSite", "ExampleShop", "Gone"]
    shop = breaches["ExampleShop"]
    assert shop.data["title"] == "Example Shop"
    assert shop.data["breach_date"] == "2019-05-01"
    assert shop.data["data_classes"] == ["Email addresses", "Passwords"]
    assert shop.data["exposes_credentials"] is True
    assert shop.data["addresses"] == 1
    assert shop.data["aliases"] == ["bob"]
    assert shop.confidence is Confidence.CONFIRMED
    assert "Description" not in shop.data and "description" not in shop.data
    other = breaches["OtherSite"]
    assert other.data["addresses"] == 2
    assert other.confidence is Confidence.WEAK
    # A breach missing from the catalog is still reported, without details.
    assert breaches["Gone"].data["in_catalog"] is False
    assert breaches["Gone"].confidence is Confidence.CONFIRMED


def test_failed_catalog_keeps_the_domain_search_and_reports_the_failure() -> None:
    results: list[Any] = []
    with respx.mock(assert_all_called=False) as mock:
        route(mock, CASES[0][1]).respond(json=BODIES["breaches"])
        catalog(mock).respond(503)
        with pytest.raises(BlockedError):
            ConnectorHarness(api_key=KEY).run(HibpDomainConnector(), DOMAIN, into=results)
    [found] = results
    assert found.outcome is Outcome.FOUND
    [summary] = found.findings
    assert summary.kind == "breached_accounts"
    assert "credential_accounts" not in summary.data


def test_catalog_read_needs_no_key() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, CASES[0][1]).respond(json=BODIES["breaches"])
        sent = catalog(mock).respond(json=CATALOG)
        run(HibpDomainConnector)
    assert "hibp-api-key" not in sent.calls.last.request.headers


# --- hibp-stealer-customers ------------------------------------------------------------

CUSTOMERS_PATH = "/api/v3/stealerlogsbywebsitedomain/example.com"


def test_customers_keep_only_counts() -> None:
    meta = HibpStealerCustomersConnector.meta
    assert meta.key_required and meta.needs_authorization
    body = ["andy@mail.example", "jane@mail.example", "max@other.example"]
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, CUSTOMERS_PATH).respond(json=body)
        [result] = run(HibpStealerCustomersConnector)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "stealer_log_customers"
    assert finding.data == {
        "accounts": 3,
        "email_domains": {"mail.example": 2, "other.example": 1},
    }
    assert "andy" not in str(finding.data)
    assert sent.calls.last.request.headers["hibp-api-key"] == KEY


@pytest.mark.parametrize("answer", [{"status_code": 404}, {"json": []}])
def test_customers_none_is_not_found(answer: dict[str, Any]) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, CUSTOMERS_PATH).respond(**answer)
        [result] = run(HibpStealerCustomersConnector)
    assert result.outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        ({"status_code": 429, "headers": {"retry-after": "2"}}, BlockedError),
        ({"status_code": 403, "text": "Forbidden"}, BlockedError),
        ({"status_code": 200, "content": b"{}"}, MalformedResponseError),
        ({"status_code": 200, "content": b"[1]"}, MalformedResponseError),
    ],
)
def test_customers_failures(answer: dict[str, Any], error: type[Exception]) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, CUSTOMERS_PATH).respond(**answer)
        with pytest.raises(error):
            run(HibpStealerCustomersConnector)


def test_customers_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, CUSTOMERS_PATH).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run(HibpStealerCustomersConnector)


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
