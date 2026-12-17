"""RDAP connector: the five cases of PLAN.md section 14, plus redirects and privacy."""

from __future__ import annotations

import json

import httpx
import pytest
import respx
from scanning import ConnectorHarness, fixture, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.rdap import RdapConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import (
    BlockedError,
    MalformedResponseError,
    RequestTimeoutError,
    TargetRejectedError,
)

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")
IP = make_entity(EntityType.IP, "93.184.216.34", entity_id=2)
REGISTRY_DOMAIN_URL = "https://rdap.verisign.example/com/v1/domain/example.com"
REGISTRY_IP_URL = "https://rdap.ripe.example/ip/93.184.216.34"


def bootstrap(mock: respx.MockRouter, name: str = "dns") -> respx.Route:
    return mock.get(scheme="https", host=pinned("data.iana.org"), path=f"/rdap/{name}.json")


def rdap_org(mock: respx.MockRouter, path: str = "/domain/example.com") -> respx.Route:
    return mock.get(scheme="https", host=pinned("rdap.org"), path=path)


def registry(mock: respx.MockRouter) -> respx.Route:
    return mock.get(
        scheme="https", host=pinned("rdap.verisign.example"), path="/com/v1/domain/example.com"
    )


def domain_routes(mock: respx.MockRouter, location: str = REGISTRY_DOMAIN_URL) -> respx.Route:
    bootstrap(mock).respond(json=fixture("rdap_bootstrap_dns.json"))
    rdap_org(mock).respond(302, headers={"location": location})
    return registry(mock)


def test_normal_domain_response() -> None:
    harness = ConnectorHarness()
    with respx.mock(assert_all_called=False) as mock:
        domain_routes(mock).respond(json=fixture("rdap_domain_example.json"))
        [result] = harness.run(RdapConnector(), DOMAIN)
        first_rdap = next(
            call for call in mock.calls if call.request.url.path.startswith("/domain")
        )
    # Headers stay with their origin, so only rdap.org gets the RDAP Accept header.
    assert first_rdap.request.headers["accept"] == "application/rdap+json"

    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "rdap_domain"
    assert finding.evidence_url == REGISTRY_DOMAIN_URL
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.data["registrar"] == "Example Registrar, Inc."
    assert finding.data["registrar_iana_id"] == "9999"
    assert finding.data["registration"] == "1995-08-14T04:00:00Z"
    assert finding.data["expiration"] == "2027-08-13T04:00:00Z"
    assert finding.data["name_servers"] == ["ns1.example.net", "ns2.example.net"]
    assert finding.data["dnssec"] is True
    assert finding.links == (
        Link("name_server", EntityRef(EntityType.HOST, "ns1.example.net")),
        Link("name_server", EntityRef(EntityType.HOST, "ns2.example.net")),
        Link("registrar", EntityRef.of(EntityType.ORGANIZATION, "Example Registrar, Inc.")),
    )
    # Contacts are never kept: no person, address, phone number, or email.
    stored = json.dumps(finding.data)
    for secret in ("Jane Example", "Example Street", "5555550100", "abuse@registrar.example"):
        assert secret not in stored
    assert {entry.host for entry in harness.audit.entries} == {
        "data.iana.org",
        "rdap.org",
        "rdap.verisign.example",
    }


def test_normal_ip_response_keeps_only_the_organization() -> None:
    with respx.mock(assert_all_called=False) as mock:
        bootstrap(mock, "ipv4").respond(json=fixture("rdap_bootstrap_ipv4.json"))
        rdap_org(mock, "/ip/93.184.216.34").respond(302, headers={"location": REGISTRY_IP_URL})
        mock.get(
            scheme="https", host=pinned("rdap.ripe.example"), path="/ip/93.184.216.34"
        ).respond(json=fixture("rdap_ip_example.json"))
        [result] = ConnectorHarness().run(RdapConnector(), IP)
    [finding] = result.findings
    assert finding.kind == "rdap_ip"
    assert finding.data["cidrs"] == ["93.184.216.0/24"]
    assert finding.data["country"] == "US"
    assert finding.data["organization"] == "Example Hosting Ltd"
    assert finding.links == (
        Link("allocated_to", EntityRef.of(EntityType.ORGANIZATION, "Example Hosting Ltd")),
    )
    stored = json.dumps(finding.data)
    assert "Jane Example" not in stored
    assert "Example Street" not in stored


def test_network_held_by_a_person_has_no_organization() -> None:
    body = fixture("rdap_ip_example.json")
    body["entities"][0]["vcardArray"][1][2] = ["kind", {}, "text", "individual"]
    with respx.mock(assert_all_called=False) as mock:
        bootstrap(mock, "ipv4").respond(json=fixture("rdap_bootstrap_ipv4.json"))
        rdap_org(mock, "/ip/93.184.216.34").respond(302, headers={"location": REGISTRY_IP_URL})
        mock.get(
            scheme="https", host=pinned("rdap.ripe.example"), path="/ip/93.184.216.34"
        ).respond(json=body)
        [result] = ConnectorHarness().run(RdapConnector(), IP)
    [finding] = result.findings
    assert finding.data["organization"] is None
    assert finding.links == ()
    assert "Example Hosting Ltd" not in json.dumps(finding.data)


def test_registry_without_record_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        domain_routes(mock).respond(404)
        [result] = ConnectorHarness().run(RdapConnector(), DOMAIN)
    assert result.outcome is Outcome.NOT_FOUND


def test_no_known_registry_is_unknown() -> None:
    with respx.mock(assert_all_called=False) as mock:
        bootstrap(mock).respond(json=fixture("rdap_bootstrap_dns.json"))
        rdap_org(mock).respond(404)
        [result] = ConnectorHarness().run(RdapConnector(), DOMAIN)
    assert result.outcome is Outcome.UNKNOWN


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        domain_routes(mock).respond(429, headers={"retry-after": "2"})
        with pytest.raises(BlockedError):
            ConnectorHarness().run(RdapConnector(), DOMAIN)


@pytest.mark.parametrize(
    "body", [b"<html>", b"[]", b'{"objectClassName": "entity"}'], ids=["html", "list", "class"]
)
def test_malformed_response(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        domain_routes(mock).respond(200, content=body)
        with pytest.raises(MalformedResponseError):
            ConnectorHarness().run(RdapConnector(), DOMAIN)


def test_malformed_bootstrap() -> None:
    with respx.mock(assert_all_called=False) as mock:
        bootstrap(mock).respond(json={"services": []})
        with pytest.raises(MalformedResponseError):
            ConnectorHarness().run(RdapConnector(), DOMAIN)


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        domain_routes(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            ConnectorHarness().run(RdapConnector(), DOMAIN)


@pytest.mark.parametrize(
    "location",
    [
        "https://rdap.attacker.example/domain/example.com",
        # Listed in the bootstrap file, but only over plain HTTP.
        "https://rdap.plain.example/domain/example.com",
    ],
)
def test_redirect_outside_the_bootstrap_is_refused(location: str) -> None:
    with respx.mock(assert_all_called=False) as mock:
        domain_routes(mock, location)
        with pytest.raises(TargetRejectedError):
            ConnectorHarness().run(RdapConnector(), DOMAIN)


def test_bootstrap_is_read_once_per_connector() -> None:
    connector = RdapConnector()
    with respx.mock(assert_all_called=False) as mock:
        boot = bootstrap(mock).respond(json=fixture("rdap_bootstrap_dns.json"))
        rdap_org(mock).respond(302, headers={"location": REGISTRY_DOMAIN_URL})
        registry(mock).respond(json=fixture("rdap_domain_example.json"))
        harness = ConnectorHarness()
        harness.run(connector, DOMAIN)
        harness.run(connector, DOMAIN)
    assert boot.call_count == 1
