"""RDAP connector: registry answers and bootstrap files with missing or broken parts."""

from __future__ import annotations

import json
from typing import Any

import pytest
import respx
from scanning import ConnectorHarness, fixture, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link, NewFinding
from nos_eye.connectors.rdap import RdapConnector
from nos_eye.models import EntityType, Outcome
from nos_eye.net.errors import MalformedResponseError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")
IP = make_entity(EntityType.IP, "93.184.216.34", entity_id=2)
REGISTRY_DOMAIN_URL = "https://rdap.verisign.example/com/v1/domain/example.com"
REGISTRY_IP_URL = "https://rdap.ripe.example/ip/93.184.216.34"
NAME_SERVER_LINKS = (
    Link("name_server", EntityRef(EntityType.HOST, "ns1.example.net")),
    Link("name_server", EntityRef(EntityType.HOST, "ns2.example.net")),
)
REGISTRAR_LINK = Link("registrar", EntityRef.of(EntityType.ORGANIZATION, "Example Registrar, Inc."))


def bootstrap(mock: respx.MockRouter, name: str = "dns") -> respx.Route:
    return mock.get(scheme="https", host=pinned("data.iana.org"), path=f"/rdap/{name}.json")


def rdap_org(mock: respx.MockRouter, path: str = "/domain/example.com") -> respx.Route:
    return mock.get(scheme="https", host=pinned("rdap.org"), path=path)


def domain_finding(body: Any, bootstrap_body: Any = None) -> NewFinding:
    """The finding for example.com when the registry answers with `body`."""
    with respx.mock(assert_all_called=False) as mock:
        bootstrap(mock).respond(
            json=fixture("rdap_bootstrap_dns.json") if bootstrap_body is None else bootstrap_body
        )
        rdap_org(mock).respond(302, headers={"location": REGISTRY_DOMAIN_URL})
        mock.get(
            scheme="https", host=pinned("rdap.verisign.example"), path="/com/v1/domain/example.com"
        ).respond(json=body)
        [result] = ConnectorHarness().run(RdapConnector(), DOMAIN)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    return finding


def ip_routes(mock: respx.MockRouter) -> respx.Route:
    bootstrap(mock, "ipv4").respond(json=fixture("rdap_bootstrap_ipv4.json"))
    rdap_org(mock, "/ip/93.184.216.34").respond(302, headers={"location": REGISTRY_IP_URL})
    return mock.get(scheme="https", host=pinned("rdap.ripe.example"), path="/ip/93.184.216.34")


# --- The IANA bootstrap file ------------------------------------------------


@pytest.mark.parametrize(
    "body", [[], {"version": "1.0"}, {"services": "none"}], ids=["list", "no-services", "text"]
)
def test_bootstrap_without_a_service_list_is_malformed(body: Any) -> None:
    with respx.mock(assert_all_called=False) as mock:
        bootstrap(mock).respond(json=body)
        lookup = rdap_org(mock)
        with pytest.raises(MalformedResponseError) as info:
            ConnectorHarness().run(RdapConnector(), DOMAIN)

    assert str(info.value) == "data.iana.org returned JSON in an unexpected shape."
    assert info.value.host == "data.iana.org"
    # Without a list of trusted registries, nothing is looked up.
    assert not lookup.called


def test_broken_bootstrap_entries_do_not_hide_the_valid_registry() -> None:
    services = [
        "not a service",
        [["org"]],
        [["net"], "https://rdap.text.example/"],
        [
            ["com"],
            [7, "https://rdap.badport.example:port/", "https://rdap.verisign.example/com/v1/"],
        ],
    ]

    finding = domain_finding(fixture("rdap_domain_example.json"), {"services": services})

    assert finding.evidence_url == REGISTRY_DOMAIN_URL
    assert finding.data["registrar"] == "Example Registrar, Inc."


# --- Domain records ---------------------------------------------------------


def test_name_servers_without_a_valid_name_are_left_out() -> None:
    body = fixture("rdap_domain_example.json")
    body["nameservers"] = [
        {"objectClassName": "nameserver"},
        "ns8.example.net",
        {"objectClassName": "nameserver", "ldhName": "not a host name"},
        {"objectClassName": "nameserver", "ldhName": "NS1.EXAMPLE.NET"},
    ]

    finding = domain_finding(body)

    assert finding.data["name_servers"] == ["ns1.example.net"]
    assert finding.links == (NAME_SERVER_LINKS[0], REGISTRAR_LINK)


def test_domain_without_a_registrar_names_none() -> None:
    body = fixture("rdap_domain_example.json")
    # Only the registrant, a person, is left, next to an entry that is no object.
    body["entities"] = ["C-0", body["entities"][1]]

    finding = domain_finding(body)

    assert finding.data["registrar"] is None
    assert finding.data["registrar_iana_id"] is None
    assert finding.links == NAME_SERVER_LINKS
    assert "Jane Example" not in json.dumps(finding.data)


@pytest.mark.parametrize(
    "card",
    [None, "vcard", ["vcard"], ["vcard", "Example Registrar, Inc."]],
    ids=["missing", "text", "short", "no-properties"],
)
def test_registrar_without_a_readable_card_keeps_its_iana_id(card: Any) -> None:
    body = fixture("rdap_domain_example.json")
    body["entities"][0]["vcardArray"] = card

    finding = domain_finding(body)

    assert finding.data["registrar"] is None
    assert finding.data["registrar_iana_id"] == "9999"
    assert finding.links == NAME_SERVER_LINKS


@pytest.mark.parametrize(
    "public_ids",
    [None, [], ["9999", {"type": "Tax ID", "identifier": "12-3456"}]],
    ids=["missing", "empty", "other-kinds"],
)
def test_registrar_without_an_iana_id_is_still_named(public_ids: Any) -> None:
    body = fixture("rdap_domain_example.json")
    body["entities"][0]["publicIds"] = public_ids

    finding = domain_finding(body)

    assert finding.data["registrar"] == "Example Registrar, Inc."
    assert finding.data["registrar_iana_id"] is None
    assert REGISTRAR_LINK in finding.links


def test_unreadable_events_are_ignored() -> None:
    body = fixture("rdap_domain_example.json")
    body["events"] = [
        "registration",
        {"eventAction": "expiration"},
        {"eventAction": 7, "eventDate": "2001-01-01T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": 20260814},
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
    ]

    finding = domain_finding(body)

    assert finding.data["registration"] == "1995-08-14T04:00:00Z"
    assert finding.data["expiration"] is None
    assert finding.data["last_changed"] is None


# --- IP network records -----------------------------------------------------


def test_ip_answer_that_is_not_a_network_is_malformed() -> None:
    with respx.mock(assert_all_called=False) as mock:
        ip_routes(mock).respond(json=fixture("rdap_domain_example.json"))
        with pytest.raises(MalformedResponseError) as info:
            ConnectorHarness().run(RdapConnector(), IP)

    assert str(info.value) == "rdap.ripe.example returned JSON in an unexpected shape."
    assert info.value.outcome is Outcome.ERROR


def test_unreadable_cidr_entries_are_left_out() -> None:
    body = fixture("rdap_ip_example.json")
    body["cidr0_cidrs"] = [
        "93.184.216.0/24",
        {"v4prefix": "93.184.216.0"},
        {"v4prefix": 1572395008, "length": 24},
        {"v4prefix": "93.184.216.0", "length": "24"},
        {"v6prefix": "2001:db8::", "length": 32},
        {"v4prefix": "93.184.216.0", "length": 24},
    ]

    with respx.mock(assert_all_called=False) as mock:
        ip_routes(mock).respond(json=body)
        [result] = ConnectorHarness().run(RdapConnector(), IP)

    [finding] = result.findings
    assert finding.data["cidrs"] == ["2001:db8::/32", "93.184.216.0/24"]
