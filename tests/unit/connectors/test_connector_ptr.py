"""Reverse DNS (PTR).

The DNS forms of the five cases of PLAN.md section 14: a record, no record, a
lookup that fails, an answer that is not a host name, and a forward lookup that
fails. Every answer is invented.
"""

from __future__ import annotations

import pytest
from scanning import ConnectorHarness, FakeLookup, make_entity

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.ptr import PtrConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.dns import DnsError

IP = "93.184.216.34"
REVERSE = "34.216.184.93.in-addr.arpa"
HOST = "host.example.com"


def run(lookup: FakeLookup, address: str = IP):  # type: ignore[no-untyped-def]
    return ConnectorHarness(lookup).run(PtrConnector(), make_entity(EntityType.IP, address))


def test_forward_confirmed_name_is_confirmed() -> None:
    lookup = FakeLookup({(REVERSE, "PTR"): ["Host.Example.com."], (HOST, "A"): [IP]})
    [result] = run(lookup)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "reverse_dns"
    assert finding.data == {"hostname": HOST, "forward_confirmed": True}
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.links == (Link("reverse_hostname", EntityRef.of(EntityType.HOST, HOST)),)


def test_name_that_does_not_point_back_is_weak() -> None:
    lookup = FakeLookup({(REVERSE, "PTR"): [f"{HOST}."], (HOST, "A"): ["192.0.2.1"]})
    [result] = run(lookup)
    [finding] = result.findings
    assert finding.data["forward_confirmed"] is False
    assert finding.confidence is Confidence.WEAK


def test_no_ptr_record_is_not_found() -> None:
    [result] = run(FakeLookup(missing={REVERSE}))
    assert result.outcome is Outcome.NOT_FOUND


def test_failing_lookup_is_an_error() -> None:
    [result] = run(FakeLookup(errors={(REVERSE, "PTR"): DnsError("timed out", host=REVERSE)}))
    assert result.outcome is Outcome.ERROR


def test_invalid_name_is_unknown() -> None:
    [result] = run(FakeLookup({(REVERSE, "PTR"): ["not a host name!."]}))
    assert result.outcome is Outcome.UNKNOWN


def test_failing_forward_lookup_keeps_the_name_unconfirmed() -> None:
    lookup = FakeLookup(
        {(REVERSE, "PTR"): [f"{HOST}."]},
        errors={(HOST, "A"): DnsError("timed out", host=HOST)},
    )
    found, error = run(lookup)
    assert found.outcome is Outcome.FOUND
    assert found.findings[0].data["forward_confirmed"] is None
    assert error.outcome is Outcome.ERROR


def test_ipv6_uses_ip6_arpa_and_aaaa() -> None:
    address = "2606:2800:220:1:248:1893:25c8:1946"
    reverse = "6.4.9.1.8.c.5.2.3.9.8.1.8.4.2.0.1.0.0.0.0.2.2.0.0.0.8.2.6.0.6.2.ip6.arpa"
    lookup = FakeLookup({(reverse, "PTR"): [f"{HOST}."], (HOST, "AAAA"): [address]})
    [result] = run(lookup, address)
    assert result.findings[0].data["forward_confirmed"] is True


@pytest.mark.parametrize("address", ["10.0.0.1", "127.0.0.1"])
def test_private_addresses_are_skipped(address: str) -> None:
    lookup = FakeLookup()
    [result] = run(lookup, address)
    assert result.outcome is Outcome.SKIPPED
    assert lookup.queries == []
