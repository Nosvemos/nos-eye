"""Team Cymru ASN connector. It uses DNS only, so the five cases of PLAN.md
section 14 become: records, an empty answer, a missing name, a malformed
record, and a failing or timed-out lookup.
"""

from __future__ import annotations

import ipaddress

import pytest
from scanning import ConnectorHarness, FakeLookup, make_entity

from nos_eye.connectors.asn import AsnConnector, origin_name
from nos_eye.connectors.base import EntityRef, Link
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.dns import DnsError
from nos_eye.net.errors import MalformedResponseError

IP = make_entity(EntityType.IP, "93.184.216.34")
ORIGIN = "34.216.184.93.origin.asn.cymru.com"


def run(lookup: FakeLookup, entity=IP):  # type: ignore[no-untyped-def]
    harness = ConnectorHarness(lookup)
    return harness, harness.run(AsnConnector(), entity)


def test_origin_and_name_are_found() -> None:
    lookup = FakeLookup(
        {
            (ORIGIN, "TXT"): ["15133 | 93.184.216.0/24 | EU | ripencc | 2008-06-02"],
            ("AS15133.asn.cymru.com", "TXT"): [
                "15133 | US | arin | 2007-03-19 | EDGECAST - Example Networks, US"
            ],
        }
    )
    harness, [result] = run(lookup)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "asn"
    assert finding.data == {
        "asn": "AS15133",
        "prefix": "93.184.216.0/24",
        "country": "EU",
        "registry": "ripencc",
        "allocated": "2008-06-02",
        "as_name": "EDGECAST - Example Networks, US",
    }
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.links == (Link("announced_by", EntityRef(EntityType.ASN, "AS15133")),)
    assert [entry.host for entry in harness.audit.entries] == ["asn.cymru.com"] * 2


def test_several_origins_share_a_prefix() -> None:
    lookup = FakeLookup({(ORIGIN, "TXT"): ["64500 64501 | 93.184.216.0/24 | US | arin | "]})
    _, [result] = run(lookup)
    assert [f.data["asn"] for f in result.findings] == ["AS64500", "AS64501"]
    assert result.findings[0].data["allocated"] is None
    assert result.findings[0].data["as_name"] is None


def test_empty_answer_is_not_found() -> None:
    _, [result] = run(FakeLookup())
    assert result.outcome is Outcome.NOT_FOUND


def test_missing_name_is_not_found() -> None:
    _, [result] = run(FakeLookup(missing={ORIGIN}))
    assert result.outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize(
    "record", ["not a record", "x | 93.184.216.0/24 | US | arin | 2008", "1 | nope | US | a | b"]
)
def test_malformed_record(record: str) -> None:
    with pytest.raises(MalformedResponseError):
        run(FakeLookup({(ORIGIN, "TXT"): [record]}))


def test_failed_lookup_is_an_error() -> None:
    lookup = FakeLookup(errors={(ORIGIN, "TXT"): DnsError("The DNS lookup timed out.")})
    _, [result] = run(lookup)
    assert result.outcome is Outcome.ERROR


def test_failed_name_lookup_keeps_the_origin() -> None:
    lookup = FakeLookup(
        {(ORIGIN, "TXT"): ["15133 | 93.184.216.0/24 | EU | ripencc | 2008-06-02"]},
        errors={("AS15133.asn.cymru.com", "TXT"): DnsError("timed out")},
    )
    _, [found, failed] = run(lookup)
    assert found.outcome is Outcome.FOUND
    assert found.findings[0].data["as_name"] is None
    assert failed.outcome is Outcome.ERROR


def test_private_address_is_skipped() -> None:
    lookup = FakeLookup()
    _, [result] = run(lookup, make_entity(EntityType.IP, "10.0.0.1"))
    assert result.outcome is Outcome.SKIPPED
    assert lookup.queries == []


def test_ipv6_name_uses_reversed_nibbles() -> None:
    name = origin_name(ipaddress.IPv6Address("2001:db8::1"))
    assert name.startswith("1.0.0.0.")
    assert name.endswith(".8.b.d.0.1.0.0.2.origin6.asn.cymru.com")
    assert len(name.split(".")) == 32 + 4
