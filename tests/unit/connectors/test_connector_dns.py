"""DNS connector. DNS has no HTTP status, so the five cases of PLAN.md section 14
become: records, an empty answer, a missing name, a failing server, and a timeout.
"""

from __future__ import annotations

from scanning import ConnectorHarness, FakeLookup, make_entity

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.dns import DnsConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.dns import DnsError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")
HOST = make_entity(EntityType.HOST, "www.example.com", entity_id=2)

RECORDS = {
    ("example.com", "A"): ["93.184.216.34"],
    ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
    ("example.com", "MX"): ["10 mail.example.com.", "20 example.com."],
    ("example.com", "NS"): ["ns1.example.net.", "ns2.example.net."],
    ("example.com", "TXT"): [
        "v=spf1 ip4:192.0.2.0/24 include:_spf.mail.example.net -all",
        "site-verification=abc",
    ],
    ("_dmarc.example.com", "TXT"): [
        "v=DMARC1; p=reject; sp=none; rua=mailto:reports@dmarc.example.org; pct=100"
    ],
}


def run(lookup: FakeLookup, entity=DOMAIN):  # type: ignore[no-untyped-def]
    harness = ConnectorHarness(lookup)
    return harness, harness.run(DnsConnector(), entity)


def test_records_are_found() -> None:
    harness, results = run(FakeLookup(RECORDS))
    assert [result.outcome for result in results] == [Outcome.FOUND] * 6
    a, aaaa, mx, ns, txt, dmarc = (result.findings for result in results)

    assert a[0].kind == "dns_a"
    assert a[0].data == {"address": "93.184.216.34"}
    assert a[0].links == (Link("resolves_to", EntityRef(EntityType.IP, "93.184.216.34")),)
    assert a[0].confidence is Confidence.CONFIRMED
    assert a[0].fetched_at == harness.clock.now()
    assert aaaa[0].links[0].target.type is EntityType.IP

    assert [f.data for f in mx] == [
        {"preference": 10, "exchange": "mail.example.com"},
        {"preference": 20, "exchange": "example.com"},
    ]
    # An MX pointing at the domain itself links nothing.
    assert mx[0].links == (Link("mail_server", EntityRef(EntityType.HOST, "mail.example.com")),)
    assert mx[1].links == ()
    assert [f.links[0].target.value for f in ns] == ["ns1.example.net", "ns2.example.net"]

    spf, other = txt
    assert spf.kind == "spf"
    assert spf.data["all"] == "-"
    assert spf.data["includes"] == ["_spf.mail.example.net"]
    assert other.kind == "dns_txt"
    assert other.data == {"text": "site-verification=abc"}

    [policy] = dmarc
    assert policy.kind == "dmarc"
    assert policy.data["policy"] == "reject"
    # Report addresses are reduced to their domains.
    assert policy.data["report_domains"] == ["dmarc.example.org"]
    assert "reports@" not in str(policy.data)

    assert {entry.host for entry in harness.audit.entries} == {"example.com"}
    assert len(harness.audit.entries) == 6


def test_empty_answer_is_not_found() -> None:
    _, results = run(FakeLookup())
    assert [result.outcome for result in results] == [Outcome.NOT_FOUND] * 6


def test_missing_name_is_not_found() -> None:
    harness, results = run(FakeLookup(missing={"example.com", "_dmarc.example.com"}))
    assert [result.outcome for result in results] == [Outcome.NOT_FOUND] * 6
    # The audit log records NXDOMAIN as an answer, never as a failure.
    assert {entry.outcome for entry in harness.audit.entries} == {Outcome.NOT_FOUND}


def test_failing_server_is_error() -> None:
    lookup = FakeLookup(RECORDS, errors={("example.com", "MX"): DnsError("SERVFAIL")})
    harness, results = run(lookup)
    assert [result.outcome for result in results][2] is Outcome.ERROR
    assert results[3].outcome is Outcome.FOUND
    assert harness.audit.entries[2].outcome is Outcome.ERROR


def test_timeout_is_error() -> None:
    lookup = FakeLookup(errors={("www.example.com", "A"): DnsError("The DNS query timed out.")})
    _, results = run(lookup, HOST)
    # A host gets only address lookups.
    assert [result.outcome for result in results] == [Outcome.ERROR, Outcome.NOT_FOUND]
    assert results[0].message == "The DNS query timed out."


def test_not_a_dmarc_record_is_ignored() -> None:
    lookup = FakeLookup({("_dmarc.example.com", "TXT"): ["hello"]})
    _, results = run(lookup)
    assert results[5].outcome is Outcome.NOT_FOUND
