"""Extra DNS records. DNS has no HTTP status, so the five cases of PLAN.md
section 14 become: records, an empty answer, a missing name, records that do
not parse, and a failing lookup.
"""

from __future__ import annotations

from scanning import ConnectorHarness, FakeLookup, make_entity

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.dnsextra import DKIM_SELECTORS, SRV_SERVICES, DnsExtraConnector
from nos_eye.models import EntityType, Outcome
from nos_eye.net.dns import DnsError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")
HOST = make_entity(EntityType.HOST, "www.example.com", entity_id=2)

RECORDS = {
    ("example.com", "CAA"): ['0 issue "ca.example.net"', '128 iodef "mailto:sec@example.com"'],
    ("example.com", "SOA"): [
        "ns1.example.net. hostmaster.example.com. 2026121801 7200 3600 1209600 300"
    ],
    ("example.com", "DS"): ["31589 8 2 ABCDEF0123"],
    ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=20261218T000000"],
    ("_smtp._tls.example.com", "TXT"): [
        "v=TLSRPTv1; rua=mailto:tls@reports.example.org,https://tls.example.org/r"
    ],
    ("default._bimi.example.com", "TXT"): ["v=BIMI1; l=https://example.com/logo.svg; a="],
    ("selector1._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=MIGfMA0"],
    ("s2._domainkey.example.com", "TXT"): ["v=DKIM1; p="],
    ("_autodiscover._tcp.example.com", "SRV"): ["0 0 443 mail.example.com."],
    ("_sip._tls.example.com", "SRV"): ["0 0 0 ."],
}

KINDS = ["dns_caa", "dns_soa", "dnssec", "mta_sts", "tls_rpt", "bimi", "dkim", "dns_srv"]


def run(lookup: FakeLookup, entity=DOMAIN):  # type: ignore[no-untyped-def]
    return ConnectorHarness(lookup).run(DnsExtraConnector(), entity)


def test_records_are_found() -> None:
    results = run(FakeLookup(RECORDS))
    assert [r.outcome for r in results] == [Outcome.FOUND] * len(KINDS)
    by_kind = {r.findings[0].kind: r.findings for r in results}
    assert list(by_kind) == KINDS

    assert [f.data for f in by_kind["dns_caa"]] == [
        {"flags": 0, "tag": "issue", "value": "ca.example.net"},
        {"flags": 128, "tag": "iodef", "value": "mailto:sec@example.com"},
    ]
    [soa] = by_kind["dns_soa"]
    assert soa.data["primary_ns"] == "ns1.example.net"
    assert soa.data["serial"] == 2026121801
    assert "hostmaster" not in str(soa.data)
    assert soa.links == (Link("name_server", EntityRef(EntityType.HOST, "ns1.example.net")),)
    assert by_kind["dnssec"][0].data["key_tag"] == 31589
    assert by_kind["mta_sts"][0].data["id"] == "20261218T000000"
    assert by_kind["tls_rpt"][0].data["report_destinations"] == [
        "mailto:reports.example.org",
        "https://tls.example.org/r",
    ]
    assert by_kind["bimi"][0].data == {
        "logo_url": "https://example.com/logo.svg",
        "authority_url": None,
    }
    assert [f.data for f in by_kind["dkim"]] == [
        {"selector": "selector1", "key_type": "rsa", "revoked": False},
        {"selector": "s2", "key_type": "rsa", "revoked": True},
    ]
    autodiscover, sip = by_kind["dns_srv"]
    assert autodiscover.data["port"] == 443
    assert autodiscover.links == (
        Link("service_host", EntityRef(EntityType.HOST, "mail.example.com")),
    )
    assert sip.data["target"] is None
    assert sip.links == ()


def test_empty_answers_are_not_found() -> None:
    lookup = FakeLookup()
    results = run(lookup)
    assert [r.outcome for r in results] == [Outcome.NOT_FOUND] * len(KINDS)
    assert len(lookup.queries) == 6 + len(DKIM_SELECTORS) + len(SRV_SERVICES)


def test_missing_names_are_not_found() -> None:
    lookup = FakeLookup(missing={"_mta-sts.example.com", "example.com"})
    results = run(lookup)
    assert all(r.outcome is Outcome.NOT_FOUND for r in results)


def test_records_that_do_not_parse_are_ignored() -> None:
    lookup = FakeLookup(
        {
            ("example.com", "CAA"): ["garbage"],
            ("_mta-sts.example.com", "TXT"): ["v=spf1 -all"],
            ("selector1._domainkey.example.com", "TXT"): ["no key here"],
            ("_sip._tls.example.com", "SRV"): ["x y z"],
        }
    )
    results = run(lookup)
    assert all(r.outcome is Outcome.NOT_FOUND for r in results)


def test_failed_lookup_is_an_error_not_not_found() -> None:
    lookup = FakeLookup(
        {("selector1._domainkey.example.com", "TXT"): ["v=DKIM1; p=abc"]},
        errors={
            ("example.com", "CAA"): DnsError("timed out"),
            ("google._domainkey.example.com", "TXT"): DnsError("timed out"),
            ("_sip._tls.example.com", "SRV"): DnsError("timed out"),
        },
    )
    results = run(lookup)
    outcomes = [r.outcome for r in results]
    assert outcomes[0] is Outcome.ERROR
    # DKIM: one selector found, one failed. Both are reported.
    assert Outcome.FOUND in outcomes
    assert outcomes.count(Outcome.ERROR) == 3
    assert Outcome.NOT_FOUND in outcomes


def test_host_gets_its_cname() -> None:
    lookup = FakeLookup({("www.example.com", "CNAME"): ["example.cdn.example.net."]})
    [result] = run(lookup, HOST)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "dns_cname"
    assert finding.links == (
        Link("alias_of", EntityRef(EntityType.HOST, "example.cdn.example.net")),
    )
    assert lookup.queries == [("www.example.com", "CNAME")]
