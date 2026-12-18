"""Correlation rules (PLAN.md section 10), on invented data."""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest
from casedata import NOW, CaseBuilder

from nos_eye.correlate import (
    correlate,
    only_in_old_records,
    registered_domain,
    same_certificate,
    same_name_server,
    shared_ip,
)
from nos_eye.models import Confidence, EntityType, Outcome, SourceCall

PUBLIC_IP = "198.51.100.7"  # documentation range: not global, see below


# 198.51.100.0/24 is a documentation range, so is_global is False for it. Tests that need
# an address that counts as evidence use one from a public range that no CDN list covers.
OWN_IP = "203.0.114.10"


def test_hosts_on_the_same_ip_are_related() -> None:
    case = CaseBuilder()
    ip = case.resolves("www.example.com", OWN_IP)
    case.resolves("shop.example.org", OWN_IP)
    holder = case.entity(EntityType.ORGANIZATION, "Example Hosting Ltd")
    case.relate(ip, holder, "allocated_to", case.finding(ip, "rdap_ip", {}, source="rdap"))
    out = shared_ip(case.data())
    assert len(out.correlations) == 1
    correlation = out.correlations[0]
    assert correlation.members == ("host:shop.example.org", "host:www.example.com")
    assert correlation.via == f"ip:{OWN_IP}"
    assert correlation.confidence is Confidence.LIKELY
    assert len(correlation.evidence) == 2


def test_unchecked_network_holder_gives_a_weak_relation() -> None:
    # RDAP and InternetDB never answered for the address, so it may still be a CDN.
    case = CaseBuilder()
    case.resolves("www.example.com", OWN_IP)
    case.resolves("shop.example.org", OWN_IP)
    out = shared_ip(case.data())
    assert out.correlations[0].confidence is Confidence.WEAK
    assert "not checked" in out.correlations[0].reason


def test_old_record_reason_says_whether_dns_was_checked() -> None:
    case = CaseBuilder()
    case.certificate("example.com", ["example.com", "old.example.com"], NOW - timedelta(days=400))
    data = case.data()

    def reason(calls: list[SourceCall]) -> str:
        out = only_in_old_records(replace(data, calls=calls))
        return next(c.reason for c in out.correlations if c.members == ("host:old.example.com",))

    assert "was not looked up" in reason([])
    call = SourceCall(
        id=1,
        run_id=1,
        source="dns",
        host="old.example.com",
        status=None,
        outcome=Outcome.NOT_FOUND,
        duration_ms=1,
        from_cache=False,
        at=NOW,
    )
    assert "found no record" in reason([call])
    assert "unknown" in reason([call.model_copy(update={"outcome": Outcome.ERROR})])


def test_one_host_on_an_ip_is_not_a_relation() -> None:
    case = CaseBuilder()
    case.resolves("www.example.com", OWN_IP)
    assert shared_ip(case.data()).correlations == []


@pytest.mark.parametrize(
    ("address", "why"),
    [
        ("104.16.1.1", "Cloudflare"),
        ("2606:4700::1", "Cloudflare"),
        ("10.0.0.5", "Private"),
        (PUBLIC_IP, "Private or reserved"),
    ],
)
def test_cdn_and_private_addresses_are_not_evidence(address: str, why: str) -> None:
    case = CaseBuilder()
    case.resolves("www.example.com", address)
    case.resolves("www.example.net", address)
    out = shared_ip(case.data())
    assert out.correlations == []
    assert len(out.excluded) == 1
    assert why in out.excluded[0].reason


def test_cdn_network_holder_is_not_evidence() -> None:
    case = CaseBuilder()
    ip = case.resolves("www.example.com", OWN_IP)
    case.resolves("www.example.net", OWN_IP)
    holder = case.entity(EntityType.ORGANIZATION, "Fastly, Inc.")
    finding = case.finding(ip, "rdap_ip", {}, source="rdap")
    case.relate(ip, holder, "allocated_to", finding)
    out = shared_ip(case.data())
    assert out.correlations == []
    assert "Fastly" in out.excluded[0].reason


def test_shared_hosting_is_not_evidence() -> None:
    case = CaseBuilder()
    ip = case.resolves("www.example.com", OWN_IP)
    case.resolves("www.example.net", OWN_IP)
    names = [f"site{n}.example.org" for n in range(12)]
    case.finding(ip, "internetdb", {"hostnames": names, "tags": []}, source="internetdb")
    out = shared_ip(case.data())
    assert out.correlations == []
    assert "shared hosting" in out.excluded[0].reason


def test_internetdb_cdn_tag_is_not_evidence() -> None:
    case = CaseBuilder()
    ip = case.resolves("www.example.com", OWN_IP)
    case.resolves("www.example.net", OWN_IP)
    case.finding(ip, "internetdb", {"hostnames": [], "tags": ["cdn"]}, source="internetdb")
    assert shared_ip(case.data()).correlations == []


def test_domains_on_one_certificate_are_related() -> None:
    case = CaseBuilder()
    case.entity(EntityType.DOMAIN, "example.net")
    case.certificate(
        "example.com",
        ["example.com", "www.example.com", "example.net", "*.example.org"],
        NOW + timedelta(days=30),
    )
    out = same_certificate(case.data())
    assert len(out.correlations) == 1
    correlation = out.correlations[0]
    assert correlation.members == ("domain:example.com", "domain:example.net", "domain:example.org")
    assert correlation.confidence is Confidence.LIKELY


def test_names_under_one_domain_are_not_reported() -> None:
    case = CaseBuilder()
    case.certificate("example.com", ["example.com", "www.example.com"], NOW + timedelta(days=1))
    assert same_certificate(case.data()).correlations == []


def test_expired_certificate_gives_a_weak_relation() -> None:
    case = CaseBuilder()
    case.certificate("example.com", ["example.com", "example.net"], NOW - timedelta(days=1))
    out = same_certificate(case.data())
    assert out.correlations[0].confidence is Confidence.WEAK


def test_identical_certificates_are_merged() -> None:
    case = CaseBuilder()
    for days in (10, 20):
        case.certificate("example.com", ["example.com", "example.net"], NOW + timedelta(days))
    out = same_certificate(case.data())
    assert len(out.correlations) == 1
    assert len(out.correlations[0].evidence) == 2


def test_shared_provider_certificate_is_excluded() -> None:
    case = CaseBuilder()
    case.certificate(
        "example.com",
        ["sni123.cloudflaressl.com", "example.com", "example.net"],
        NOW + timedelta(days=5),
    )
    out = same_certificate(case.data())
    assert out.correlations == []
    assert "cloudflaressl.com" in out.excluded[0].reason


def test_domains_with_their_own_shared_name_server() -> None:
    case = CaseBuilder()
    case.name_server("example.com", "ns1.example.com")
    case.name_server("example.net", "ns1.example.com")
    out = same_name_server(case.data())
    assert len(out.correlations) == 1
    assert out.correlations[0].confidence is Confidence.LIKELY
    assert out.correlations[0].members == ("domain:example.com", "domain:example.net")


def test_unknown_dns_host_gives_a_weak_relation() -> None:
    case = CaseBuilder()
    case.name_server("example.com", "ns1.example-dns.org")
    case.name_server("example.net", "ns1.example-dns.org")
    assert same_name_server(case.data()).correlations[0].confidence is Confidence.WEAK


def test_large_dns_provider_is_not_evidence() -> None:
    case = CaseBuilder()
    case.name_server("example.com", "anna.ns.cloudflare.com")
    case.name_server("example.net", "anna.ns.cloudflare.com")
    out = same_name_server(case.data())
    assert out.correlations == []
    assert "cloudflare.com" in out.excluded[0].reason


def test_host_only_in_old_records() -> None:
    case = CaseBuilder()
    case.certificate("example.com", ["example.com", "old.example.com"], NOW - timedelta(days=400))
    case.certificate("example.com", ["example.com", "www.example.com"], NOW + timedelta(days=40))
    case.resolves("www.example.com", OWN_IP)
    out = only_in_old_records(case.data())
    members = [correlation.members for correlation in out.correlations]
    assert members == [("host:old.example.com",)]
    assert out.correlations[0].confidence is Confidence.WEAK


def test_archived_only_host_is_old() -> None:
    case = CaseBuilder()
    domain = case.entity(EntityType.DOMAIN, "example.com")
    host = case.entity(EntityType.HOST, "legacy.example.com")
    finding = case.finding(domain, "archived_url", {"url": "http://legacy.example.com/"})
    case.relate(domain, host, "archived_host", finding)
    case.finding(domain, "dns_ns", {"name_server": "ns1.example.com"}, source="dns")
    out = only_in_old_records(case.data())
    assert [c.members for c in out.correlations] == [("host:legacy.example.com",)]


def test_correlate_runs_every_rule() -> None:
    case = CaseBuilder()
    case.resolves("www.example.com", OWN_IP)
    case.resolves("www.example.net", OWN_IP)
    case.name_server("example.com", "ns1.example.com")
    case.name_server("example.net", "ns1.example.com")
    rules = {correlation.rule for correlation in correlate(case.data()).correlations}
    assert rules == {"shared_ip", "same_name_server"}


@pytest.mark.parametrize(
    ("name", "known", "expected"),
    [
        ("www.example.com", [], "example.com"),
        ("*.shop.example.co.uk", [], "example.co.uk"),
        ("a.b.example.com", ["b.example.com"], "b.example.com"),
        ("example.com", [], "example.com"),
    ],
)
def test_registered_domain(name: str, known: list[str], expected: str) -> None:
    assert registered_domain(name, known) == expected


def test_certificate_date_without_a_zone_is_read_as_utc() -> None:
    case = CaseBuilder()
    old = case.certificate("example.com", ["example.com", "old.example.com"], NOW)
    old.data["not_after"] = (NOW - timedelta(days=3)).replace(tzinfo=None).isoformat()
    out = only_in_old_records(case.data())
    assert ("host:old.example.com",) in [c.members for c in out.correlations]


def test_provider_names_match_whole_labels_only() -> None:
    # "ovh.net" is a shared provider; "notovh.net" is somebody's own name server.
    case = CaseBuilder()
    case.name_server("example.com", "ns1.notovh.net")
    case.name_server("example.net", "ns1.notovh.net")
    out = same_name_server(case.data())
    assert out.excluded == []
    assert len(out.correlations) == 1


def test_provider_fragments_still_match_inside_a_label() -> None:
    case = CaseBuilder()
    case.name_server("example.com", "ns-12.awsdns-01.com")
    case.name_server("example.net", "ns-12.awsdns-01.com")
    assert same_name_server(case.data()).correlations == []


def test_a_bare_wildcard_name_is_ignored() -> None:
    case = CaseBuilder()
    domain = case.entity(EntityType.DOMAIN, "example.com")
    names = ["example.com", "www.example.com", "*."]
    data = {"names": names, "not_after": (NOW + timedelta(days=1)).isoformat()}
    case.finding(domain, "certificate", data, source="crtsh")
    assert same_certificate(case.data()).correlations == []
