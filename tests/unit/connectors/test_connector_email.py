"""Email connector: syntax and the domain's MX, SPF, and DMARC, from DNS only."""

from __future__ import annotations

import pytest
from scanning import ConnectorHarness, FakeLookup, make_entity

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.email import EmailConnector, syntax_problems
from nos_eye.models import EntityType, Outcome
from nos_eye.net.dns import DnsError

ADDRESS = make_entity(EntityType.EMAIL, "someone@example.com")
RECORDS = {
    ("example.com", "MX"): ["10 mail.example.com."],
    ("example.com", "TXT"): ["v=spf1 include:_spf.mail.example ~all", "site-verification=abc"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:reports@example.com"],
}


def run(lookup: FakeLookup, entity=ADDRESS):  # type: ignore[no-untyped-def]
    return ConnectorHarness(lookup).run(EmailConnector(), entity)


def test_normal_domain_reports_syntax_mx_spf_and_dmarc() -> None:
    lookup = FakeLookup(RECORDS)
    syntax, mx, spf, dmarc = run(lookup)
    assert syntax.outcome is Outcome.FOUND
    [finding] = syntax.findings
    assert finding.kind == "email_syntax"
    assert finding.data["valid"] is True and finding.data["role_account"] is False
    assert finding.links == (Link("email_domain", EntityRef.of(EntityType.DOMAIN, "example.com")),)
    assert [f.kind for f in mx.findings] == ["dns_mx"]
    assert mx.findings[0].data["exchange"] == "mail.example.com"
    assert [f.kind for f in spf.findings] == ["spf"]
    assert spf.findings[0].data["all"] == "~"
    assert dmarc.findings[0].data["policy"] == "reject"
    assert {f.subject.value for r in (mx, spf, dmarc) for f in r.findings} == {"example.com"}
    assert {name for name, _ in lookup.queries} == {"example.com", "_dmarc.example.com"}


def test_empty_domain_is_not_found_with_a_reason() -> None:
    syntax, mx, spf, dmarc = run(FakeLookup({("example.com", "TXT"): ["unrelated"]}))
    assert syntax.outcome is Outcome.FOUND
    assert (mx.outcome, spf.outcome, dmarc.outcome) == (Outcome.NOT_FOUND,) * 3
    assert spf.message == "SPF: example.com has no record."


def test_missing_domain_is_not_found() -> None:
    results = run(FakeLookup(missing={"example.com", "_dmarc.example.com"}))
    assert [r.outcome for r in results[1:]] == [Outcome.NOT_FOUND] * 3


def test_dns_failure_is_error_not_not_found() -> None:
    lookup = FakeLookup(RECORDS, errors={("example.com", "MX"): DnsError("timed out")})
    _, mx, spf, _ = run(lookup)
    assert mx.outcome is Outcome.ERROR
    assert spf.outcome is Outcome.FOUND


def test_role_account_and_subaddress_are_marked() -> None:
    [syntax, *_] = run(FakeLookup(RECORDS), make_entity(EntityType.EMAIL, "support+x@example.com"))
    assert syntax.findings[0].data["role_account"] is True
    assert syntax.findings[0].data["subaddress"] is True


def test_invalid_syntax_skips_dns() -> None:
    lookup = FakeLookup(RECORDS)
    syntax, skipped = run(lookup, make_entity(EntityType.EMAIL, "a..b@example.com"))
    assert syntax.findings[0].data["valid"] is False
    assert skipped.outcome is Outcome.SKIPPED
    assert lookup.queries == []


@pytest.mark.parametrize(
    ("address", "ok"),
    [
        ("someone@example.com", True),
        ("first.last+tag@example.com", True),
        ("a..b@example.com", False),
        (".a@example.com", False),
        ('"quoted"@example.com', False),
        ("a@localhost", False),
        ("a" * 64 + "@" + "b" * 63 + "." + "c" * 63 + "." + "d" * 63 + ".example", False),
    ],
)
def test_syntax(address: str, ok: bool) -> None:
    assert (syntax_problems(address) == []) is ok
