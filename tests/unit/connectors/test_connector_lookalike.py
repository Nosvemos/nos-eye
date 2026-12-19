"""Lookalike domains.

DNS has no HTTP status, so the five cases of PLAN.md section 14 become: a
registered lookalike, none registered, a lookup that fails, an answer with no
name servers, and a name nobody can build lookalikes for. Every answer is invented.
"""

from __future__ import annotations

from scanning import ConnectorHarness, FakeLookup, make_entity

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.lookalike import MAX_CANDIDATES, LookalikeConnector, lookalikes
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.dns import DnsError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")


def run(lookup: FakeLookup, entity=DOMAIN):  # type: ignore[no-untyped-def]
    return ConnectorHarness(lookup).run(LookalikeConnector(), entity)


def test_lookalikes_are_valid_names_without_the_original() -> None:
    names = dict(lookalikes("example.com"))
    assert "example.com" not in names
    assert names["examp1e.com"] == "homoglyph"
    assert names["exmaple.com"] == "transposition"
    assert names["exampe.com"] == "omission"
    assert names["exammple.com"] == "repetition"
    assert names["ex-ample.com"] == "hyphenation"
    assert names["example.net"] == "tld_swap"
    for name in names:
        label = name.split(".")[0]
        assert label and not label.startswith("-") and not label.endswith("-")
        assert label[2:4] != "--"
    # The most likely techniques come first.
    assert next(iter(names.values())) == "tld_swap"


def test_only_two_label_names_get_another_tld() -> None:
    names = dict(lookalikes("example.co.uk"))
    assert "tld_swap" not in names.values()
    assert all(name.endswith(".co.uk") for name in names)


def test_registered_lookalike_is_found() -> None:
    lookup = FakeLookup(
        {
            ("examp1e.com", "NS"): ["ns1.parking.example.", "NS2.parking.example."],
            ("examp1e.com", "A"): ["192.0.2.10"],
            ("examp1e.com", "MX"): ["10 mail.examp1e.com."],
        }
    )
    [result] = run(lookup)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "lookalike_domain"
    assert finding.data == {
        "domain": "examp1e.com",
        "technique": "homoglyph",
        "name_servers": ["ns1.parking.example", "ns2.parking.example"],
        "addresses": ["192.0.2.10"],
        "mail_servers": ["mail.examp1e.com"],
    }
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.links == (
        Link("lookalike_domain", EntityRef.of(EntityType.DOMAIN, "examp1e.com")),
    )


def test_nothing_registered_is_not_found() -> None:
    lookup = FakeLookup(missing={name for name, _ in lookalikes("example.com")})
    [result] = run(lookup)
    assert result.outcome is Outcome.NOT_FOUND
    assert (
        result.message == f"None of {len(lookalikes('example.com'))} lookalike names is registered."
    )


def test_a_name_without_name_servers_is_not_registered() -> None:
    # A wildcard answer without NS records does not count as a registration.
    lookup = FakeLookup({("examp1e.com", "A"): ["192.0.2.10"]})
    [result] = run(lookup)
    assert result.outcome is Outcome.NOT_FOUND


def test_failing_lookups_are_an_error_never_not_found() -> None:
    lookup = FakeLookup(errors={("exampe.com", "NS"): DnsError("timed out", host="exampe.com")})
    [result] = run(lookup)
    assert result.outcome is Outcome.ERROR
    assert "1 of" in (result.message or "")


def test_failures_do_not_hide_what_was_found() -> None:
    lookup = FakeLookup(
        {("examp1e.com", "NS"): ["ns1.parking.example."]},
        errors={("exampe.com", "NS"): DnsError("timed out", host="exampe.com")},
    )
    found, error = run(lookup)
    assert found.outcome is Outcome.FOUND
    assert error.outcome is Outcome.ERROR


def test_long_names_are_capped() -> None:
    entity = make_entity(EntityType.DOMAIN, "averyveryverylongbrandname.com")
    assert len(lookalikes(entity.normalized)) > MAX_CANDIDATES
    lookup = FakeLookup()
    [result] = run(lookup, entity)
    assert result.outcome is Outcome.NOT_FOUND
    assert "were not checked" in (result.message or "")
    assert sum(1 for _, rdtype in lookup.queries if rdtype == "NS") == MAX_CANDIDATES


def test_idna_names_are_skipped() -> None:
    lookup = FakeLookup()
    [result] = run(lookup, make_entity(EntityType.DOMAIN, "xn--bcher-kva.example"))
    assert result.outcome is Outcome.SKIPPED
    assert lookup.queries == []


def test_a_used_up_request_budget_keeps_what_was_found() -> None:
    entity = make_entity(EntityType.DOMAIN, "example.com")
    first = lookalikes("example.com")[0][0]
    lookup = FakeLookup({(first, "NS"): ["ns1.parking.example."]})
    results = ConnectorHarness(lookup, max_requests=10).run(LookalikeConnector(), entity)
    assert [result.outcome for result in results] == [Outcome.FOUND, Outcome.SKIPPED]
    assert [finding.data["domain"] for finding in results[0].findings] == [first]
    assert "of" in (results[1].message or "") and "budget" in (results[1].message or "")
