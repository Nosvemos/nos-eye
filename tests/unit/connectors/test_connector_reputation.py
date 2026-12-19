"""Keyless reputation connectors.

DNS has no HTTP status, so for the DNS sources the five cases of PLAN.md section 14
become: a listing, no listing, a refusal (the DNS form of a rate limit), an answer
that does not parse, and a failing lookup. The DROP list files follow the usual five.
Every answer here is invented.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest
import respx
from scanning import ConnectorHarness, FakeLookup, make_entity, pinned

from nos_eye.connectors.base import Context
from nos_eye.connectors.reputation import (
    DnsFilterConnector,
    DropEntry,
    SpamCopConnector,
    SpamhausDblConnector,
    SpamhausDropConnector,
    SpamhausZenConnector,
    parse_drop,
)
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.dns import DnsError
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError
from nos_eye.net.gateway import Gateway

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")
IP = "93.184.216.34"
ADDRESS = {("example.com", "A"): [IP]}


# --- filtering resolvers -----------------------------------------------------------------


def resolvers(**answers: FakeLookup) -> FakeLookup:
    """A lookup whose named resolvers answer as given; the rest resolve example.com."""
    servers = {
        address: FakeLookup(ADDRESS)
        for address in (
            "9.9.9.9",
            "9.9.9.10",
            "1.1.1.1",
            "1.1.1.2",
            "94.140.14.14",
            "94.140.14.140",
        )
    }
    servers.update({key.replace("_", "."): value for key, value in answers.items()})
    return FakeLookup(servers=servers)


def run_filter(lookup: FakeLookup) -> list:  # type: ignore[type-arg]
    return ConnectorHarness(lookup).run(DnsFilterConnector(), DOMAIN)


def test_blocks_on_filtering_resolvers_are_found() -> None:
    lookup = resolvers(
        **{
            "9_9_9_9": FakeLookup(missing={"example.com"}),
            "1_1_1_2": FakeLookup({("example.com", "A"): ["0.0.0.0"]}),
        }
    )
    [result] = run_filter(lookup)
    assert result.outcome is Outcome.FOUND
    by_resolver = {finding.data["resolver"]: finding for finding in result.findings}
    assert set(by_resolver) == {"Quad9", "Cloudflare for Families"}
    assert by_resolver["Quad9"].data["answer"] == "NXDOMAIN"
    assert by_resolver["Cloudflare for Families"].data["answer"] == "0.0.0.0"
    for finding in result.findings:
        assert finding.kind == "dns_block"
        assert finding.confidence is Confidence.CONFIRMED
    asked = {server for server, _, _ in lookup.server_queries}
    assert asked == {"9.9.9.9", "9.9.9.10", "1.1.1.1", "1.1.1.2", "94.140.14.14", "94.140.14.140"}


def test_no_block_is_not_found() -> None:
    [result] = run_filter(resolvers())
    assert result.outcome is Outcome.NOT_FOUND
    assert "No filtering resolver" in (result.message or "")


def test_a_name_nobody_resolves_is_not_compared() -> None:
    gone = {
        key: FakeLookup(missing={"example.com"})
        for key in ("9_9_9_9", "9_9_9_10", "1_1_1_1", "1_1_1_2", "94_140_14_14", "94_140_14_140")
    }
    [result] = run_filter(resolvers(**gone))
    assert result.outcome is Outcome.NOT_FOUND
    assert "nothing to compare" in (result.message or "")


def test_adguard_block_address_is_a_block() -> None:
    lookup = resolvers(**{"94_140_14_14": FakeLookup({("example.com", "A"): ["0.0.0.0"]})})
    [result] = run_filter(lookup)
    [finding] = result.findings
    assert finding.data["resolver"] == "AdGuard DNS"
    assert "does not by itself mean" in str(finding.data["meaning"])


def test_failing_resolver_is_an_error_and_others_still_count() -> None:
    failing = FakeLookup(errors={("example.com", "A"): DnsError("timed out", host="9.9.9.10")})
    lookup = resolvers(
        **{"9_9_9_10": failing, "1_1_1_2": FakeLookup({("example.com", "A"): ["0.0.0.0"]})}
    )
    found, error = run_filter(lookup)
    assert found.outcome is Outcome.FOUND
    assert error.outcome is Outcome.ERROR
    assert "Quad9" in (error.message or "")


def test_only_failures_are_an_error_not_a_not_found() -> None:
    failing = {
        key: FakeLookup(errors={("example.com", "A"): DnsError("refused", host="x")})
        for key in ("9_9_9_10", "1_1_1_1", "94_140_14_140")
    }
    [result] = run_filter(resolvers(**failing))
    assert result.outcome is Outcome.ERROR


# --- Spamhaus DBL and ZEN ----------------------------------------------------------------

DBL_NAME = "example.com.dbl.spamhaus.org"
ZEN_NAME = "34.216.184.93.zen.spamhaus.org"


def run_dbl(lookup: FakeLookup) -> list:  # type: ignore[type-arg]
    return ConnectorHarness(lookup).run(SpamhausDblConnector(), DOMAIN)


def run_zen(lookup: FakeLookup, address: str = IP) -> list:  # type: ignore[type-arg]
    return ConnectorHarness(lookup).run(SpamhausZenConnector(), make_entity(EntityType.IP, address))


def test_dbl_listing_is_found() -> None:
    [result] = run_dbl(FakeLookup({(DBL_NAME, "A"): ["127.0.1.4"]}))
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "spamhaus_dbl"
    assert finding.data == {"zone": "dbl.spamhaus.org", "listings": ["phishing domain"]}
    assert finding.confidence is Confidence.CONFIRMED


def test_dbl_unlisted_is_not_found() -> None:
    [result] = run_dbl(FakeLookup(missing={DBL_NAME}))
    assert result.outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize("code", ["127.255.255.254", "127.255.255.255", "127.255.255.252"])
def test_dbl_refusal_is_blocked_never_not_found(code: str) -> None:
    with pytest.raises(BlockedError):
        run_dbl(FakeLookup({(DBL_NAME, "A"): [code]}))


def test_dbl_unknown_code_is_unknown() -> None:
    [result] = run_dbl(FakeLookup({(DBL_NAME, "A"): ["127.0.1.99"]}))
    assert result.outcome is Outcome.UNKNOWN


def test_dbl_failing_lookup_is_an_error() -> None:
    lookup = FakeLookup(errors={(DBL_NAME, "A"): DnsError("timed out", host=DBL_NAME)})
    [result] = run_dbl(lookup)
    assert result.outcome is Outcome.ERROR


def test_zen_listing_names_every_list() -> None:
    [result] = run_zen(FakeLookup({(ZEN_NAME, "A"): ["127.0.0.10", "127.0.0.2"]}))
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "spamhaus_zen"
    assert finding.data["listings"] == [
        "PBL: end-user range (policy, not a sign of abuse), set by the ISP",
        "SBL: spam source or spam operation",
    ]


def test_zen_unlisted_is_not_found() -> None:
    [result] = run_zen(FakeLookup(missing={ZEN_NAME}))
    assert result.outcome is Outcome.NOT_FOUND


def test_zen_refusal_is_blocked() -> None:
    with pytest.raises(BlockedError):
        run_zen(FakeLookup({(ZEN_NAME, "A"): ["127.255.255.254"]}))


def test_zen_unknown_code_is_unknown() -> None:
    [result] = run_zen(FakeLookup({(ZEN_NAME, "A"): ["127.0.0.200"]}))
    assert result.outcome is Outcome.UNKNOWN


def test_zen_failing_lookup_is_an_error() -> None:
    lookup = FakeLookup(errors={(ZEN_NAME, "A"): DnsError("timed out", host=ZEN_NAME)})
    [result] = run_zen(lookup)
    assert result.outcome is Outcome.ERROR


@pytest.mark.parametrize("address", ["2001:4860::1", "10.0.0.1"])
def test_zen_skips_ipv6_and_private_addresses(address: str) -> None:
    lookup = FakeLookup()
    [result] = run_zen(lookup, address)
    assert result.outcome is Outcome.SKIPPED
    assert lookup.queries == []


# --- Spamhaus DROP -----------------------------------------------------------------------

DROP_V4 = (
    b'{"cidr": "93.184.216.0/22", "sblid": "SBL000001", "rir": "ripencc"}\n'
    b'{"cidr": "192.0.2.0/24", "sblid": "SBL000002", "rir": "arin"}\n'
    b'{"type": "metadata", "timestamp": 1797552000, "size": 2, "records": 2}\n'
)


def drop_route(mock: respx.MockRouter, version: int = 4) -> respx.Route:
    return mock.get(
        scheme="https", host=pinned("www.spamhaus.org"), path=f"/drop/drop_v{version}.json"
    )


def run_drop(address: str = IP, harness: ConnectorHarness | None = None, connector=None):  # type: ignore[no-untyped-def]
    harness = harness or ConnectorHarness()
    return harness.run(connector or SpamhausDropConnector(), make_entity(EntityType.IP, address))


def test_drop_listing_is_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        drop_route(mock).respond(content=DROP_V4)
        [result] = run_drop()
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "spamhaus_drop"
    assert finding.data == {"network": "93.184.216.0/22", "sblid": "SBL000001", "rir": "ripencc"}


def test_drop_unlisted_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        drop_route(mock).respond(content=DROP_V4)
        [result] = run_drop("93.184.220.1")
    assert result.outcome is Outcome.NOT_FOUND


def test_drop_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        drop_route(mock).respond(429)
        with pytest.raises(BlockedError):
            run_drop()


@pytest.mark.parametrize(
    "body",
    [
        b"<html></html>",
        b"[1]\n",
        b'{"cidr": "not a network"}\n',
        b'{"type": "metadata", "records": 0}\n',
    ],
    ids=["html", "array", "cidr", "empty"],
)
def test_drop_malformed_file(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        drop_route(mock).respond(content=body)
        with pytest.raises(MalformedResponseError):
            run_drop()


def test_drop_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        drop_route(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run_drop()


def test_drop_file_is_fetched_once_an_hour() -> None:
    harness = ConnectorHarness()
    connector = SpamhausDropConnector()
    with respx.mock(assert_all_called=False) as mock:
        sent = drop_route(mock)
        sent.respond(content=DROP_V4)
        run_drop(IP, harness, connector)
        run_drop("192.0.2.200", harness, connector)
        assert sent.call_count == 1
        harness.clock.advance(3601)
        run_drop(IP, harness, connector)
        assert sent.call_count == 2


def test_drop_rate_limit_does_not_stop_the_scan_for_an_hour() -> None:
    # Two requests an hour are allowed. A refusal must end as blocked at once, not
    # after waiting out the hour for a third try.
    harness = ConnectorHarness()
    with respx.mock(assert_all_called=False) as mock:
        sent = drop_route(mock).respond(429)
        with pytest.raises(BlockedError):
            run_drop(IP, harness)
        assert sent.call_count == 2
        assert harness.clock.monotonic() < 600
        # A second address right after gets the same answer without a new request.
        with pytest.raises(BlockedError):
            run_drop("93.184.220.1", harness)
        assert sent.call_count == 2


def test_drop_file_is_fetched_once_for_addresses_checked_together() -> None:
    connector = SpamhausDropConnector()
    harness = ConnectorHarness()

    async def scenario() -> list[list[DropEntry]]:
        async with Gateway(resolver=harness.resolver, clock=harness.clock) as gateway:
            policy = connector.meta.policy()
            assert policy is not None
            http = gateway.for_source(policy, audit=harness.audit)
            ctx = Context(http=http, dns=None, clock=harness.clock)  # type: ignore[arg-type]
            return await asyncio.gather(*(connector._entries(ctx, 4) for _ in range(3)))

    with respx.mock(assert_all_called=False) as mock:
        sent = drop_route(mock).respond(content=DROP_V4)
        lists = asyncio.run(scenario())
    assert sent.call_count == 1
    assert lists[0] and lists[0] == lists[1] == lists[2]
    assert harness.clock.monotonic() < 600


def test_drop_ipv6_uses_the_v6_file() -> None:
    with respx.mock(assert_all_called=False) as mock:
        drop_route(mock, 6).respond(
            content=b'{"cidr": "2001:db8:1000::/36", "sblid": "SBL000003", "rir": "apnic"}\n'
        )
        [result] = run_drop("2001:4860::1")
    assert result.outcome is Outcome.NOT_FOUND


def test_parse_drop_skips_metadata() -> None:
    entries = parse_drop(DROP_V4.decode())
    assert [str(entry.network) for entry in entries] == ["93.184.216.0/22", "192.0.2.0/24"]


# --- SpamCop -----------------------------------------------------------------------------

SPAMCOP_NAME = "34.216.184.93.bl.spamcop.net"


def run_spamcop(lookup: FakeLookup, address: str = IP) -> list:  # type: ignore[type-arg]
    return ConnectorHarness(lookup).run(SpamCopConnector(), make_entity(EntityType.IP, address))


def test_spamcop_listing_is_found() -> None:
    [result] = run_spamcop(FakeLookup({(SPAMCOP_NAME, "A"): ["127.0.0.2"]}))
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "spamcop"
    assert finding.data == {"zone": "bl.spamcop.net", "listings": ["recently sent reported spam"]}
    assert finding.confidence is Confidence.CONFIRMED


def test_spamcop_unlisted_is_not_found() -> None:
    [result] = run_spamcop(FakeLookup(missing={SPAMCOP_NAME}))
    assert result.outcome is Outcome.NOT_FOUND


def test_spamcop_unknown_code_is_unknown_never_not_found() -> None:
    [result] = run_spamcop(FakeLookup({(SPAMCOP_NAME, "A"): ["127.0.0.9"]}))
    assert result.outcome is Outcome.UNKNOWN


def test_spamcop_failing_lookup_is_an_error() -> None:
    lookup = FakeLookup(errors={(SPAMCOP_NAME, "A"): DnsError("timed out", host=SPAMCOP_NAME)})
    [result] = run_spamcop(lookup)
    assert result.outcome is Outcome.ERROR


@pytest.mark.parametrize("address", ["2001:4860::1", "10.0.0.1"])
def test_spamcop_skips_ipv6_and_private_addresses(address: str) -> None:
    lookup = FakeLookup()
    [result] = run_spamcop(lookup, address)
    assert result.outcome is Outcome.SKIPPED
    assert lookup.queries == []
