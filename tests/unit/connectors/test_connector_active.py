"""Active checks for authorized domains: subdomain guessing, bucket-name guessing, and
the TCP port check. Every answer here is invented; nothing touches the network.
"""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

import httpx
import pytest
import respx
from fakes import FakeClock
from scanning import (
    ConnectorHarness,
    FakeLookup,
    FakeProber,
    make_entity,
    pinned,
    source_resolver,
)

import nos_eye.net.tcp
from nos_eye import engine
from nos_eye.connectors.active import (
    ACTIVE_CONNECTORS,
    PORTS,
    WILDCARD_PREFIX,
    WORDS,
    BucketGuessConnector,
    PortScanConnector,
    SubdomainGuessConnector,
    account_names,
    bucket_names,
)
from nos_eye.connectors.base import AuditedTcp, ConnectorMeta
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.dns import DnsError
from nos_eye.net.errors import (
    BlockedError,
    BudgetExhaustedError,
    RequestTimeoutError,
    TargetRejectedError,
    UnexpectedStatusError,
)
from nos_eye.net.gateway import Gateway, MemoryAuditSink
from nos_eye.net.limiter import Rate
from nos_eye.net.tcp import TcpProber

DOMAIN = "example.com"
ADDRESS = "93.184.216.34"
WILDCARD = f"{WILDCARD_PREFIX}fixed.{DOMAIN}"


@pytest.fixture(autouse=True)
def _fixed_label(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "nos_eye.connectors.active._random_label", lambda: f"{WILDCARD_PREFIX}fixed"
    )


def domain() -> Any:
    return make_entity(EntityType.DOMAIN, DOMAIN)


def test_every_active_source_needs_authorization() -> None:
    for connector in ACTIVE_CONNECTORS:
        assert connector.meta.needs_authorization
        assert not connector.meta.key_required
    assert PortScanConnector.meta.probes_ports
    assert "subdomain-guess" in engine.DOMAIN_SOURCES
    assert "bucket-guess" in engine.DOMAIN_SOURCES
    assert "portscan" in engine.DEEP_DOMAIN_SOURCES
    assert "portscan" in engine.DEEP_HOST_SOURCES
    assert "portscan" not in engine.DOMAIN_SOURCES + engine.HOST_SOURCES + engine.IP_SOURCES


def test_a_port_prober_must_need_authorization() -> None:
    with pytest.raises(ValueError, match="authorization"):
        ConnectorMeta(
            name="x",
            accepts=frozenset({EntityType.DOMAIN}),
            produces=frozenset(),
            hosts=frozenset(),
            rate=Rate(1, per_seconds=1),
            api_key_env=None,
            key_required=False,
            storage="allowed",
            commercial_use="allowed",
            terms_url=None,
            terms_checked_on=PortScanConnector.meta.terms_checked_on,
            probes_ports=True,
        )


# --- subdomain-guess ---------------------------------------------------------------------


def test_subdomain_guess_reports_names_that_resolve() -> None:
    lookup = FakeLookup(
        {
            (f"api.{DOMAIN}", "A"): [ADDRESS],
            (f"vpn.{DOMAIN}", "AAAA"): ["2606:2800:220:1::1"],
        },
        missing={WILDCARD},
    )
    [result] = ConnectorHarness(lookup).run(SubdomainGuessConnector(), domain())
    assert result.outcome is Outcome.FOUND
    by_host = {finding.data["host"]: finding for finding in result.findings}
    assert set(by_host) == {f"api.{DOMAIN}", f"vpn.{DOMAIN}"}
    api = by_host[f"api.{DOMAIN}"]
    assert api.data == {"host": f"api.{DOMAIN}", "addresses": [ADDRESS], "wildcard": False}
    assert api.confidence is Confidence.CONFIRMED
    [link] = api.links
    assert (link.type, link.target.type, link.target.value) == (
        "resolved_subdomain",
        EntityType.HOST,
        f"api.{DOMAIN}",
    )
    assert by_host[f"vpn.{DOMAIN}"].data["addresses"] == ["2606:2800:220:1::1"]
    # AAAA is asked only for names that exist without an A record.
    assert (f"api.{DOMAIN}", "AAAA") not in lookup.queries


def test_subdomain_guess_with_nothing_found_is_not_found() -> None:
    names = {f"{word}.{DOMAIN}" for word in WORDS} | {WILDCARD}
    lookup = FakeLookup(missing=names)
    [result] = ConnectorHarness(lookup).run(SubdomainGuessConnector(), domain())
    assert result.outcome is Outcome.NOT_FOUND
    assert f"None of {len(WORDS)} common names" in (result.message or "")
    # One query per word and one for the wildcard check: NXDOMAIN needs no AAAA query.
    assert len(lookup.queries) == len(WORDS) + 1


def test_subdomain_guess_hides_wildcard_answers() -> None:
    lookup = FakeLookup(
        {
            (WILDCARD, "A"): ["198.51.100.7"],
            (f"api.{DOMAIN}", "A"): [ADDRESS],
            **{(f"{word}.{DOMAIN}", "A"): ["198.51.100.7"] for word in WORDS if word != "api"},
        }
    )
    [result] = ConnectorHarness(lookup).run(SubdomainGuessConnector(), domain())
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.data["host"] == f"api.{DOMAIN}"
    assert finding.data["wildcard"] is True
    assert "wildcard" in (result.message or "")


def test_subdomain_guess_failures_are_unknown_not_not_found() -> None:
    names = {f"{word}.{DOMAIN}" for word in WORDS} | {WILDCARD}
    lookup = FakeLookup(
        missing=names - {f"www.{DOMAIN}"},
        errors={(f"www.{DOMAIN}", "A"): DnsError("timed out", host=f"www.{DOMAIN}")},
    )
    [result] = ConnectorHarness(lookup).run(SubdomainGuessConnector(), domain())
    assert result.outcome is Outcome.UNKNOWN
    assert "1 of" in (result.message or "")


class FlakyLookup(FakeLookup):
    """Each error is raised once; the next query for that name is answered."""

    async def query(self, name: str, rdtype: str, *, nameserver: str | None = None) -> list[str]:
        try:
            return await super().query(name, rdtype, nameserver=nameserver)
        finally:
            self.errors.pop((name, rdtype), None)


def test_subdomain_guess_keeps_what_resolved_when_the_budget_runs_out() -> None:
    names = {f"{word}.{DOMAIN}" for word in WORDS[1:]} | {WILDCARD}
    lookup = FakeLookup({(f"{WORDS[0]}.{DOMAIN}", "A"): [ADDRESS]}, missing=names)
    results = ConnectorHarness(lookup, max_requests=20).run(SubdomainGuessConnector(), domain())
    assert [result.outcome for result in results] == [Outcome.FOUND, Outcome.SKIPPED]
    assert [finding.data["host"] for finding in results[0].findings] == [f"{WORDS[0]}.{DOMAIN}"]
    assert "Not every name was tried" in (results[1].message or "")


def test_subdomain_guess_reports_a_host_that_shares_one_wildcard_address() -> None:
    other = "93.184.216.35"
    lookup = FakeLookup(
        {(WILDCARD, "A"): [ADDRESS], (f"api.{DOMAIN}", "A"): [ADDRESS, other]},
        missing={f"{word}.{DOMAIN}" for word in WORDS if word != "api"},
    )
    results = ConnectorHarness(lookup).run(SubdomainGuessConnector(), domain())
    assert results[0].outcome is Outcome.FOUND
    assert [finding.data["host"] for finding in results[0].findings] == [f"api.{DOMAIN}"]


def test_subdomain_guess_asks_timed_out_names_again() -> None:
    names = {f"{word}.{DOMAIN}" for word in WORDS} | {WILDCARD}
    lookup = FlakyLookup(
        {(f"www.{DOMAIN}", "A"): [ADDRESS]},
        missing=names - {f"www.{DOMAIN}"},
        errors={(f"www.{DOMAIN}", "A"): DnsError("timed out", host=f"www.{DOMAIN}")},
    )
    [result] = ConnectorHarness(lookup).run(SubdomainGuessConnector(), domain())
    assert result.outcome is Outcome.FOUND
    assert [finding.data["host"] for finding in result.findings] == [f"www.{DOMAIN}"]
    assert lookup.queries.count((f"www.{DOMAIN}", "A")) == 2


def test_subdomain_guess_failed_wildcard_check_is_an_error() -> None:
    lookup = FakeLookup(errors={(WILDCARD, "A"): DnsError("SERVFAIL", host=WILDCARD)})
    with pytest.raises(DnsError):
        ConnectorHarness(lookup).run(SubdomainGuessConnector(), domain())


def test_subdomain_guess_records_every_lookup() -> None:
    lookup = FakeLookup(missing={f"{word}.{DOMAIN}" for word in WORDS} | {WILDCARD})
    harness = ConnectorHarness(lookup)
    harness.run(SubdomainGuessConnector(), domain())
    hosts = {entry.host for entry in harness.audit.entries}
    assert f"admin.{DOMAIN}" in hosts
    assert len(harness.audit.entries) == len(WORDS) + 1


# --- bucket-guess ------------------------------------------------------------------------

NO_BUCKET = b"<Error><Code>NoSuchBucket</Code><Message>none</Message></Error>"
LISTING = (
    b"<ListBucketResult><Name>example-backup</Name><IsTruncated>true</IsTruncated>"
    b"<Contents><Key>db/2026-12-01.sql.gz</Key></Contents>"
    b"<Contents><Key>a&amp;b.txt</Key></Contents></ListBucketResult>"
)


def test_bucket_names_are_valid_and_unique() -> None:
    names = bucket_names(DOMAIN)
    assert names[0] == "example"
    assert {"example-backup", "example-com", "example.com", "www.example.com"} <= set(names)
    assert len(names) == len(set(names))
    # S3 refuses names that start with xn--.
    assert bucket_names("xn--bcher-kva.example") == ["www.xn--bcher-kva.example"]
    assert account_names("my-shop.example") == [
        "myshop",
        "myshopstorage",
        "myshopbackup",
        "myshopdata",
        "myshopfiles",
        "myshopstatic",
        "myshopassets",
        "myshopmedia",
        "myshopdev",
    ]
    assert account_names("ab.example") == [
        "abstorage",
        "abbackup",
        "abdata",
        "abfiles",
        "abstatic",
        "abassets",
        "abmedia",
        "abdev",
    ]


def bucket_routes(mock: respx.MockRouter, answers: dict[tuple[str, str], httpx.Response]) -> None:
    """S3 and GCS answer `answers[(host, bucket)]`, and NoSuchBucket for any other name."""

    def responder(host: str) -> Any:
        def respond(request: httpx.Request) -> httpx.Response:
            bucket = request.url.path.lstrip("/")
            return answers.get((host, bucket), httpx.Response(404, content=NO_BUCKET))

        return respond

    for host in ("s3.amazonaws.com", "storage.googleapis.com"):
        mock.get(scheme="https", host=pinned(host)).mock(side_effect=responder(host))


def test_bucket_guess_reports_buckets_that_exist() -> None:
    answers = {
        ("s3.amazonaws.com", "example-backup"): httpx.Response(
            200, content=LISTING, headers={"x-amz-bucket-region": "eu-west-1"}
        ),
        ("s3.amazonaws.com", "example-logs"): httpx.Response(
            403, content=b"<Error><Code>AccessDenied</Code></Error>"
        ),
        ("s3.amazonaws.com", "example-media"): httpx.Response(
            301, content=b"<Error><Code>PermanentRedirect</Code></Error>"
        ),
        ("storage.googleapis.com", "example.com"): httpx.Response(403, content=b"denied"),
    }
    lookup = FakeLookup({("examplebackup.blob.core.windows.net", "A"): ["20.60.1.1"]})
    with respx.mock(assert_all_called=False) as mock:
        bucket_routes(mock, answers)
        [result] = ConnectorHarness(lookup).run(BucketGuessConnector(), domain())
    assert result.outcome is Outcome.FOUND
    found = {(f.data["provider"], f.data["name"]): f for f in result.findings}
    assert set(found) == {
        ("aws_s3", "example-backup"),
        ("aws_s3", "example-logs"),
        ("aws_s3", "example-media"),
        ("gcs", "example.com"),
        ("azure_blob", "examplebackup"),
    }
    backup = found[("aws_s3", "example-backup")]
    assert backup.data == {
        "provider": "aws_s3",
        "name": "example-backup",
        "access": "public_listing",
        "listed": 2,
        "sample": ["db/2026-12-01.sql.gz", "a&b.txt"],
        "truncated": True,
        "region": "eu-west-1",
    }
    assert backup.evidence_url == "https://s3.amazonaws.com/example-backup"
    assert backup.confidence is Confidence.WEAK
    assert found[("aws_s3", "example-logs")].data["access"] == "private"
    assert found[("aws_s3", "example-media")].data["access"] == "exists"
    assert found[("gcs", "example.com")].confidence is Confidence.LIKELY
    assert found[("azure_blob", "examplebackup")].evidence_url == (
        "https://examplebackup.blob.core.windows.net/"
    )


def test_bucket_guess_with_nothing_found_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        bucket_routes(mock, {})
        harness = ConnectorHarness()
        [result] = harness.run(BucketGuessConnector(), domain())
    assert result.outcome is Outcome.NOT_FOUND
    # Two HTTP requests per bucket name; A and AAAA for each Azure name without records.
    assert len(harness.audit.entries) == 2 * len(bucket_names(DOMAIN)) + 2 * len(
        account_names(DOMAIN)
    )


def test_bucket_guess_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("s3.amazonaws.com")).respond(429)
        with pytest.raises(BlockedError):
            ConnectorHarness().run(BucketGuessConnector(), domain())


def test_bucket_guess_unexpected_answer_is_an_error() -> None:
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("s3.amazonaws.com")).respond(
            404, content=b"<html>not an S3 answer</html>"
        )
        with pytest.raises(UnexpectedStatusError):
            ConnectorHarness().run(BucketGuessConnector(), domain())


def test_bucket_guess_timeout_keeps_what_was_found() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/example":
            return httpx.Response(403, content=b"denied")
        raise httpx.ReadTimeout("slow")

    results: list[Any] = []
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("s3.amazonaws.com")).mock(side_effect=respond)
        mock.get(scheme="https", host=pinned("storage.googleapis.com")).mock(
            side_effect=httpx.ReadTimeout("slow")
        )
        with pytest.raises(RequestTimeoutError):
            ConnectorHarness().run(BucketGuessConnector(), domain(), into=results)
    [result] = results
    assert result.outcome is Outcome.FOUND
    assert result.findings[0].data["name"] == "example"


# --- portscan ----------------------------------------------------------------------------


def test_portscan_reports_open_ports() -> None:
    lookup = FakeLookup(
        {(DOMAIN, "A"): [ADDRESS, "10.0.0.5"], (DOMAIN, "AAAA"): ["2606:2800:220:1::1"]}
    )
    prober = FakeProber(
        {(ADDRESS, 443): "open", (ADDRESS, 6379): "open", (ADDRESS, 22): "filtered"}
    )
    [result] = ConnectorHarness(lookup, prober=prober).run(PortScanConnector(), domain())
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "open_ports"
    assert finding.data == {
        "address": ADDRESS,
        "open": [{"port": 443, "service": "https"}, {"port": 6379, "service": "redis"}],
        "exposed": ["redis"],
        "checked": len(PORTS),
        "closed": len(PORTS) - 3,
        "filtered": 1,
        "unreachable": 0,
    }
    assert finding.confidence is Confidence.CONFIRMED
    [link] = finding.links
    assert (link.type, link.target.value) == ("resolves_to", ADDRESS)
    # The private address is never probed; both public ones are.
    probed = {address for address, _, _ in prober.probes}
    assert probed == {ADDRESS, "2606:2800:220:1::1"}
    assert len(prober.probes) == 2 * len(PORTS)


def test_portscan_with_no_open_port_is_not_found() -> None:
    lookup = FakeLookup({(DOMAIN, "A"): [ADDRESS]})
    [result] = ConnectorHarness(lookup).run(PortScanConnector(), domain())
    assert result.outcome is Outcome.NOT_FOUND
    assert ADDRESS in (result.message or "")


def test_portscan_with_no_answer_at_all_is_unknown_not_not_found() -> None:
    lookup = FakeLookup({(DOMAIN, "A"): [ADDRESS]})
    prober = FakeProber({(ADDRESS, port): "filtered" for port in PORTS})
    [result] = ConnectorHarness(lookup, prober=prober).run(PortScanConnector(), domain())
    assert result.outcome is Outcome.UNKNOWN
    assert ADDRESS in (result.message or "")


def test_portscan_keeps_the_first_address_when_the_budget_runs_out() -> None:
    second = "93.184.216.35"
    lookup = FakeLookup({(DOMAIN, "A"): [ADDRESS, second]})
    prober = FakeProber({(ADDRESS, 443): "open"})
    harness = ConnectorHarness(lookup, prober=prober, max_requests=len(PORTS) + 5)
    results = harness.run(PortScanConnector(), domain())
    assert [result.outcome for result in results] == [Outcome.FOUND, Outcome.SKIPPED]
    assert [finding.data["address"] for finding in results[0].findings] == [ADDRESS]


def test_portscan_unreachable_address_is_an_error_not_not_found() -> None:
    lookup = FakeLookup({(DOMAIN, "AAAA"): ["2606:2800:220:1::1"]})
    prober = FakeProber({("2606:2800:220:1::1", port): "unreachable" for port in PORTS})
    [result] = ConnectorHarness(lookup, prober=prober).run(PortScanConnector(), domain())
    assert result.outcome is Outcome.ERROR
    assert "could not reach" in (result.message or "")


def test_portscan_skips_private_and_missing_names() -> None:
    lookup = FakeLookup({(DOMAIN, "A"): ["192.168.1.10"]})
    prober = FakeProber()
    [result] = ConnectorHarness(lookup, prober=prober).run(PortScanConnector(), domain())
    assert result.outcome is Outcome.NOT_FOUND
    assert "no public address" in (result.message or "")
    assert not prober.probes
    missing = FakeLookup(missing={f"www.{DOMAIN}"})
    host = make_entity(EntityType.HOST, f"www.{DOMAIN}")
    [result] = ConnectorHarness(missing).run(PortScanConnector(), host)
    assert result.outcome is Outcome.NOT_FOUND


def test_portscan_dns_failure_is_an_error() -> None:
    lookup = FakeLookup(errors={(DOMAIN, "A"): DnsError("timed out", host=DOMAIN)})
    with pytest.raises(DnsError):
        ConnectorHarness(lookup).run(PortScanConnector(), domain())


def test_portscan_limits_the_addresses() -> None:
    addresses = [f"93.184.216.{n}" for n in range(30, 40)]
    lookup = FakeLookup({(DOMAIN, "A"): addresses})
    prober = FakeProber()
    ConnectorHarness(lookup, prober=prober).run(PortScanConnector(), domain())
    assert {address for address, _, _ in prober.probes} == set(addresses[:4])


# --- the probe layer ---------------------------------------------------------------------


def test_audited_tcp_refuses_private_addresses_and_counts_the_budget() -> None:
    async def main() -> None:
        clock = FakeClock()
        audit = MemoryAuditSink()
        prober = FakeProber({(ADDRESS, 443): "open"})
        async with Gateway(resolver=source_resolver(), clock=clock, max_requests=1) as gateway:
            tcp = AuditedTcp(prober, source="portscan", clock=clock, audit=audit, gateway=gateway)
            with pytest.raises(TargetRejectedError):
                await tcp.probe(ipaddress.ip_address("127.0.0.1"), 22, timeout=1)
            assert await tcp.probe(ipaddress.ip_address(ADDRESS), 443, timeout=1) == "open"
            with pytest.raises(BudgetExhaustedError):
                await tcp.probe(ipaddress.ip_address(ADDRESS), 80, timeout=1)
        assert [entry.host for entry in audit.entries] == ["127.0.0.1", ADDRESS, ADDRESS]
        assert [(a, p) for a, p, _ in prober.probes] == [(ADDRESS, 443)]

    asyncio.run(main())


def test_tcp_prober_tells_open_from_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Against a listener on loopback only: no packet leaves the machine."""
    monkeypatch.setattr(nos_eye.net.tcp, "_open", asyncio.open_connection)

    async def main() -> None:
        async def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.close()

        server = await asyncio.start_server(accept, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        loopback = ipaddress.ip_address("127.0.0.1")
        async with server:
            assert await TcpProber().probe(loopback, port, timeout=2) == "open"
        # Windows retries a refused connection for about two seconds before giving up.
        assert await TcpProber().probe(loopback, port, timeout=5) == "closed"

    asyncio.run(main())


def test_tcp_prober_reports_timeouts_as_filtered(monkeypatch: pytest.MonkeyPatch) -> None:
    async def hang(host: str, port: int) -> Any:
        await asyncio.sleep(10)

    async def unreachable(host: str, port: int) -> Any:
        raise OSError(101, "Network is unreachable")

    address = ipaddress.ip_address(ADDRESS)
    monkeypatch.setattr(nos_eye.net.tcp, "_open", hang)
    assert asyncio.run(TcpProber().probe(address, 1, timeout=0.01)) == "filtered"
    monkeypatch.setattr(nos_eye.net.tcp, "_open", unreachable)
    assert asyncio.run(TcpProber().probe(address, 1, timeout=0.01)) == "unreachable"
