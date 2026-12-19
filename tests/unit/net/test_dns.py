"""Tests for the DNS resolver. The dnspython call is replaced; nothing is sent."""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable
from typing import Any

import dns.exception
import dns.resolver
import pytest

from nos_eye.models import Outcome
from nos_eye.net.dns import DnsError, DnsResolver


class FakeRecord:
    def __init__(self, address: str) -> None:
        self.address = address

    def to_text(self) -> str:
        return self.address


def install(resolver: DnsResolver, answer: Callable[[str, str], list[str]]) -> list[str]:
    asked: list[str] = []

    async def resolve(name: str, rdtype: str, **kwargs: Any) -> list[FakeRecord]:
        asked.append(rdtype)
        return [FakeRecord(address) for address in answer(name, rdtype)]

    resolver._resolver.resolve = resolve  # type: ignore[method-assign]
    return asked


def make_resolver() -> DnsResolver:
    return DnsResolver(nameservers=["192.0.2.53"])


def test_returns_ipv4_then_ipv6() -> None:
    resolver = make_resolver()
    table = {"A": ["93.184.216.34"], "AAAA": ["2606:2800:220:1:248:1893:25c8:1946"]}
    asked = install(resolver, lambda name, rdtype: table[rdtype])

    addresses = asyncio.run(resolver.resolve_ips("example.com"))

    assert addresses == [
        ipaddress.ip_address("93.184.216.34"),
        ipaddress.ip_address("2606:2800:220:1:248:1893:25c8:1946"),
    ]
    assert asked == ["A", "AAAA"]


def test_missing_record_type_is_skipped() -> None:
    resolver = make_resolver()

    def answer(name: str, rdtype: str) -> list[str]:
        if rdtype == "AAAA":
            raise dns.resolver.NoAnswer
        return ["93.184.216.34"]

    install(resolver, answer)

    assert asyncio.run(resolver.resolve_ips("example.com")) == [
        ipaddress.ip_address("93.184.216.34")
    ]


@pytest.mark.parametrize(
    "exception",
    [
        dns.resolver.NXDOMAIN,
        dns.resolver.NoNameservers,
        dns.resolver.LifetimeTimeout,
        dns.exception.DNSException,
    ],
)
def test_failures_become_dns_errors(exception: type[Exception]) -> None:
    resolver = make_resolver()

    def answer(name: str, rdtype: str) -> list[str]:
        raise exception

    install(resolver, answer)

    with pytest.raises(DnsError) as info:
        asyncio.run(resolver.resolve_ips("example.com"))
    assert info.value.outcome is Outcome.ERROR
    assert info.value.host == "example.com"


def test_one_timeout_is_retried() -> None:
    resolver = make_resolver()
    tries: list[str] = []

    def answer(name: str, rdtype: str) -> list[str]:
        tries.append(rdtype)
        if len(tries) == 1:
            raise dns.resolver.LifetimeTimeout
        return ["93.184.216.34"]

    install(resolver, answer)

    assert asyncio.run(resolver.query("example.com", "A")) == ["93.184.216.34"]
    assert tries == ["A", "A"]


def test_two_timeouts_are_an_error() -> None:
    resolver = make_resolver()
    tries: list[str] = []

    def answer(name: str, rdtype: str) -> list[str]:
        tries.append(rdtype)
        raise dns.resolver.LifetimeTimeout

    install(resolver, answer)

    with pytest.raises(DnsError, match="timed out twice"):
        asyncio.run(resolver.query("example.com", "A"))
    assert tries == ["A", "A"]


def test_no_records_at_all_is_an_error() -> None:
    resolver = make_resolver()

    def answer(name: str, rdtype: str) -> list[str]:
        raise dns.resolver.NoAnswer

    install(resolver, answer)

    with pytest.raises(DnsError):
        asyncio.run(resolver.resolve_ips("example.com"))


def test_named_public_nameserver_gets_its_own_resolver() -> None:
    resolver = make_resolver()
    install(resolver, lambda name, rdtype: ["192.0.2.1"])
    asked: list[str] = []
    server = resolver._for("9.9.9.9")

    async def resolve(name: str, rdtype: str, **kwargs: Any) -> list[FakeRecord]:
        asked.append(name)
        return [FakeRecord("0.0.0.0")]

    server.resolve = resolve  # type: ignore[method-assign]

    default = asyncio.run(resolver.query("example.com", "A"))
    named = asyncio.run(resolver.query("example.com", "A", nameserver="9.9.9.9"))

    assert default == ["192.0.2.1"]
    assert named == ["0.0.0.0"]
    assert asked == ["example.com"]
    assert server.nameservers == ["9.9.9.9"]
    assert resolver._for("9.9.9.9") is server


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.53", "192.168.1.1", "not-an-ip"])
def test_private_or_bad_nameserver_is_refused(address: str) -> None:
    resolver = make_resolver()
    with pytest.raises(ValueError):
        asyncio.run(resolver.query("example.com", "A", nameserver=address))


def test_ptr_is_a_supported_record_type() -> None:
    resolver = make_resolver()
    install(resolver, lambda name, rdtype: ["host.example.com."])
    assert asyncio.run(resolver.query("34.216.184.93.in-addr.arpa", "PTR")) == ["host.example.com."]
