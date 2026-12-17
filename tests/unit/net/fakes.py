"""Test doubles for the network layer. Nothing here touches the network."""

from __future__ import annotations

import asyncio
import ipaddress
from datetime import UTC, datetime, timedelta

from nos_eye.net.dns import DnsError, IPAddress

PUBLIC_IP = "93.184.216.34"
OTHER_PUBLIC_IP = "151.101.1.1"
PUBLIC_IPV6 = "2606:2800:220:1:248:1893:25c8:1946"
START = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)


class FakeClock:
    """A clock whose sleep advances time instantly and records the delay."""

    def __init__(self) -> None:
        self.elapsed = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.elapsed

    def now(self) -> datetime:
        return START + timedelta(seconds=self.elapsed)

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.elapsed += seconds
        await asyncio.sleep(0)

    def advance(self, seconds: float) -> None:
        self.elapsed += seconds


class FakeResolver:
    """Resolves names from a fixed table; unknown names fail like NXDOMAIN."""

    def __init__(self, table: dict[str, list[str]] | None = None) -> None:
        self.table = table or {}
        self.queries: list[str] = []

    async def resolve_ips(self, host: str) -> list[IPAddress]:
        self.queries.append(host)
        if host not in self.table:
            raise DnsError(f"{host} does not exist")
        return [ipaddress.ip_address(ip) for ip in self.table[host]]
