"""DNS lookups for the gateway."""

from __future__ import annotations

import ipaddress
from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver

from nos_eye.net.errors import GatewayError

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

DEFAULT_LIFETIME = 5.0


class DnsError(GatewayError):
    """A name could not be resolved."""


class Resolver(Protocol):
    async def resolve_ips(self, host: str) -> list[IPAddress]:
        """Return the IPv4 addresses, then the IPv6 addresses, of a host name."""
        ...


class DnsResolver:
    """Resolves names with dnspython, never with the operating system's resolver."""

    def __init__(
        self, *, nameservers: list[str] | None = None, lifetime: float = DEFAULT_LIFETIME
    ) -> None:
        self._resolver = dns.asyncresolver.Resolver(configure=nameservers is None)
        if nameservers is not None:
            self._resolver.nameservers = list(nameservers)
        self._resolver.lifetime = lifetime

    async def resolve_ips(self, host: str) -> list[IPAddress]:
        addresses: list[IPAddress] = []
        for rdtype in ("A", "AAAA"):
            try:
                answer = await self._resolver.resolve(host, rdtype, search=False)
            except dns.resolver.NoAnswer:
                continue
            except dns.resolver.NXDOMAIN:
                raise DnsError(f"{host} does not exist.", host=host) from None
            except dns.exception.Timeout:
                raise DnsError(f"The DNS lookup for {host} timed out.", host=host) from None
            except dns.exception.DNSException as exc:
                raise DnsError(
                    f"The DNS lookup for {host} failed ({type(exc).__name__}).", host=host
                ) from None
            addresses.extend(ipaddress.ip_address(record.to_text()) for record in answer)
        if not addresses:
            raise DnsError(f"{host} has no A or AAAA records.", host=host)
        return addresses
