"""DNS lookups for the gateway."""

from __future__ import annotations

import ipaddress
from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.rdtypes.ANY.TXT
import dns.resolver

from nos_eye.net.errors import GatewayError

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

DEFAULT_LIFETIME = 5.0


RECORD_TYPES = frozenset({"A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA", "SOA", "SRV", "DS"})


class DnsError(GatewayError):
    """A name could not be resolved."""


class NameNotFoundError(DnsError):
    """The name does not exist (NXDOMAIN): an explicit negative answer."""


class Resolver(Protocol):
    async def resolve_ips(self, host: str) -> list[IPAddress]:
        """Return the IPv4 addresses, then the IPv6 addresses, of a host name."""
        ...


class RecordLookup(Protocol):
    async def query(self, name: str, rdtype: str) -> list[str]:
        """Return the records of one type, or an empty list if the name has none.

        Raises NameNotFoundError for NXDOMAIN and DnsError for other failures.
        """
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
            records = await self.query(host, rdtype)
            addresses.extend(ipaddress.ip_address(record) for record in records)
        if not addresses:
            raise DnsError(f"{host} has no A or AAAA records.", host=host)
        return addresses

    async def query(self, name: str, rdtype: str) -> list[str]:
        if rdtype not in RECORD_TYPES:
            raise ValueError(f"Unsupported record type: {rdtype}")
        try:
            answer = await self._resolver.resolve(name, rdtype, search=False)
        except dns.resolver.NoAnswer:
            return []
        except dns.resolver.NXDOMAIN:
            raise NameNotFoundError(f"{name} does not exist.", host=name) from None
        except dns.exception.Timeout:
            raise DnsError(f"The DNS lookup for {name} timed out.", host=name) from None
        except dns.exception.DNSException as exc:
            raise DnsError(
                f"The DNS lookup for {name} failed ({type(exc).__name__}).", host=name
            ) from None
        return [_record_text(record) for record in answer]


def _record_text(record: object) -> str:
    # A TXT record holds several strings that together form one value.
    if isinstance(record, dns.rdtypes.ANY.TXT.TXT):
        return b"".join(record.strings).decode("utf-8", errors="replace")
    return str(record.to_text())  # type: ignore[attr-defined]
