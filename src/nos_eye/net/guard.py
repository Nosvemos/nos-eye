"""SSRF protection: which URLs and addresses the gateway may contact."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import httpx

from nos_eye.net.dns import IPAddress
from nos_eye.net.errors import TargetRejectedError
from nos_eye.normalize import NormalizationError, normalize_domain, normalize_ip

DEFAULT_PORTS = {"http": 80, "https": 443}

# Addresses that Python's is_global accepts but that must still be refused.
_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "168.63.129.16/32",  # Azure platform endpoint
        "192.88.99.0/24",  # deprecated 6to4 relay anycast (RFC 7526)
        "64:ff9b:1::/48",  # local-use NAT64
        "fec0::/10",  # deprecated site-local, still routed inside some networks
    )
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def is_public_ip(address: IPAddress) -> bool:
    """Whether an address is a public unicast address the gateway may contact.

    Private, loopback, link-local (including 169.254.169.254), shared, reserved,
    documentation, multicast, and cloud-metadata addresses are refused, also when
    they are hidden inside an IPv6 address (mapped, 6to4, NAT64, or Teredo).
    """
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return is_public_ip(address.ipv4_mapped)
        if address.sixtofour is not None:
            return is_public_ip(address.sixtofour)
        if address.teredo is not None:
            return False
        if address in _NAT64:
            return is_public_ip(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
    ):
        return False
    return not any(address in network for network in _BLOCKED_NETWORKS)


def normalize_host(host: str) -> tuple[str, IPAddress | None]:
    """Normalize a host name or IP literal. Returns the text and, for a literal, the address."""
    text = host.strip()
    unbracketed = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    try:
        address = ipaddress.ip_address(unbracketed)
    except ValueError:
        return normalize_domain(text), None
    normalized = normalize_ip(str(address))
    return normalized, ipaddress.ip_address(normalized)


@dataclass(frozen=True)
class Target:
    """A checked URL: allowed scheme, allowed host, and no credentials."""

    scheme: str
    host: str
    port: int
    netloc: str
    url: str
    ip: IPAddress | None

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)


def parse_target(url: str, allowed_hosts: frozenset[str]) -> Target:
    """Check a URL against a source's host list and the address rules.

    `allowed_hosts` must already be normalized. The fragment is dropped.
    """
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, TypeError, ValueError):
        raise TargetRejectedError("The URL is not valid.") from None
    scheme = parsed.scheme
    if scheme not in DEFAULT_PORTS:
        raise TargetRejectedError(f"The URL scheme {scheme!r} is not allowed.")
    raw_host = parsed.raw_host.decode("ascii", errors="replace")
    if not raw_host:
        raise TargetRejectedError("The URL has no host.")
    try:
        host, ip = normalize_host(raw_host)
    except NormalizationError:
        raise TargetRejectedError("The URL host is not valid.") from None
    if parsed.userinfo:
        raise TargetRejectedError("URLs with credentials are not allowed.", host=host)
    if ip is not None and not is_public_ip(ip):
        raise TargetRejectedError(f"{host} is not a public address.", host=host)
    if host not in allowed_hosts:
        raise TargetRejectedError(f"{host} is not in this source's host list.", host=host)
    port = parsed.port if parsed.port is not None else DEFAULT_PORTS[scheme]
    if not 1 <= port <= 65535:
        raise TargetRejectedError(f"Port {port} is not valid.", host=host)
    shown = f"[{host}]" if isinstance(ip, ipaddress.IPv6Address) else host
    netloc = shown if port == DEFAULT_PORTS[scheme] else f"{shown}:{port}"
    path = parsed.raw_path.decode("ascii") or "/"
    return Target(scheme, host, port, netloc, f"{scheme}://{netloc}{path}", ip)


def require_public(host: str, addresses: list[IPAddress]) -> IPAddress:
    """Return the address to connect to, if every address of the host is public."""
    if not addresses:
        raise TargetRejectedError(f"{host} has no addresses.", host=host)
    for address in addresses:
        if not is_public_ip(address):
            raise TargetRejectedError(
                f"{host} resolves to a non-public address ({address}).", host=host
            )
    return addresses[0]
