"""Team Cymru IP-to-ASN mapping over DNS: which network announces an address.

Two TXT lookups through ``ctx.dns``, so no HTTP request is sent:

- ``<reversed address>.origin.asn.cymru.com`` (IPv4) or
  ``<reversed nibbles>.origin6.asn.cymru.com`` (IPv6) answers
  ``ASN | prefix | country | registry | allocated``.
- ``AS<number>.asn.cymru.com`` answers ``ASN | country | registry | allocated | name``.

The country is the registry's record for the prefix, not where the address is.
"""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator
from datetime import date

from pydantic import JsonValue

from nos_eye.connectors.base import (
    Connector,
    ConnectorMeta,
    Context,
    EntityRef,
    Link,
    NewFinding,
    Result,
    ref,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.dns import DnsError, NameNotFoundError
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.guard import is_public_ip
from nos_eye.net.limiter import Rate

ZONE = "asn.cymru.com"
ORIGIN4 = f"origin.{ZONE}"
ORIGIN6 = f"origin6.{ZONE}"
REASON = "Team Cymru's routing data names the network that announces this prefix"


class AsnConnector(Connector):
    meta = ConnectorMeta(
        name="asn",
        accepts=frozenset({EntityType.IP}),
        produces=frozenset({EntityType.ASN}),
        hosts=frozenset(),
        rate=Rate(10, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="not_stated",
        terms_url="https://www.team-cymru.com/ip-asn-mapping",
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        address = ipaddress.ip_address(entity.normalized)
        if not is_public_ip(address):
            yield Result(Outcome.SKIPPED, message="Not a public address; no network announces it.")
            return
        try:
            records = await ctx.dns.query(origin_name(address), "TXT", audit_host=ZONE)
        except NameNotFoundError:
            yield Result(Outcome.NOT_FOUND, message="No announced prefix holds this address.")
            return
        except DnsError as error:
            yield Result(Outcome.ERROR, message=str(error))
            return
        if not records:
            yield Result(Outcome.NOT_FOUND, message="No announced prefix holds this address.")
            return
        origins = [parse_origin(record) for record in records]
        names: dict[str, str | None] = {}
        failed: list[str] = []
        for asns, *_ in origins:
            for asn in asns:
                if asn in names:
                    continue
                try:
                    names[asn] = await _as_name(ctx, asn)
                except DnsError:
                    names[asn] = None
                    failed.append(asn)
        now = ctx.clock.now()
        subject = ref(entity)
        findings = []
        for asns, prefix, country, registry, allocated in origins:
            for asn in asns:
                data: dict[str, JsonValue] = {
                    "asn": asn,
                    "prefix": prefix,
                    "country": country or None,
                    "registry": registry or None,
                    "allocated": allocated or None,
                    "as_name": names.get(asn),
                }
                findings.append(
                    NewFinding(
                        subject=subject,
                        kind="asn",
                        data=data,
                        evidence_url=None,
                        fetched_at=now,
                        confidence=Confidence.CONFIRMED,
                        confidence_reason=REASON,
                        links=(Link("announced_by", EntityRef(EntityType.ASN, asn)),),
                    )
                )
        yield Result(Outcome.FOUND, tuple(findings))
        if failed:
            yield Result(
                Outcome.ERROR,
                message=f"The name lookup for {', '.join(sorted(failed))} failed.",
            )


def origin_name(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """The DNS name that holds the origin record of an address."""
    if isinstance(address, ipaddress.IPv4Address):
        return ".".join(reversed(str(address).split("."))) + "." + ORIGIN4
    nibbles = address.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + "." + ORIGIN6


def parse_origin(record: str) -> tuple[list[str], str, str, str, str]:
    """Split an origin record. Several ASNs can announce the same prefix."""
    parts = [part.strip() for part in record.split("|")]
    if len(parts) != 5:
        raise _malformed()
    numbers, prefix, country, registry, allocated = parts
    asns = []
    for number in numbers.split():
        if not number.isdigit() or not 1 <= int(number) <= 0xFFFFFFFF:
            raise _malformed()
        asns.append(f"AS{int(number)}")
    try:
        network = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        raise _malformed() from None
    if not asns:
        raise _malformed()
    return asns, str(network), country, registry, allocated


async def _as_name(ctx: Context, asn: str) -> str | None:
    try:
        records = await ctx.dns.query(f"{asn}.{ZONE}", "TXT", audit_host=ZONE)
    except NameNotFoundError:
        return None
    for record in records:
        parts = [part.strip() for part in record.split("|")]
        if len(parts) >= 5 and parts[0] == asn.removeprefix("AS") and parts[4]:
            return "|".join(parts[4:]).strip()
    return None


def _malformed() -> MalformedResponseError:
    return MalformedResponseError("Team Cymru returned a record in an unexpected shape.", host=ZONE)
