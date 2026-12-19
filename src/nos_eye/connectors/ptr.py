"""Reverse DNS: the host names an IP address points back to (PTR records).

The local resolver is asked for the address's PTR records, and each name is
looked up forward again. A name whose A or AAAA records include the address is
forward-confirmed; a PTR record alone can name any host, so an unconfirmed name
is reported with lower confidence.
"""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator
from datetime import date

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
from nos_eye.net.guard import is_public_ip
from nos_eye.net.limiter import Rate

# The most PTR names kept for one address.
MAX_NAMES = 10


class PtrConnector(Connector):
    meta = ConnectorMeta(
        name="ptr",
        accepts=frozenset({EntityType.IP}),
        produces=frozenset({EntityType.HOST}),
        hosts=frozenset(),
        rate=Rate(10, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="allowed",
        terms_url=None,
        terms_checked_on=date(2026, 12, 19),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        address = ipaddress.ip_address(entity.normalized)
        if not is_public_ip(address):
            yield Result(Outcome.SKIPPED, message="Not a public address.")
            return
        reverse = address.reverse_pointer
        try:
            records = await ctx.dns.query(reverse, "PTR", audit_host=reverse)
        except NameNotFoundError:
            records = []
        except DnsError as error:
            yield Result(Outcome.ERROR, message=str(error))
            return
        names = sorted({record.lower().rstrip(".") for record in records if record.strip()})
        if not names:
            yield Result(Outcome.NOT_FOUND, message="The address has no PTR record.")
            return
        findings: list[NewFinding] = []
        failed: list[str] = []
        for name in names[:MAX_NAMES]:
            target = EntityRef.maybe(EntityType.HOST, name)
            if target is None:
                continue
            confirmed: bool | None
            try:
                confirmed = await _points_back(ctx, name, address)
            except DnsError:
                failed.append(name)
                confirmed = None
            findings.append(_finding(entity, ctx, name, target, confirmed))
        if findings:
            yield Result(Outcome.FOUND, tuple(findings))
        else:
            yield Result(Outcome.UNKNOWN, message="The PTR records hold no valid host name.")
        if failed:
            yield Result(
                Outcome.ERROR,
                message=f"The forward lookup failed for {', '.join(failed)}.",
            )


async def _points_back(
    ctx: Context, name: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address
) -> bool:
    rdtype = "A" if isinstance(address, ipaddress.IPv4Address) else "AAAA"
    try:
        records = await ctx.dns.query(name, rdtype, audit_host=name)
    except NameNotFoundError:
        return False
    for record in records:
        try:
            if ipaddress.ip_address(record.strip()) == address:
                return True
        except ValueError:
            continue
    return False


def _finding(
    entity: Entity, ctx: Context, name: str, target: EntityRef, confirmed: bool | None
) -> NewFinding:
    if confirmed:
        confidence = Confidence.CONFIRMED
        reason = "The PTR name resolves back to this address (forward-confirmed)."
    elif confirmed is None:
        confidence = Confidence.WEAK
        reason = "PTR record only; the forward lookup failed, so it is not confirmed."
    else:
        confidence = Confidence.WEAK
        reason = "PTR record only; the name does not resolve back to this address."
    return NewFinding(
        subject=ref(entity),
        kind="reverse_dns",
        data={"hostname": name, "forward_confirmed": confirmed},
        evidence_url=None,
        fetched_at=ctx.clock.now(),
        confidence=confidence,
        confidence_reason=reason,
        links=(Link("reverse_hostname", target),),
    )
