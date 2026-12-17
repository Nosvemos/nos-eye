"""Extra DNS records for a deep scan: mail security, certificate rules, and services.

For a domain:

- CAA (which certificate authorities may issue), SOA (primary name server and
  serial; the zone contact mailbox is not kept), and DS (whether the zone is
  signed with DNSSEC).
- MTA-STS (``_mta-sts``), SMTP TLS reporting (``_smtp._tls``), and BIMI
  (``default._bimi``) TXT records.
- DKIM keys under a short list of common selectors.
- SRV records for a short list of common services. Their targets become hosts.

For a host: its CNAME, which often names the provider that serves it.

Groups of names (DKIM selectors, SRV services) give one result: found if any
name has a record, error if any lookup failed and none had one. A failure is
never reported as not found.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from datetime import date, datetime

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
from nos_eye.net.limiter import Rate

REASON = "Answer from the DNS resolver"
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "s2", "dkim")
SRV_SERVICES = (
    "_autodiscover._tcp",
    "_sip._tls",
    "_sipfederationtls._tcp",
    "_xmpp-server._tcp",
    "_xmpp-client._tcp",
    "_submission._tcp",
    "_imaps._tcp",
    "_caldavs._tcp",
)

type Parser = Callable[[EntityRef, str, str], tuple[dict[str, JsonValue], list[Link]] | None]


@dataclass(frozen=True)
class _Lookup:
    kind: str
    rdtype: str
    names: tuple[str, ...]
    labels: tuple[str, ...]
    parse: Parser


class DnsExtraConnector(Connector):
    meta = ConnectorMeta(
        name="dnsextra",
        accepts=frozenset({EntityType.DOMAIN, EntityType.HOST}),
        produces=frozenset({EntityType.HOST}),
        hosts=frozenset(),
        rate=Rate(10, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="allowed",
        terms_url=None,
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        for lookup in lookups(entity):
            async for result in self._group(entity, ctx, lookup):
                yield result

    async def _group(self, entity: Entity, ctx: Context, lookup: _Lookup) -> AsyncIterator[Result]:
        subject = ref(entity)
        now = ctx.clock.now()
        findings: list[NewFinding] = []
        failed: list[str] = []
        for name, label in zip(lookup.names, lookup.labels, strict=True):
            try:
                records = await ctx.dns.query(name, lookup.rdtype, audit_host=entity.normalized)
            except NameNotFoundError:
                continue
            except DnsError:
                failed.append(name)
                continue
            for record in records:
                parsed = lookup.parse(subject, label, record)
                if parsed is not None:
                    findings.append(_finding(subject, lookup.kind, *parsed, now))
        if findings:
            yield Result(Outcome.FOUND, tuple(findings))
        if failed:
            yield Result(
                Outcome.ERROR, message=f"The {lookup.rdtype} lookup failed for {_names(failed)}."
            )
        elif not findings:
            what = lookup.names[0] if len(lookup.names) == 1 else f"{len(lookup.names)} names"
            yield Result(Outcome.NOT_FOUND, message=f"No {lookup.kind} record for {what}.")


def lookups(entity: Entity) -> list[_Lookup]:
    name = entity.normalized
    if entity.type is EntityType.HOST:
        return [_Lookup("dns_cname", "CNAME", (name,), ("",), _cname)]
    return [
        _Lookup("dns_caa", "CAA", (name,), ("",), _caa),
        _Lookup("dns_soa", "SOA", (name,), ("",), _soa),
        _Lookup("dnssec", "DS", (name,), ("",), _ds),
        _Lookup("mta_sts", "TXT", (f"_mta-sts.{name}",), ("",), _mta_sts),
        _Lookup("tls_rpt", "TXT", (f"_smtp._tls.{name}",), ("",), _tls_rpt),
        _Lookup("bimi", "TXT", (f"default._bimi.{name}",), ("",), _bimi),
        _Lookup(
            "dkim",
            "TXT",
            tuple(f"{selector}._domainkey.{name}" for selector in DKIM_SELECTORS),
            DKIM_SELECTORS,
            _dkim,
        ),
        _Lookup(
            "dns_srv",
            "SRV",
            tuple(f"{service}.{name}" for service in SRV_SERVICES),
            SRV_SERVICES,
            _srv,
        ),
    ]


def _finding(
    subject: EntityRef,
    kind: str,
    data: dict[str, JsonValue],
    links: list[Link],
    now: datetime,
) -> NewFinding:
    return NewFinding(
        subject=subject,
        kind=kind,
        data=data,
        evidence_url=None,
        fetched_at=now,
        confidence=Confidence.CONFIRMED,
        confidence_reason=REASON,
        links=tuple(links),
    )


def _names(names: Sequence[str]) -> str:
    shown = ", ".join(names[:3])
    return shown if len(names) <= 3 else f"{shown} and {len(names) - 3} more"


def _host_link(link_type: str, subject: EntityRef, value: str) -> list[Link]:
    host = EntityRef.maybe(EntityType.HOST, value.rstrip("."))
    if host is None or host.value == subject.value:
        return []
    return [Link(link_type, host)]


def _cname(subject: EntityRef, _: str, record: str) -> tuple[dict[str, JsonValue], list[Link]]:
    target = record.rstrip(".")
    return {"target": target}, _host_link("alias_of", subject, target)


def _caa(_: EntityRef, __: str, record: str) -> tuple[dict[str, JsonValue], list[Link]] | None:
    parts = record.split(None, 2)
    if len(parts) != 3 or not parts[0].isdigit():
        return None
    flags, tag, value = parts
    return {"flags": int(flags), "tag": tag.lower(), "value": value.strip('"')}, []


def _soa(subject: EntityRef, _: str, record: str) -> tuple[dict[str, JsonValue], list[Link]] | None:
    parts = record.split()
    if len(parts) != 7 or not all(part.isdigit() for part in parts[2:]):
        return None
    primary = parts[0].rstrip(".")
    serial, refresh, retry, expire, minimum = (int(part) for part in parts[2:])
    data: dict[str, JsonValue] = {
        "primary_ns": primary,
        "serial": serial,
        "refresh": refresh,
        "retry": retry,
        "expire": expire,
        "minimum": minimum,
    }
    # parts[1] is the zone contact mailbox; it can name a person and is not kept.
    return data, _host_link("name_server", subject, primary)


def _ds(_: EntityRef, __: str, record: str) -> tuple[dict[str, JsonValue], list[Link]] | None:
    parts = record.split()
    if len(parts) < 4 or not all(part.isdigit() for part in parts[:3]):
        return None
    return {
        "signed": True,
        "key_tag": int(parts[0]),
        "algorithm": int(parts[1]),
        "digest_type": int(parts[2]),
    }, []


def _tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if sep and key.strip():
            tags[key.strip().lower()] = value.strip()
    return tags


def _mta_sts(_: EntityRef, __: str, record: str) -> tuple[dict[str, JsonValue], list[Link]] | None:
    tags = _tags(record)
    if tags.get("v", "").upper() != "STSV1":
        return None
    return {"record": record, "id": tags.get("id")}, []


def _tls_rpt(_: EntityRef, __: str, record: str) -> tuple[dict[str, JsonValue], list[Link]] | None:
    tags = _tags(record)
    if tags.get("v", "").upper() != "TLSRPTV1":
        return None
    destinations: list[JsonValue] = []
    for item in tags.get("rua", "").split(","):
        item = item.strip()
        if item.lower().startswith("mailto:"):
            # Report addresses are reduced to their domains, as for DMARC.
            item = "mailto:" + item.rsplit("@", 1)[-1]
        if item and item not in destinations:
            destinations.append(item)
    return {"report_destinations": destinations}, []


def _bimi(_: EntityRef, __: str, record: str) -> tuple[dict[str, JsonValue], list[Link]] | None:
    tags = _tags(record)
    if tags.get("v", "").upper() != "BIMI1":
        return None
    return {"logo_url": tags.get("l") or None, "authority_url": tags.get("a") or None}, []


def _dkim(
    _: EntityRef, selector: str, record: str
) -> tuple[dict[str, JsonValue], list[Link]] | None:
    tags = _tags(record)
    if "p" not in tags:
        return None
    return {
        "selector": selector,
        "key_type": tags.get("k", "rsa"),
        "revoked": not tags["p"],
    }, []


def _srv(
    subject: EntityRef, service: str, record: str
) -> tuple[dict[str, JsonValue], list[Link]] | None:
    parts = record.split()
    if len(parts) != 4 or not all(part.isdigit() for part in parts[:3]):
        return None
    target = parts[3].rstrip(".")
    data: dict[str, JsonValue] = {
        "service": service,
        "priority": int(parts[0]),
        "weight": int(parts[1]),
        "port": int(parts[2]),
        "target": target or None,
    }
    # A target of "." means the service is explicitly not offered.
    return data, _host_link("service_host", subject, target) if target else []
