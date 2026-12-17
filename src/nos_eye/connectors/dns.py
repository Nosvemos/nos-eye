"""DNS records for domains and hosts, with SPF and DMARC parsed.

Every lookup is one result: records mean found, an explicit empty answer or
NXDOMAIN means not_found, and a failed lookup means error.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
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
_DMARC_REPORT_TAGS = frozenset({"rua", "ruf"})


class DnsConnector(Connector):
    meta = ConnectorMeta(
        name="dns",
        accepts=frozenset({EntityType.DOMAIN, EntityType.HOST}),
        produces=frozenset({EntityType.IP, EntityType.HOST}),
        hosts=frozenset(),
        rate=Rate(10, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="allowed",
        terms_url=None,
        terms_checked_on=date(2026, 12, 17),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        name = entity.normalized
        lookups: list[tuple[str, str, str]] = [("A", name, "dns_a"), ("AAAA", name, "dns_aaaa")]
        if entity.type is EntityType.DOMAIN:
            lookups += [
                ("MX", name, "dns_mx"),
                ("NS", name, "dns_ns"),
                ("TXT", name, "dns_txt"),
                ("TXT", f"_dmarc.{name}", "dmarc"),
            ]
        for rdtype, query_name, kind in lookups:
            yield await self._lookup(entity, ctx, rdtype, query_name, kind)

    async def _lookup(
        self, entity: Entity, ctx: Context, rdtype: str, name: str, kind: str
    ) -> Result:
        try:
            records = await ctx.dns.query(name, rdtype, audit_host=entity.normalized)
        except NameNotFoundError:
            return Result(Outcome.NOT_FOUND, message=f"{name} does not exist.")
        except DnsError as error:
            return Result(Outcome.ERROR, message=str(error))
        now = ctx.clock.now()
        subject = ref(entity)
        findings = [
            finding
            for record in records
            if (finding := dns_finding(subject, kind, record, now)) is not None
        ]
        if not findings:
            return Result(Outcome.NOT_FOUND, message=f"{name} has no {rdtype} records.")
        return Result(Outcome.FOUND, tuple(findings))


def dns_finding(subject: EntityRef, kind: str, record: str, now: datetime) -> NewFinding | None:
    data: dict[str, JsonValue]
    links: list[Link] = []
    if kind in ("dns_a", "dns_aaaa"):
        target = EntityRef.maybe(EntityType.IP, record)
        if target is None:
            return None
        data = {"address": target.value}
        links.append(Link("resolves_to", target))
    elif kind == "dns_mx":
        preference, _, exchange = record.partition(" ")
        exchange = exchange.rstrip(".")
        data = {"preference": int(preference) if preference.isdigit() else None}
        if exchange:
            data["exchange"] = exchange
            host = EntityRef.maybe(EntityType.HOST, exchange)
            if host is not None and host.value != subject.value:
                links.append(Link("mail_server", host))
        else:
            data["null_mx"] = True
    elif kind == "dns_ns":
        server = record.rstrip(".")
        data = {"name_server": server}
        host = EntityRef.maybe(EntityType.HOST, server)
        if host is not None and host.value != subject.value:
            links.append(Link("name_server", host))
    elif kind == "dns_txt":
        if record.lower().startswith("v=spf1"):
            kind = "spf"
            includes = _spf_includes(record)
            data = {"record": record, "includes": list[JsonValue](includes)}
            data["all"] = _spf_all(record)
            for include in includes:
                host = EntityRef.maybe(EntityType.HOST, include)
                if host is not None and host.value != subject.value:
                    links.append(Link("spf_include", host))
        else:
            data = {"text": record}
    elif kind == "dmarc":
        if not record.upper().startswith("V=DMARC1"):
            return None
        data = _parse_dmarc(record)
    else:  # pragma: no cover - the lookup table above lists every kind
        raise ValueError(kind)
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


def _spf_includes(record: str) -> list[str]:
    return [
        term.split(":", 1)[1]
        for term in record.split()[1:]
        if term.lower().lstrip("+-~?").startswith("include:")
    ]


def _spf_all(record: str) -> str | None:
    """The qualifier of the `all` mechanism: +, -, ~, or ?. None if there is none."""
    for term in record.split()[1:]:
        if term.lower().lstrip("+-~?") == "all":
            return term[0] if term[0] in "+-~?" else "+"
    return None


def _parse_dmarc(record: str) -> dict[str, JsonValue]:
    tags: dict[str, JsonValue] = {}
    report_domains: list[JsonValue] = []
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not sep or not key:
            continue
        if key in _DMARC_REPORT_TAGS:
            # Report addresses are reduced to their domains.
            for address in value.split(","):
                domain = address.strip().rsplit("@", 1)[-1].split("!", 1)[0]
                if domain and domain not in report_domains:
                    report_domains.append(domain)
            continue
        tags[key] = value
    return {"record_tags": tags, "policy": tags.get("p"), "report_domains": report_domains}
