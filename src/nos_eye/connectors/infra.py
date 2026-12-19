"""Keyless infrastructure sources: passive DNS, subdomain lists, routing, Tor, and company records.

Each connector reads a documented public API without a key. The rules of every
source (rate, storage, commercial use) are in docs/sources.md. A source that
answers with a limit, a refusal, or a shape nos-eye does not know ends as
`blocked`, `unknown`, or `error`, never as `not_found`.

| Connector    | Input        | Output                                            |
|--------------|--------------|---------------------------------------------------|
| anubis       | domain       | subdomains AnubisDB has collected                 |
| thc          | domain       | subdomains from ip.thc.org                        |
| robtex       | domain       | passive DNS records from Robtex                   |
| mnemonic     | domain, ip   | passive DNS records from mnemonic                 |
| urlscan      | domain       | public urlscan.io scans (optional key)            |
| entra        | domain       | the Microsoft Entra tenant that owns the domain   |
| tranco       | domain       | the domain's rank in the Tranco list              |
| ripestat     | ip           | the announced prefix, its origin, abuse contacts  |
| tor          | ip           | a Tor relay or exit on the address (Onionoo)      |
| isc          | ip           | SANS ISC / DShield attack reports                 |
| gleif        | organization | LEI records whose legal name matches              |
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import AsyncIterator
from datetime import date
from typing import Any

from pydantic import JsonValue

from nos_eye.connectors.base import (
    CommercialUse,
    Connector,
    ConnectorMeta,
    Context,
    EntityRef,
    Link,
    NewFinding,
    Result,
    check_status,
    ref,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError
from nos_eye.net.gateway import Response, Storage
from nos_eye.net.guard import is_public_ip
from nos_eye.net.limiter import Rate
from nos_eye.profile.model import iso_date

CHECKED = date(2026, 12, 18)
# The most names or records one call keeps. Larger answers are cut, and the
# finding says how many there were.
MAX_ITEMS = 500
SOURCE_APP = "nos-eye"


def _meta(
    name: str,
    hosts: set[str],
    *,
    accepts: set[EntityType],
    produces: set[EntityType],
    rate: Rate,
    terms_url: str,
    storage: Storage = "transient",
    commercial: CommercialUse = "not_stated",
    max_bytes: int | None = None,
    timeout: float | None = None,
    api_key_env: str | None = None,
) -> ConnectorMeta:
    extra: dict[str, Any] = {}
    if max_bytes is not None:
        extra["max_bytes"] = max_bytes
    if timeout is not None:
        extra["timeout"] = timeout
    return ConnectorMeta(
        name=name,
        accepts=frozenset(accepts),
        produces=frozenset(produces),
        hosts=frozenset(hosts),
        rate=rate,
        api_key_env=api_key_env,
        key_required=False,
        storage=storage,
        commercial_use=commercial,
        terms_url=terms_url,
        terms_checked_on=CHECKED,
        **extra,
    )


def _malformed(source: str, host: str) -> MalformedResponseError:
    return MalformedResponseError(f"{source} returned data in an unexpected shape.", host=host)


def _json_object(response: Response, source: str, host: str) -> dict[str, Any]:
    body = response.json()
    if not isinstance(body, dict):
        raise _malformed(source, host)
    return body


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _hosts_below(names: list[object], domain: str) -> list[EntityRef]:
    """Host names below a domain (not the domain itself), without duplicates, sorted."""
    seen: dict[str, EntityRef] = {}
    for name in names:
        host = EntityRef.maybe(EntityType.HOST, name)
        if host is not None and host.value.endswith("." + domain) and host.value not in seen:
            seen[host.value] = host
    return [seen[key] for key in sorted(seen)]


def _subdomain_finding(
    entity: Entity,
    ctx: Context,
    *,
    kind: str,
    hosts: list[EntityRef],
    total: int,
    evidence_url: str,
    reason: str,
    extra: dict[str, JsonValue] | None = None,
) -> NewFinding:
    kept = hosts[:MAX_ITEMS]
    data: dict[str, JsonValue] = {
        "hosts": [host.value for host in kept],
        "count": len(kept),
        "total": total,
        **(extra or {}),
    }
    return NewFinding(
        subject=ref(entity),
        kind=kind,
        data=data,
        evidence_url=evidence_url,
        fetched_at=ctx.clock.now(),
        confidence=Confidence.WEAK,
        confidence_reason=reason,
        links=tuple(Link("listed_subdomain", host) for host in kept),
    )


# --- subdomain lists --------------------------------------------------------------------


class AnubisConnector(Connector):
    """AnubisDB: subdomains collected from public sources. Read only; nos-eye never submits."""

    HOST = "anubisdb.com"
    meta = _meta(
        "anubis",
        {HOST},
        accepts={EntityType.DOMAIN},
        produces={EntityType.HOST},
        rate=Rate(1, per_seconds=1),
        terms_url="https://github.com/jonluca/Anubis-DB",
        max_bytes=8 * 1024 * 1024,
        timeout=60,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        domain = entity.normalized
        response = await http.get(f"https://{self.HOST}/anubis/subdomains/{domain}")
        if response.status == 404:
            yield Result(Outcome.NOT_FOUND, message="AnubisDB has no subdomains for this domain.")
            return
        check_status(response)
        body = response.json()
        if not isinstance(body, list):
            raise _malformed("AnubisDB", self.HOST)
        hosts = _hosts_below(body, domain)
        if not hosts:
            yield Result(Outcome.NOT_FOUND, message="AnubisDB has no subdomains for this domain.")
            return
        finding = _subdomain_finding(
            entity,
            ctx,
            kind="passive_subdomains",
            hosts=hosts,
            total=len(hosts),
            evidence_url=response.url,
            reason="Listed by AnubisDB, collected from public sources; it may be old",
            extra={"source": "AnubisDB"},
        )
        yield Result(Outcome.FOUND, (finding,))


class ThcConnector(Connector):
    """ip.thc.org: subdomains seen by The Hacker's Choice's DNS data set."""

    HOST = "ip.thc.org"
    LIMIT = 200
    meta = _meta(
        "thc",
        {HOST},
        accepts={EntityType.DOMAIN},
        produces={EntityType.HOST},
        rate=Rate(1, per_seconds=2),
        terms_url="https://ip.thc.org/docs/",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        domain = entity.normalized
        response = await http.post(
            f"https://{self.HOST}/api/v1/lookup/subdomains",
            json_body={"domain": domain, "limit": self.LIMIT},
        )
        check_status(response)
        body = _json_object(response, "ip.thc.org", self.HOST)
        records = body.get("domains")
        if records is None:
            records = []
        if not isinstance(records, list):
            raise _malformed("ip.thc.org", self.HOST)
        names: list[object] = []
        last_seen: dict[str, JsonValue] = {}
        for record in records:
            if not isinstance(record, dict):
                raise _malformed("ip.thc.org", self.HOST)
            name = record.get("domain")
            names.append(name)
            if isinstance(name, str) and isinstance(record.get("last_seen_on"), str):
                last_seen[name.lower().rstrip(".")] = record["last_seen_on"]
        hosts = _hosts_below(names, domain)
        if not hosts:
            yield Result(Outcome.NOT_FOUND, message="ip.thc.org has no subdomains for this domain.")
            return
        total = body.get("matching_records")
        finding = _subdomain_finding(
            entity,
            ctx,
            kind="passive_subdomains",
            hosts=hosts,
            total=total if isinstance(total, int) and total >= len(hosts) else len(hosts),
            evidence_url=f"https://{self.HOST}/sb/{domain}",
            reason="Seen in The Hacker's Choice DNS data set; it may be old",
            extra={
                "source": "ip.thc.org",
                "last_seen": {host.value: last_seen.get(host.value) for host in hosts[:MAX_ITEMS]},
            },
        )
        yield Result(Outcome.FOUND, (finding,))


# --- passive DNS ------------------------------------------------------------------------

LINKED_TYPES = frozenset({"cname", "ns", "mx"})


def _passive_links(rows: list[dict[str, JsonValue]], domain: str | None) -> list[Link]:
    """Hosts that passive DNS ties to the subject. IP addresses stay in the data only:
    old addresses are often reused by someone else, so they are not scanned."""
    links: dict[EntityRef, Link] = {}
    for row in rows:
        rrtype = str(row.get("type", "")).lower()
        names: list[object] = []
        if rrtype in LINKED_TYPES:
            names.append(row.get("answer"))
        if domain is not None:
            names.append(row.get("name"))
        for name in names:
            host = EntityRef.maybe(EntityType.HOST, name)
            if host is None or (domain is not None and host.value == domain):
                continue
            links.setdefault(host, Link("passive_dns", host))
    return list(links.values())


def _passive_finding(
    entity: Entity,
    ctx: Context,
    *,
    source: str,
    rows: list[dict[str, JsonValue]],
    total: int,
    evidence_url: str,
    domain: str | None,
) -> NewFinding:
    kept = rows[:MAX_ITEMS]
    return NewFinding(
        subject=ref(entity),
        kind="passive_dns",
        data={
            "source": source,
            "records": list[JsonValue](kept),
            "count": len(kept),
            "total": total,
        },
        evidence_url=evidence_url,
        fetched_at=ctx.clock.now(),
        confidence=Confidence.WEAK,
        confidence_reason=(
            f"Seen by {source}'s passive DNS sensors between the first and last dates; "
            "a record may no longer be current"
        ),
        links=tuple(_passive_links(kept, domain)),
    )


class RobtexConnector(Connector):
    """Robtex free API: passive DNS records of a domain (deep scans; 10 requests an hour)."""

    HOST = "freeapi.robtex.com"
    meta = _meta(
        "robtex",
        {HOST},
        accepts={EntityType.DOMAIN},
        produces={EntityType.HOST},
        rate=Rate(10, per_seconds=3600),
        terms_url="https://www.robtex.com/en/terms",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        domain = entity.normalized
        response = await http.get(f"https://{self.HOST}/pdns_forward", params={"domain": domain})
        if response.status == 404:
            yield Result(Outcome.NOT_FOUND, message="Robtex has no passive DNS for this domain.")
            return
        check_status(response)
        rows: list[dict[str, JsonValue]] = []
        for record in self._records(response.text()):
            if "rrname" not in record or "rrdata" not in record:
                raise _malformed("Robtex", self.HOST)
            count = record.get("count")
            rows.append(
                {
                    "name": str(record["rrname"]).lower().rstrip("."),
                    "type": str(record.get("rrtype", "")).upper(),
                    "answer": str(record["rrdata"]).lower().rstrip("."),
                    "first_seen": iso_date(record.get("time_first")),
                    "last_seen": iso_date(record.get("time_last")),
                    "count": count
                    if isinstance(count, int) and not isinstance(count, bool)
                    else None,
                }
            )
        if not rows:
            yield Result(Outcome.NOT_FOUND, message="Robtex has no passive DNS for this domain.")
            return
        finding = _passive_finding(
            entity,
            ctx,
            source="Robtex",
            rows=rows,
            total=len(rows),
            evidence_url=f"https://www.robtex.com/dns-lookup/{domain}",
            domain=domain,
        )
        yield Result(Outcome.FOUND, (finding,))

    def _records(self, text: str) -> list[dict[str, object]]:
        """The records of either answer shape the API has used.

        The documentation describes newline-delimited JSON, one record per line;
        the API has also answered with one object, `{"status": "ok", "records": [...]}`.
        """
        lines = [line for line in text.splitlines() if line.strip()]
        items: list[object] = []
        for line in lines:
            try:
                items.append(json.loads(line))
            except ValueError:
                items = []
                break
        else:
            if len(items) == 1 and isinstance(items[0], dict) and "records" in items[0]:
                wrapper = items[0]
                self._check_status(wrapper)
                records = wrapper["records"]
                if not isinstance(records, list):
                    raise _malformed("Robtex", self.HOST)
                items = list(records)
        if lines and not items:
            raise _malformed("Robtex", self.HOST)
        result: list[dict[str, object]] = []
        for item in items:
            if not isinstance(item, dict):
                raise _malformed("Robtex", self.HOST)
            self._check_status(item)
            result.append(item)
        return result

    def _check_status(self, record: dict[str, object]) -> None:
        status = record.get("status")
        if status == "ratelimited":
            raise BlockedError("Robtex rate limit reached.", host=self.HOST, status=429)
        if status is not None and status != "ok":
            raise _malformed("Robtex", self.HOST)


class MnemonicConnector(Connector):
    """mnemonic passive DNS: what a name resolved to, or which names pointed at an address."""

    HOST = "api.mnemonic.no"
    LIMIT = 200
    meta = _meta(
        "mnemonic",
        {HOST},
        accepts={EntityType.DOMAIN, EntityType.IP},
        produces={EntityType.HOST},
        rate=Rate(1, per_seconds=6),
        terms_url="https://docs.mnemonic.no/terms_of_service.html",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        query = entity.normalized
        response = await http.get(
            f"https://{self.HOST}/pdns/v3/{query}", params={"limit": str(self.LIMIT)}
        )
        if response.status == 402:
            raise BlockedError(
                "mnemonic's limit for requests without a key was reached.",
                host=self.HOST,
                status=402,
            )
        check_status(response)
        body = _json_object(response, "mnemonic", self.HOST)
        records = body.get("data")
        if records is None:
            records = []
        if not isinstance(records, list):
            raise _malformed("mnemonic", self.HOST)
        rows: list[dict[str, JsonValue]] = []
        for record in records:
            if not isinstance(record, dict) or "query" not in record or "answer" not in record:
                raise _malformed("mnemonic", self.HOST)
            rows.append(
                {
                    "name": str(record["query"]).lower().rstrip("."),
                    "type": str(record.get("rrtype", "")).upper(),
                    "answer": str(record["answer"]).lower().rstrip("."),
                    "first_seen": iso_date(record.get("firstSeenTimestamp"), unit="ms"),
                    "last_seen": iso_date(record.get("lastSeenTimestamp"), unit="ms"),
                }
            )
        if not rows:
            yield Result(Outcome.NOT_FOUND, message="mnemonic has no passive DNS for this value.")
            return
        count = body.get("count")
        finding = _passive_finding(
            entity,
            ctx,
            source="mnemonic",
            rows=rows,
            total=count if isinstance(count, int) and count >= len(rows) else len(rows),
            evidence_url=f"https://passivedns.mnemonic.no/search/{query}",
            domain=query if entity.type is EntityType.DOMAIN else None,
        )
        yield Result(Outcome.FOUND, (finding,))


# --- web scans, tenants, and ranks ------------------------------------------------------


class UrlscanConnector(Connector):
    """urlscan.io search: public scans that loaded a page on the domain.

    It works without a key. With URLSCAN_API_KEY set, the search runs under the
    account's own quota instead of the small quota for unauthenticated calls.
    """

    HOST = "urlscan.io"
    SIZE = 100
    KEY_ENV = "URLSCAN_API_KEY"
    meta = _meta(
        "urlscan",
        {HOST},
        accepts={EntityType.DOMAIN},
        produces={EntityType.HOST, EntityType.URL},
        rate=Rate(1, per_seconds=2),
        terms_url="https://urlscan.io/terms/",
        commercial="forbidden",
        api_key_env=KEY_ENV,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        domain = entity.normalized
        response = await http.get(
            f"https://{self.HOST}/api/v1/search/",
            params={"q": f"domain:{domain}", "size": str(self.SIZE)},
            headers={"api-key": http.api_key} if http.api_key else None,
        )
        if response.status == 401 and http.api_key:
            raise BlockedError(
                f"urlscan.io rejected the key in {self.KEY_ENV}.", host=self.HOST, status=401
            )
        check_status(response)
        body = _json_object(response, "urlscan.io", self.HOST)
        results = body.get("results")
        if not isinstance(results, list):
            raise _malformed("urlscan.io", self.HOST)
        scans: list[JsonValue] = []
        names: list[object] = []
        for item in results:
            if not isinstance(item, dict):
                raise _malformed("urlscan.io", self.HOST)
            page = _dict(item.get("page"))
            task = _dict(item.get("task"))
            scan_id = item.get("_id")
            names.append(page.get("domain"))
            scans.append(
                {
                    "url": page.get("url") if isinstance(page.get("url"), str) else None,
                    "domain": page.get("domain") if isinstance(page.get("domain"), str) else None,
                    "ip": page.get("ip") if isinstance(page.get("ip"), str) else None,
                    "asn": page.get("asn") if isinstance(page.get("asn"), str) else None,
                    "country": page.get("country")
                    if isinstance(page.get("country"), str)
                    else None,
                    "scanned_at": iso_date(task.get("time")),
                    "result": f"https://{self.HOST}/result/{scan_id}/"
                    if isinstance(scan_id, str) and re.fullmatch(r"[0-9a-f-]{36}", scan_id)
                    else None,
                }
            )
        if not scans:
            yield Result(
                Outcome.NOT_FOUND, message="urlscan.io has no public scans of this domain."
            )
            return
        total = body.get("total")
        finding = NewFinding(
            subject=ref(entity),
            kind="urlscan_scans",
            data={
                "scans": scans,
                "count": len(scans),
                "total": total if isinstance(total, int) else len(scans),
            },
            evidence_url=f"https://{self.HOST}/search/#domain%3A{domain}",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason="Public scans that urlscan.io ran on pages of this domain",
            links=tuple(Link("scanned_host", host) for host in _hosts_below(names, domain)),
        )
        yield Result(Outcome.FOUND, (finding,))


GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
TENANT = re.compile(rf"https://login\.microsoftonline\.[a-z.]+/({GUID})/")


class EntraConnector(Connector):
    """Microsoft Entra: whether a domain is verified in a tenant, from the public OpenID
    discovery document. Nothing else is called: no sign-in, token, or user lookup."""

    HOST = "login.microsoftonline.com"
    meta = _meta(
        "entra",
        {HOST},
        accepts={EntityType.DOMAIN},
        produces=set(),
        rate=Rate(1, per_seconds=1),
        terms_url="https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        domain = entity.normalized
        response = await http.get(
            f"https://{self.HOST}/{domain}/v2.0/.well-known/openid-configuration",
            follow_redirects=False,
        )
        if response.status in (400, 404) and "AADSTS90002" in response.text():
            yield Result(Outcome.NOT_FOUND, message="No Microsoft Entra tenant has this domain.")
            return
        check_status(response)
        body = _json_object(response, "Microsoft Entra", self.HOST)
        issuer = body.get("issuer")
        match = TENANT.match(issuer) if isinstance(issuer, str) else None
        if match is None:
            raise _malformed("Microsoft Entra", self.HOST)
        data: dict[str, JsonValue] = {"tenant_id": match.group(1)}
        for key in ("tenant_region_scope", "tenant_region_sub_scope", "cloud_instance_name"):
            value = body.get(key)
            if isinstance(value, str) and value:
                data[key] = value
        finding = NewFinding(
            subject=ref(entity),
            kind="entra_tenant",
            data=data,
            evidence_url=response.url,
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=(
                "Microsoft's discovery document for this domain names the tenant; "
                "a domain must be verified in a tenant to have one"
            ),
        )
        yield Result(Outcome.FOUND, (finding,))


class TrancoConnector(Connector):
    """Tranco: the domain's rank in the research list of popular domains."""

    HOST = "tranco-list.eu"
    meta = _meta(
        "tranco",
        {HOST},
        accepts={EntityType.DOMAIN},
        produces=set(),
        rate=Rate(1, per_seconds=1),
        terms_url="https://tranco-list.eu/api_documentation",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        domain = entity.normalized
        response = await http.get(f"https://{self.HOST}/api/ranks/domain/{domain}")
        check_status(response)
        body = _json_object(response, "Tranco", self.HOST)
        ranks = body.get("ranks")
        if not isinstance(ranks, list):
            raise _malformed("Tranco", self.HOST)
        days: list[tuple[str, int]] = []
        for item in ranks:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("date"), str)
                or not isinstance(item.get("rank"), int)
                or isinstance(item.get("rank"), bool)
            ):
                raise _malformed("Tranco", self.HOST)
            days.append((item["date"], item["rank"]))
        if not days:
            yield Result(Outcome.NOT_FOUND, message="The domain is not in the Tranco list.")
            return
        days.sort()
        latest_date, latest_rank = days[-1]
        finding = NewFinding(
            subject=ref(entity),
            kind="tranco_rank",
            data={
                "rank": latest_rank,
                "date": latest_date,
                "best_rank": min(rank for _, rank in days),
                "days_listed": len(days),
            },
            evidence_url=f"https://{self.HOST}/query",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason="The domain's rank in the Tranco list on that date",
        )
        yield Result(Outcome.FOUND, (finding,))


# --- IP addresses -----------------------------------------------------------------------


def _public(entity: Entity) -> bool:
    return is_public_ip(ipaddress.ip_address(entity.normalized))


class RipeStatConnector(Connector):
    """RIPEstat Data API: the announced prefix that holds an address, its origin, and the
    abuse contact the registry lists for it."""

    HOST = "stat.ripe.net"
    meta = _meta(
        "ripestat",
        {HOST},
        accepts={EntityType.IP},
        produces={EntityType.ASN},
        rate=Rate(4, per_seconds=1),
        terms_url="https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/",
        commercial="forbidden",
    )

    async def _call(self, ctx: Context, name: str, resource: str) -> dict[str, Any]:
        response = await ctx.require_http().get(
            f"https://{self.HOST}/data/{name}/data.json",
            params={"resource": resource, "sourceapp": SOURCE_APP},
        )
        check_status(response)
        body = _json_object(response, "RIPEstat", self.HOST)
        if body.get("status") == "maintenance":
            raise BlockedError("RIPEstat is under maintenance.", host=self.HOST, status=503)
        data = body.get("data")
        if body.get("status") != "ok" or not isinstance(data, dict):
            raise _malformed("RIPEstat", self.HOST)
        return data

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        if not _public(entity):
            yield Result(Outcome.SKIPPED, message="Not a public address; no network announces it.")
            return
        address = entity.normalized
        network = await self._call(ctx, "network-info", address)
        prefix = network.get("prefix")
        asns = network.get("asns")
        if not isinstance(asns, list) or not all(isinstance(asn, str | int) for asn in asns):
            raise _malformed("RIPEstat", self.HOST)
        if not prefix:
            yield Result(Outcome.NOT_FOUND, message="RIPEstat sees no announced prefix for it.")
            return
        if not isinstance(prefix, str):
            raise _malformed("RIPEstat", self.HOST)
        overview = await self._call(ctx, "prefix-overview", prefix)
        abuse = await self._call(ctx, "abuse-contact-finder", address)
        holders: dict[str, JsonValue] = {}
        for item in overview.get("asns") or []:
            if isinstance(item, dict) and isinstance(item.get("asn"), int):
                holders[f"AS{item['asn']}"] = (
                    item.get("holder") if isinstance(item.get("holder"), str) else None
                )
        origins = sorted({f"AS{int(asn)}" for asn in asns if str(asn).isdigit()})
        block = _dict(overview.get("block"))
        contacts = [
            contact for contact in abuse.get("abuse_contacts") or [] if isinstance(contact, str)
        ]
        data: dict[str, JsonValue] = {
            "prefix": prefix,
            "announced": overview.get("announced")
            if isinstance(overview.get("announced"), bool)
            else None,
            "origin_asns": list[JsonValue](origins),
            "holders": {asn: holders.get(asn) for asn in origins},
            "block": block.get("name") if isinstance(block.get("name"), str) else None,
            "block_description": block.get("desc") if isinstance(block.get("desc"), str) else None,
            "abuse_contacts": list[JsonValue](contacts[:10]),
            "authoritative_rir": abuse.get("authoritative_rir")
            if isinstance(abuse.get("authoritative_rir"), str)
            else None,
        }
        links = []
        for asn in origins:
            target = EntityRef.maybe(EntityType.ASN, asn)
            if target is not None:
                links.append(Link("announced_by", target))
        finding = NewFinding(
            subject=ref(entity),
            kind="ripestat_prefix",
            data=data,
            evidence_url=f"https://stat.ripe.net/{address}",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=(
                "RIPE NCC's routing collectors see this prefix announced; abuse contacts are "
                "what the registry lists and may be out of date"
            ),
            links=tuple(links),
        )
        yield Result(Outcome.FOUND, (finding,))


TOR_FIELDS = (
    "nickname,fingerprint,or_addresses,exit_addresses,flags,running,"
    "first_seen,last_seen,as,as_name,country"
)


def _items(value: object) -> list[object]:
    """A JSON list as it is; a missing or null field as an empty one."""
    return value if isinstance(value, list) else []


def _address_of(text: str) -> str | None:
    """The address part of an Onionoo `or_addresses` entry such as `[2001:db8::1]:443`."""
    value = text.strip()
    if value.startswith("["):
        value = value[1 : value.find("]")] if "]" in value else ""
    elif value.count(":") == 1:
        value = value.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


class TorConnector(Connector):
    """Tor Project's Onionoo: whether a Tor relay runs on the address, and if it is an exit."""

    HOST = "onionoo.torproject.org"
    meta = _meta(
        "tor",
        {HOST},
        accepts={EntityType.IP},
        produces=set(),
        rate=Rate(1, per_seconds=1),
        terms_url="https://metrics.torproject.org/onionoo.html",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        if not _public(entity):
            yield Result(Outcome.SKIPPED, message="Not a public address; no Tor relay uses it.")
            return
        address = entity.normalized
        response = await ctx.require_http().get(
            f"https://{self.HOST}/details",
            params={"search": address, "fields": TOR_FIELDS},
        )
        check_status(response)
        body = _json_object(response, "Onionoo", self.HOST)
        relays = body.get("relays")
        if not isinstance(relays, list):
            raise _malformed("Onionoo", self.HOST)
        findings = []
        for relay in relays:
            if not isinstance(relay, dict):
                raise _malformed("Onionoo", self.HOST)
            listed = [*_items(relay.get("or_addresses")), *_items(relay.get("exit_addresses"))]
            addresses = {_address_of(item) for item in listed if isinstance(item, str)}
            if address not in addresses:
                continue
            flags = [flag for flag in _items(relay.get("flags")) if isinstance(flag, str)]
            exits = {
                _address_of(item)
                for item in _items(relay.get("exit_addresses"))
                if isinstance(item, str)
            }
            fingerprint = relay.get("fingerprint")
            findings.append(
                NewFinding(
                    subject=ref(entity),
                    kind="tor_relay",
                    data={
                        "nickname": relay.get("nickname"),
                        "fingerprint": fingerprint,
                        "exit": "Exit" in flags or address in exits,
                        "running": relay.get("running"),
                        "flags": list[JsonValue](flags),
                        "first_seen": iso_date(relay.get("first_seen")),
                        "last_seen": iso_date(relay.get("last_seen")),
                        "as": relay.get("as") if isinstance(relay.get("as"), str) else None,
                        "as_name": relay.get("as_name")
                        if isinstance(relay.get("as_name"), str)
                        else None,
                    },
                    evidence_url=f"https://metrics.torproject.org/rs.html#details/{fingerprint}"
                    if isinstance(fingerprint, str) and re.fullmatch(r"[0-9A-F]{40}", fingerprint)
                    else response.url,
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.CONFIRMED,
                    confidence_reason=(
                        "Tor's directory lists a relay on this address; Onionoo covers relays "
                        "seen in the past week"
                    ),
                )
            )
        if not findings:
            yield Result(
                Outcome.NOT_FOUND, message="No Tor relay on this address in the past week."
            )
            return
        yield Result(Outcome.FOUND, tuple(findings))


class IscConnector(Connector):
    """SANS Internet Storm Center (DShield): attack reports from its sensors for an address."""

    HOST = "isc.sans.edu"
    meta = _meta(
        "isc",
        {HOST},
        accepts={EntityType.IP},
        produces=set(),
        rate=Rate(1, per_seconds=2),
        terms_url="https://isc.sans.edu/api/",
        commercial="forbidden",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        if not _public(entity):
            yield Result(Outcome.SKIPPED, message="Not a public address; no sensor reports it.")
            return
        address = entity.normalized
        response = await ctx.require_http().get(f"https://{self.HOST}/api/ip/{address}?json")
        check_status(response)
        body = _json_object(response, "SANS ISC", self.HOST)
        record = body.get("ip") if isinstance(body.get("ip"), dict) else body
        if not isinstance(record, dict) or "number" not in record:
            raise _malformed("SANS ISC", self.HOST)
        count = _int(record.get("count"))
        attacks = _int(record.get("attacks"))
        feeds = _dict(record.get("threatfeeds"))
        if not count and not attacks and not feeds:
            yield Result(Outcome.NOT_FOUND, message="DShield sensors have no reports for it.")
            return
        finding = NewFinding(
            subject=ref(entity),
            kind="isc_reports",
            data={
                "reports": count,
                "targets": attacks,
                "first_seen": _text(record.get("mindate")),
                "last_seen": _text(record.get("maxdate")),
                "threat_feeds": list[JsonValue](sorted(str(name) for name in feeds)),
                "comment": _text(record.get("comment")),
                "as": _int(record.get("as")),
                "as_name": _text(record.get("asname")),
                "network": _text(record.get("network")),
            },
            evidence_url=f"https://{self.HOST}/ipinfo/{address}",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.WEAK,
            confidence_reason=(
                "Reported by DShield sensors; the address may be shared or reassigned since"
            ),
        )
        yield Result(Outcome.FOUND, (finding,))


def _int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _text(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


# --- organizations ----------------------------------------------------------------------


class GleifConnector(Connector):
    """GLEIF: Legal Entity Identifier records whose legal name is the organization name.

    Only company data is kept: no street address, and nothing about people."""

    HOST = "api.gleif.org"
    PAGE = 10
    meta = _meta(
        "gleif",
        {HOST},
        accepts={EntityType.ORGANIZATION},
        produces=set(),
        rate=Rate(1, per_seconds=1),
        terms_url="https://www.gleif.org/en/meta/lei-data-terms-of-use",
        storage="allowed",
        commercial="allowed",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        response = await ctx.require_http().get(
            f"https://{self.HOST}/api/v1/lei-records",
            params={
                "filter[entity.legalName]": " ".join(entity.value.split()),
                "page[size]": str(self.PAGE),
            },
            headers={"Accept": "application/vnd.api+json"},
        )
        check_status(response)
        body = _json_object(response, "GLEIF", self.HOST)
        records = body.get("data")
        if not isinstance(records, list):
            raise _malformed("GLEIF", self.HOST)
        findings = []
        for record in records:
            attributes = record.get("attributes") if isinstance(record, dict) else None
            if not isinstance(attributes, dict) or not isinstance(attributes.get("lei"), str):
                raise _malformed("GLEIF", self.HOST)
            findings.append(self._finding(entity, ctx, attributes))
        if not findings:
            yield Result(Outcome.NOT_FOUND, message="GLEIF has no LEI record with this legal name.")
            return
        yield Result(Outcome.FOUND, tuple(findings))

    def _finding(self, entity: Entity, ctx: Context, attributes: dict[str, Any]) -> NewFinding:
        lei = attributes["lei"]
        company = _dict(attributes.get("entity"))
        registration = _dict(attributes.get("registration"))
        legal_name = _dict(company.get("legalName"))
        address = _dict(company.get("legalAddress"))
        form = _dict(company.get("legalForm"))
        data: dict[str, JsonValue] = {
            "lei": lei,
            "legal_name": _text(legal_name.get("name")),
            "jurisdiction": _text(company.get("jurisdiction")),
            "country": _text(address.get("country")),
            "city": _text(address.get("city")),
            "legal_form": _text(form.get("id")),
            "category": _text(company.get("category")),
            "entity_status": _text(company.get("status")),
            "registration_status": _text(registration.get("status")),
            "registered_on": iso_date(registration.get("initialRegistrationDate")),
            "last_update": iso_date(registration.get("lastUpdateDate")),
            "next_renewal": iso_date(registration.get("nextRenewalDate")),
            "bic": list[JsonValue](
                [code for code in attributes.get("bic") or [] if isinstance(code, str)]
            ),
        }
        return NewFinding(
            subject=ref(entity),
            kind="lei_record",
            data=data,
            evidence_url=f"https://search.gleif.org/#/record/{lei}",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.LIKELY,
            confidence_reason=(
                "The legal name in the Global LEI Index equals the name scanned; another "
                "company can have the same name in a different country"
            ),
        )


INFRA_CONNECTORS: tuple[type[Connector], ...] = (
    AnubisConnector,
    ThcConnector,
    RobtexConnector,
    MnemonicConnector,
    UrlscanConnector,
    EntraConnector,
    TrancoConnector,
    RipeStatConnector,
    TorConnector,
    IscConnector,
    GleifConnector,
)
