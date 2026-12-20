"""Keyless reputation sources: filtering resolvers, Spamhaus, and SpamCop.

| Connector      | Input        | How                                                      |
|----------------|--------------|----------------------------------------------------------|
| dnsfilter      | domain, host | asks Quad9, Cloudflare, and AdGuard filtering resolvers  |
|                |              | and their unfiltered twins; a block on the filtered one  |
|                |              | while the unfiltered one answers is a listing            |
| spamhaus-dbl   | domain       | `<domain>.dbl.spamhaus.org` through the local resolver   |
| spamhaus-zen   | ip           | `<reversed IPv4>.zen.spamhaus.org` through the local     |
|                |              | resolver                                                 |
| spamhaus-drop  | ip           | the DROP list files, downloaded at most once an hour     |
| spamcop        | ip           | `<reversed IPv4>.bl.spamcop.net` through the local       |
|                |              | resolver                                                 |

Spamhaus answers 127.255.255.x when it refuses a query (most often because it
came through a public resolver). nos-eye reports that as `blocked`, never as
"not listed".
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import weakref
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import date
from typing import ClassVar

from pydantic import JsonValue

from nos_eye.connectors.base import (
    Connector,
    ConnectorMeta,
    Context,
    NewFinding,
    Result,
    check_status,
    ref,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.dns import DnsError, NameNotFoundError
from nos_eye.net.errors import BlockedError, GatewayError, MalformedResponseError
from nos_eye.net.guard import is_public_ip
from nos_eye.net.limiter import Rate

CHECKED = date(2026, 12, 18)
BLOCK_ADDRESSES = frozenset({"0.0.0.0", "::"})


@dataclass(frozen=True)
class FilteringResolver:
    name: str
    filtered: str
    unfiltered: str
    # What a block on this resolver means; a block is not always about malware.
    meaning: str


RESOLVERS = (
    FilteringResolver(
        "Quad9",
        "9.9.9.9",
        "9.9.9.10",
        "Quad9 blocks names its threat-intelligence partners list as malicious.",
    ),
    FilteringResolver(
        "Cloudflare for Families",
        "1.1.1.2",
        "1.1.1.1",
        "Cloudflare's 1.1.1.2 blocks names it classifies as malware.",
    ),
    FilteringResolver(
        "AdGuard DNS",
        "94.140.14.14",
        "94.140.14.140",
        "AdGuard's default servers block ads, trackers, and phishing; a block here does not "
        "by itself mean the name is malicious.",
    ),
)


class DnsFilterConnector(Connector):
    """Whether public filtering resolvers block a name that their unfiltered twins resolve."""

    meta = ConnectorMeta(
        name="dnsfilter",
        accepts=frozenset({EntityType.DOMAIN, EntityType.HOST}),
        produces=frozenset(),
        hosts=frozenset(),
        rate=Rate(6, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="not_stated",
        terms_url="https://quad9.net/support/faq/",
        terms_checked_on=CHECKED,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        name = entity.normalized
        findings = []
        failures = []
        absent = 0
        for resolver in RESOLVERS:
            try:
                plain = await ctx.dns.query(
                    name, "A", audit_host=resolver.unfiltered, nameserver=resolver.unfiltered
                )
            except NameNotFoundError:
                absent += 1
                continue
            except DnsError as error:
                failures.append(f"{resolver.name}: {error}")
                continue
            if not plain or set(plain) <= BLOCK_ADDRESSES:
                absent += 1
                continue
            try:
                answer = await ctx.dns.query(
                    name, "A", audit_host=resolver.filtered, nameserver=resolver.filtered
                )
                blocked = bool(answer) and set(answer) <= BLOCK_ADDRESSES
                how = "0.0.0.0" if blocked else None
            except NameNotFoundError:
                blocked, how = True, "NXDOMAIN"
            except DnsError as error:
                failures.append(f"{resolver.name}: {error}")
                continue
            if blocked:
                findings.append(
                    NewFinding(
                        subject=ref(entity),
                        kind="dns_block",
                        data={
                            "resolver": resolver.name,
                            "filtered_resolver": resolver.filtered,
                            "unfiltered_resolver": resolver.unfiltered,
                            "answer": how,
                            "meaning": resolver.meaning,
                        },
                        evidence_url=None,
                        fetched_at=ctx.clock.now(),
                        confidence=Confidence.CONFIRMED,
                        confidence_reason=(
                            f"{resolver.name} answered {how} while its unfiltered resolver "
                            "returned an address"
                        ),
                    )
                )
        if findings:
            yield Result(Outcome.FOUND, tuple(findings))
        elif not failures:
            if absent == len(RESOLVERS):
                message = (
                    "The unfiltered resolvers return no address, so there is nothing to compare."
                )
            else:
                message = "No filtering resolver blocks this name."
            yield Result(Outcome.NOT_FOUND, message=message)
        if failures:
            yield Result(Outcome.ERROR, message="; ".join(failures))


# --- Spamhaus DNSBL ---------------------------------------------------------------------

DBL_ZONE = "dbl.spamhaus.org"
ZEN_ZONE = "zen.spamhaus.org"
DBL_CODES = {
    "127.0.1.2": "spam domain",
    "127.0.1.4": "phishing domain",
    "127.0.1.5": "malware domain",
    "127.0.1.6": "botnet command and control domain",
    "127.0.1.102": "abused legitimate spam domain",
    "127.0.1.103": "abused legitimate spammed redirector domain",
    "127.0.1.104": "abused legitimate phishing domain",
    "127.0.1.105": "abused legitimate malware domain",
    "127.0.1.106": "abused legitimate botnet command and control domain",
}
ZEN_CODES = {
    "127.0.0.2": "SBL: spam source or spam operation",
    "127.0.0.3": "SBL CSS: snowshoe spam",
    "127.0.0.4": "XBL: exploited or infected host",
    "127.0.0.5": "XBL: exploited or infected host",
    "127.0.0.6": "XBL: exploited or infected host",
    "127.0.0.7": "XBL: exploited or infected host",
    "127.0.0.9": "DROP: hijacked or criminal network",
    "127.0.0.10": "PBL: end-user range (policy, not a sign of abuse), set by the ISP",
    "127.0.0.11": "PBL: end-user range (policy, not a sign of abuse), set by Spamhaus",
    "127.0.0.30": "BCL: botnet command and control",
}
REFUSALS = {
    "127.255.255.250": "the query key is disabled",
    "127.255.255.251": "the query key was used from the wrong place",
    "127.255.255.252": "the zone name was typed wrong",
    "127.255.255.254": "the query came through a public or unattributable resolver",
    "127.255.255.255": "too many queries",
}


def _spamhaus_meta(name: str, accepts: EntityType, terms: str) -> ConnectorMeta:
    return ConnectorMeta(
        name=name,
        accepts=frozenset({accepts}),
        produces=frozenset(),
        hosts=frozenset(),
        rate=Rate(5, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="forbidden",
        terms_url=terms,
        terms_checked_on=CHECKED,
    )


async def _listing(
    ctx: Context, query: str, zone: str, codes: dict[str, str], *, label: str
) -> tuple[list[str] | None, Result | None]:
    """The meanings a Spamhaus zone returns, None when it is not listed, or a Result
    for every other ending."""
    try:
        answers = await ctx.dns.query(query, "A", audit_host=zone)
    except NameNotFoundError:
        return None, None
    except DnsError as error:
        return None, Result(Outcome.ERROR, message=str(error))
    if not answers:
        return None, None
    refusals = [REFUSALS[answer] for answer in answers if answer in REFUSALS]
    if refusals:
        raise BlockedError(
            f"Spamhaus refused the {label} query: {refusals[0]}. Spamhaus answers only "
            "queries from your own recursive resolver.",
            host=zone,
        )
    unknown = sorted(answer for answer in answers if answer not in codes)
    if unknown:
        return None, Result(
            Outcome.UNKNOWN, message=f"Spamhaus answered {', '.join(unknown)}, an unknown code."
        )
    return sorted({codes[answer] for answer in answers}), None


def _listed(entity: Entity, ctx: Context, kind: str, zone: str, meanings: list[str]) -> Result:
    finding = NewFinding(
        subject=ref(entity),
        kind=kind,
        data={"zone": zone, "listings": list[JsonValue](meanings)},
        evidence_url=f"https://check.spamhaus.org/results/?query={entity.normalized}",
        fetched_at=ctx.clock.now(),
        confidence=Confidence.CONFIRMED,
        confidence_reason=f"Listed in Spamhaus {zone} at the time of the query",
    )
    return Result(Outcome.FOUND, (finding,))


class SpamhausDblConnector(Connector):
    """Spamhaus Domain Blocklist: spam, phishing, malware, and botnet domains."""

    meta = _spamhaus_meta(
        "spamhaus-dbl",
        EntityType.DOMAIN,
        "https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        query = f"{entity.normalized}.{DBL_ZONE}"
        meanings, other = await _listing(ctx, query, DBL_ZONE, DBL_CODES, label="DBL")
        if other is not None:
            yield other
        elif meanings is None:
            yield Result(Outcome.NOT_FOUND, message="Not listed in the Spamhaus DBL.")
        else:
            yield _listed(entity, ctx, "spamhaus_dbl", DBL_ZONE, meanings)


class SpamhausZenConnector(Connector):
    """Spamhaus ZEN: SBL, CSS, XBL, DROP, PBL, and BCL listings of an IPv4 address."""

    meta = _spamhaus_meta(
        "spamhaus-zen",
        EntityType.IP,
        "https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        address = ipaddress.ip_address(entity.normalized)
        if not isinstance(address, ipaddress.IPv4Address):
            yield Result(Outcome.SKIPPED, message="nos-eye checks ZEN for IPv4 addresses only.")
            return
        if not is_public_ip(address):
            yield Result(Outcome.SKIPPED, message="Not a public address.")
            return
        query = ".".join(reversed(str(address).split("."))) + "." + ZEN_ZONE
        meanings, other = await _listing(ctx, query, ZEN_ZONE, ZEN_CODES, label="ZEN")
        if other is not None:
            yield other
        elif meanings is None:
            yield Result(Outcome.NOT_FOUND, message="Not listed in Spamhaus ZEN.")
        else:
            yield _listed(entity, ctx, "spamhaus_zen", ZEN_ZONE, meanings)


# --- Spamhaus DROP list files -----------------------------------------------------------

DROP_HOST = "www.spamhaus.org"
DROP_FILES = {
    4: f"https://{DROP_HOST}/drop/drop_v4.json",
    6: f"https://{DROP_HOST}/drop/drop_v6.json",
}
DROP_MAX_AGE = 3600.0
# After a failed fetch the file is not asked for again this long: the source allows
# two requests an hour, and a retry storm would use them up for nothing.
DROP_RETRY_AFTER = 600.0

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class DropEntry:
    network: Network
    sblid: str | None
    rir: str | None


class SpamhausDropConnector(Connector):
    """Spamhaus DROP: networks hijacked or run by criminals. The list files are kept in
    memory and fetched again only after an hour, as Spamhaus asks."""

    meta = ConnectorMeta(
        name="spamhaus-drop",
        accepts=frozenset({EntityType.IP}),
        produces=frozenset(),
        hosts=frozenset({DROP_HOST}),
        rate=Rate(2, per_seconds=3600),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="allowed",
        terms_url="https://www.spamhaus.org/blocklists/drop-fair-use-policy/",
        terms_checked_on=CHECKED,
        max_bytes=4 * 1024 * 1024,
    )

    # Shared by every scan in the process, so a web server running many scans still
    # fetches each file at most once an hour. Only the public list is kept, in memory.
    _lists: ClassVar[dict[int, tuple[float, list[DropEntry]]]] = {}
    _failures: ClassVar[dict[int, tuple[float, GatewayError]]] = {}
    # One lock a file and event loop, so addresses checked at the same time wait
    # for one fetch instead of each sending its own.
    _locks: ClassVar[
        weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[int, asyncio.Lock]]
    ] = weakref.WeakKeyDictionary()

    @classmethod
    def forget(cls) -> None:
        """Drop the files kept in memory."""
        cls._lists.clear()
        cls._failures.clear()

    @classmethod
    def _lock(cls, version: int) -> asyncio.Lock:
        locks = cls._locks.setdefault(asyncio.get_running_loop(), {})
        return locks.setdefault(version, asyncio.Lock())

    async def _entries(self, ctx: Context, version: int) -> list[DropEntry]:
        async with self._lock(version):
            cached = self._lists.get(version)
            now = ctx.clock.monotonic()
            if cached is not None and now - cached[0] < DROP_MAX_AGE:
                return cached[1]
            failure = self._failures.get(version)
            if failure is not None and now - failure[0] < DROP_RETRY_AFTER:
                raise failure[1]
            try:
                response = await ctx.require_http().get(DROP_FILES[version])
                check_status(response)
                entries = parse_drop(response.text())
            except GatewayError as error:
                self._failures[version] = (ctx.clock.monotonic(), error)
                raise
            self._failures.pop(version, None)
            self._lists[version] = (ctx.clock.monotonic(), entries)
            return entries

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        address = ipaddress.ip_address(entity.normalized)
        if not is_public_ip(address):
            yield Result(Outcome.SKIPPED, message="Not a public address.")
            return
        entries = await self._entries(ctx, address.version)
        hits = [entry for entry in entries if address in entry.network]
        if not hits:
            yield Result(Outcome.NOT_FOUND, message="Not in the Spamhaus DROP list.")
            return
        findings = tuple(
            NewFinding(
                subject=ref(entity),
                kind="spamhaus_drop",
                data={"network": str(entry.network), "sblid": entry.sblid, "rir": entry.rir},
                evidence_url=DROP_FILES[address.version],
                fetched_at=ctx.clock.now(),
                confidence=Confidence.CONFIRMED,
                confidence_reason="The network is in the Spamhaus DROP list file",
            )
            for entry in hits
        )
        yield Result(Outcome.FOUND, findings)


def parse_drop(text: str) -> list[DropEntry]:
    """Parse a DROP JSON file: one object a line, the last one metadata."""
    entries = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            raise _drop_malformed() from None
        if not isinstance(record, dict):
            raise _drop_malformed()
        if record.get("type") is not None:
            continue
        try:
            network = ipaddress.ip_network(str(record.get("cidr")), strict=False)
        except ValueError:
            raise _drop_malformed() from None
        sblid, rir = record.get("sblid"), record.get("rir")
        entries.append(
            DropEntry(
                network,
                sblid if isinstance(sblid, str) else None,
                rir if isinstance(rir, str) else None,
            )
        )
    if not entries:
        raise _drop_malformed()
    return entries


def _drop_malformed() -> MalformedResponseError:
    return MalformedResponseError("The Spamhaus DROP file has an unexpected shape.", host=DROP_HOST)


# --- SpamCop ------------------------------------------------------------------------------

SPAMCOP_ZONE = "bl.spamcop.net"
SPAMCOP_LISTED = "127.0.0.2"


class SpamCopConnector(Connector):
    """The SpamCop Blocking List: IPv4 addresses that recently sent reported spam.

    Listings expire on their own when the reports stop, so a listing describes
    the address now, not its history.
    """

    meta = ConnectorMeta(
        name="spamcop",
        accepts=frozenset({EntityType.IP}),
        produces=frozenset(),
        hosts=frozenset(),
        rate=Rate(5, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="not_stated",
        terms_url="https://www.spamcop.net/fom-serve/cache/297.html",
        terms_checked_on=date(2026, 12, 19),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        address = ipaddress.ip_address(entity.normalized)
        if not isinstance(address, ipaddress.IPv4Address):
            yield Result(Outcome.SKIPPED, message="SpamCop lists IPv4 addresses only.")
            return
        if not is_public_ip(address):
            yield Result(Outcome.SKIPPED, message="Not a public address.")
            return
        query = ".".join(reversed(str(address).split("."))) + "." + SPAMCOP_ZONE
        try:
            answers = await ctx.dns.query(query, "A", audit_host=SPAMCOP_ZONE)
        except NameNotFoundError:
            answers = []
        except DnsError as error:
            yield Result(Outcome.ERROR, message=str(error))
            return
        if not answers:
            yield Result(Outcome.NOT_FOUND, message="Not listed in the SpamCop Blocking List.")
            return
        unknown = sorted(answer for answer in answers if answer != SPAMCOP_LISTED)
        if unknown:
            yield Result(
                Outcome.UNKNOWN,
                message=f"SpamCop answered {', '.join(unknown)}, an unknown code.",
            )
            return
        finding = NewFinding(
            subject=ref(entity),
            kind="spamcop",
            data={"zone": SPAMCOP_ZONE, "listings": ["recently sent reported spam"]},
            evidence_url=f"https://www.spamcop.net/w3m?action=checkblock&ip={address}",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=f"Listed in {SPAMCOP_ZONE} at the time of the query",
        )
        yield Result(Outcome.FOUND, (finding,))


REPUTATION_CONNECTORS: tuple[type[Connector], ...] = (
    DnsFilterConnector,
    SpamhausDblConnector,
    SpamhausZenConnector,
    SpamhausDropConnector,
    SpamCopConnector,
)
