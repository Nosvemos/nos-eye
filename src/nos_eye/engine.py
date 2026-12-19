"""The scan engine: which connectors run on which entity, within depth and budget.

The engine works breadth first. The scan target has depth 0, and an entity
found while scanning an entity of depth d has depth d + 1. An entity is
scanned only if its depth is at most the depth limit and the expansion rules
of PLAN.md section 10 allow it:

| Entity              | Connectors                                         |
|---------------------|----------------------------------------------------|
| domain within scope | dns, crtsh, rdap, wayback (certspotter if crtsh fails), |
|                     | hibp-catalog, hibp-domain, entra, tranco,          |
|                     | spamhaus-dbl, dnsfilter, anubis, thc               |
| host within scope   | dns                                                |
| ip                  | rdap, internetdb, asn, ripestat, tor, spamhaus-zen, |
|                     | spamcop, ptr                                       |

A deep scan (`SourcePlan.of(deep=True)`) adds dnsextra, commoncrawl,
hibp-stealer, hibp-stealer-customers, robtex, mnemonic, urlscan, and lookalike for
domains, dnsextra and dnsfilter for hosts, and isc, mnemonic, and
spamhaus-drop for IP addresses.

An opt-in connector (a keyed threat-intelligence source) joins the plan only
when its key is set: virustotal, otx, urlhaus, threatfox, and safebrowsing for
domains; abuseipdb, otx, urlhaus, and threatfox for IP addresses. A deep scan
adds safebrowsing, urlhaus, threatfox, and otx for hosts, and virustotal and
greynoise (the sources with the smallest quotas) for IP addresses.

A connector marked `needs_authorization` runs only on a domain, or an email
address whose domain, equals or lies below a domain marked authorized in the
case scope. Otherwise it is `skipped` with the reason. The active checks are
such connectors: subdomain-guess, bucket-guess, tls-check, waf, and the opt-in
leakix for domains, and in a deep scan portscan, tls-check, and waf for hosts,
and portscan and nuclei for domains.

A username, email address, or organization is scanned as the scan target by
every connector that accepts its type. A deep scan also checks a username that a profile has
proven (a Keybase proof, a verified Mastodon link) on the profile APIs.
Everything else is recorded but not scanned.
Each result is written to the database as soon as it arrives, so an
interrupted scan keeps what it found.
"""

from __future__ import annotations

import asyncio
import logging
import sqlite3
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from nos_eye.connectors.base import (
    AuditedDns,
    AuditedNuclei,
    AuditedTcp,
    AuditedTls,
    Connector,
    Context,
    EntityRef,
    Result,
    ref,
)
from nos_eye.connectors.profiles import PROFILE_SOURCES
from nos_eye.models import Entity, EntityType, Outcome, ScopeEntry
from nos_eye.net.clock import Clock
from nos_eye.net.dns import RecordLookup
from nos_eye.net.errors import GatewayError
from nos_eye.net.gateway import AuditEntry, Gateway, MemoryAuditSink
from nos_eye.net.nuclei import NucleiRunner, ProcessNucleiRunner
from nos_eye.net.tcp import PortProber, TcpProber
from nos_eye.net.tls import SslTlsProber, TlsProber
from nos_eye.normalize import NormalizationError, normalize_domain
from nos_eye.store import db

logger = logging.getLogger(__name__)

DEFAULT_DEPTH = 2
DEFAULT_MAX_ENTITIES = 500
DEFAULT_MAX_REQUESTS = 1000
DEFAULT_CONCURRENCY = 4
# A deep scan follows one more step and allows a larger budget.
DEEP_DEPTH = 3
DEEP_MAX_ENTITIES = 2000
DEEP_MAX_REQUESTS = 3000

DOMAIN_SOURCES = (
    "dns",
    "crtsh",
    "rdap",
    "wayback",
    "hibp-catalog",
    "hibp-domain",
    "entra",
    "tranco",
    "spamhaus-dbl",
    "dnsfilter",
    "anubis",
    "thc",
    # Opt-in: they run only when their key is set.
    "virustotal",
    "otx",
    "urlhaus",
    "threatfox",
    "safebrowsing",
    # Active checks: they run only on a domain marked authorized in the case scope.
    "subdomain-guess",
    "bucket-guess",
    "tls-check",
    "waf",
    "leakix",
)
HOST_SOURCES = ("dns",)
IP_SOURCES = (
    "rdap",
    "internetdb",
    "asn",
    "ripestat",
    "tor",
    "spamhaus-zen",
    "spamcop",
    "ptr",
    # Opt-in: they run only when their key is set.
    "abuseipdb",
    "otx",
    "urlhaus",
    "threatfox",
)
DEEP_DOMAIN_SOURCES = (
    "dnsextra",
    "commoncrawl",
    "hibp-stealer",
    "hibp-stealer-customers",
    "robtex",
    "mnemonic",
    "urlscan",
    "lookalike",
    "portscan",
    "nuclei",
)
DEEP_HOST_SOURCES = (
    "dnsextra",
    "dnsfilter",
    "safebrowsing",
    "urlhaus",
    "threatfox",
    "otx",
    "portscan",
    "tls-check",
    "waf",
)
DEEP_IP_SOURCES = ("isc", "mnemonic", "spamhaus-drop", "virustotal", "greynoise")
# A deep scan checks a username that a profile has proven on the profile APIs.
DEEP_USERNAME_SOURCES = PROFILE_SOURCES
FALLBACKS = {"crtsh": "certspotter"}
FAILED = frozenset({Outcome.ERROR, Outcome.BLOCKED, Outcome.UNKNOWN})
# Types that are scanned only when they are the scan target (PLAN.md section 10).
TARGET_ONLY = frozenset({EntityType.USERNAME, EntityType.EMAIL, EntityType.ORGANIZATION})


@dataclass(frozen=True)
class ScanLimits:
    depth: int = DEFAULT_DEPTH
    max_entities: int = DEFAULT_MAX_ENTITIES
    max_requests: int = DEFAULT_MAX_REQUESTS

    def __post_init__(self) -> None:
        if self.depth < 0 or self.max_entities < 1 or self.max_requests < 0:
            raise ValueError("Scan limits must not be negative, and one entity must be allowed.")


@dataclass(frozen=True)
class SourcePlan:
    """Which connectors run on an in-scope domain, an in-scope host, and an IP."""

    domain: tuple[str, ...] = DOMAIN_SOURCES
    host: tuple[str, ...] = HOST_SOURCES
    ip: tuple[str, ...] = IP_SOURCES
    # Usernames found while scanning; the scan target itself runs every username source.
    username: tuple[str, ...] = ()
    deep: bool = False

    @classmethod
    def of(cls, *, deep: bool) -> SourcePlan:
        """The standard plan, or the deep one with the extra sources."""
        if not deep:
            return cls()
        return cls(
            domain=DOMAIN_SOURCES + DEEP_DOMAIN_SOURCES,
            host=HOST_SOURCES + DEEP_HOST_SOURCES,
            ip=IP_SOURCES + DEEP_IP_SOURCES,
            username=DEEP_USERNAME_SOURCES,
            deep=True,
        )


@dataclass(frozen=True)
class SourceMessage:
    """A message a source gave with a result, kept for the report."""

    source: str
    entity: str
    outcome: Outcome
    message: str


@dataclass
class ScanStats:
    """What the engine saw. The report and the run status are built from it."""

    entities_seen: int = 0
    out_of_scope: int = 0
    beyond_depth: int = 0
    dropped_entities: int = 0
    outcomes: dict[Outcome, int] = field(default_factory=dict)
    internal_errors: int = 0
    messages: list[SourceMessage] = field(default_factory=list)

    @property
    def entity_limit_reached(self) -> bool:
        return self.dropped_entities > 0

    def count(self, outcome: Outcome) -> None:
        self.outcomes[outcome] = self.outcomes.get(outcome, 0) + 1


def in_scope(entity: EntityRef, scope: Iterable[ScopeEntry]) -> bool:
    """Whether a domain or host is in the case scope.

    A name is in scope if it equals a scope domain or lies below one, or if it
    equals a scope host. Other entity types are never in scope by name.
    """
    if entity.type not in (EntityType.DOMAIN, EntityType.HOST):
        return False
    for entry in scope:
        if entry.kind is EntityType.DOMAIN:
            if entity.value == entry.value or entity.value.endswith("." + entry.value):
                return True
        elif entry.kind is EntityType.HOST and entity.value == entry.value:
            return True
    return False


def authorized(entity: EntityRef, scope: Iterable[ScopeEntry]) -> bool:
    """Whether a domain or host, or an email address's domain, equals or lies below an
    authorized scope domain."""
    if entity.type is EntityType.EMAIL:
        value = entity.value.rpartition("@")[2]
    elif entity.type in (EntityType.DOMAIN, EntityType.HOST):
        value = entity.value
    else:
        return False
    return any(
        entry.authorized
        and entry.kind is EntityType.DOMAIN
        and (value == entry.value or value.endswith("." + entry.value))
        for entry in scope
    )


@dataclass(frozen=True)
class _Job:
    source: str
    entity: Entity
    depth: int


class Engine:
    """Runs one scan. Use a new engine for every run."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        *,
        case_id: int,
        run_id: int,
        gateway: Gateway,
        lookup: RecordLookup,
        clock: Clock,
        connectors: Mapping[str, Connector],
        scope: Sequence[ScopeEntry],
        limits: ScanLimits,
        concurrency: int = DEFAULT_CONCURRENCY,
        keys: Mapping[str, str] | None = None,
        sources: SourcePlan | None = None,
        prober: PortProber | None = None,
        tls: TlsProber | None = None,
        nuclei: NucleiRunner | None = None,
    ) -> None:
        self._db = connection
        self._prober = prober or TcpProber()
        self._tls = tls or SslTlsProber()
        self._nuclei = nuclei or ProcessNucleiRunner()
        self._case_id = case_id
        self._run_id = run_id
        self._gateway = gateway
        self._lookup = lookup
        self._clock = clock
        self._connectors = connectors
        self._scope = tuple(scope)
        self._limits = limits
        self._keys = dict(keys or {})
        self._sources = sources or SourcePlan()
        self._slots = asyncio.Semaphore(concurrency)
        self._seen: dict[EntityRef, Entity] = {}
        self._next: list[tuple[Entity, int]] = []
        self.stats = ScanStats()

    async def run(self, root: Entity) -> ScanStats:
        """Scan from the root entity until the depth limit or the budget stops it."""
        self._seen[ref(root)] = root
        self.stats.entities_seen = 1
        level: list[tuple[Entity, int]] = [(root, 0)]
        first = True
        while level:
            self._next = []
            jobs = [job for entity, depth in level for job in self._jobs(entity, depth, root=first)]
            first = False
            async with asyncio.TaskGroup() as group:
                for job in jobs:
                    group.create_task(self._run_job(job))
            level = self._next
        return self.stats

    def _jobs(self, entity: Entity, depth: int, *, root: bool = False) -> list[_Job]:
        target = ref(entity)
        if root and target.type in TARGET_ONLY:
            names: tuple[str, ...] = tuple(
                sorted(
                    name
                    for name, connector in self._connectors.items()
                    if target.type in connector.meta.accepts
                )
            )
        else:
            names = self._sources_for(target)
        return [_Job(name, entity, depth) for name in names if self._enabled(name)]

    def _enabled(self, name: str) -> bool:
        """Whether a connector exists and, if it is opt-in, has its key."""
        connector = self._connectors.get(name)
        if connector is None:
            return False
        meta = connector.meta
        return not meta.opt_in or bool(meta.api_key_env and self._keys.get(meta.api_key_env))

    def _sources_for(self, entity: EntityRef) -> tuple[str, ...]:
        if entity.type is EntityType.IP:
            return self._sources.ip
        if entity.type is EntityType.DOMAIN and in_scope(entity, self._scope):
            return self._sources.domain
        if entity.type is EntityType.HOST and in_scope(entity, self._scope):
            return self._sources.host
        if entity.type is EntityType.USERNAME:
            return self._sources.username
        return ()

    async def _run_job(self, job: _Job) -> None:
        async with self._slots:
            worst = await self._run_connector(job)
        fallback = FALLBACKS.get(job.source)
        if fallback is not None and worst in FAILED and fallback in self._connectors:
            async with self._slots:
                await self._run_connector(_Job(fallback, job.entity, job.depth))

    async def _run_connector(self, job: _Job) -> Outcome | None:
        """Run one connector on one entity. Returns its worst outcome."""
        connector = self._connectors[job.source]
        meta = connector.meta
        if meta.needs_authorization and not authorized(ref(job.entity), self._scope):
            result = Result(
                Outcome.SKIPPED,
                message=(
                    f"{meta.name} runs only on a domain, or an address on a domain, "
                    "marked authorized in the case scope."
                ),
            )
            self._store(job, result, [])
            return result.outcome
        api_key = self._keys.get(meta.api_key_env) if meta.api_key_env else None
        if meta.key_required and not api_key:
            result = Result(Outcome.SKIPPED, message=f"Set {meta.api_key_env} to use {meta.name}.")
            self._store(job, result, [])
            return result.outcome
        audit = MemoryAuditSink()
        policy = meta.policy()
        http = (
            None
            if policy is None
            else self._gateway.for_source(policy, api_key=api_key, audit=audit)
        )
        ctx = Context(
            http=http,
            dns=AuditedDns(
                self._lookup,
                source=meta.name,
                clock=self._clock,
                audit=audit,
                gateway=self._gateway,
                rate=meta.rate,
            ),
            clock=self._clock,
            tcp=(
                AuditedTcp(
                    self._prober,
                    source=meta.name,
                    clock=self._clock,
                    audit=audit,
                    gateway=self._gateway,
                    rate=meta.rate,
                )
                if meta.probes_ports
                else None
            ),
            tls=(
                AuditedTls(
                    self._tls,
                    source=meta.name,
                    clock=self._clock,
                    audit=audit,
                    gateway=self._gateway,
                    rate=meta.rate,
                )
                if meta.checks_tls
                else None
            ),
            nuclei=(
                AuditedNuclei(
                    self._nuclei,
                    source=meta.name,
                    clock=self._clock,
                    audit=audit,
                    gateway=self._gateway,
                )
                if meta.runs_nuclei
                else None
            ),
        )
        used = 0
        worst: Outcome | None = None
        async for result in self._results(connector, job, ctx):
            entries = audit.entries[used:]
            used = len(audit.entries)
            self._store(job, result, entries)
            worst = _worse(worst, result.outcome)
        return worst

    async def _results(
        self, connector: Connector, job: _Job, ctx: Context
    ) -> AsyncIterator[Result]:
        """The connector's results; a failure becomes a final result instead of an exception."""
        produced = False
        try:
            async for result in connector.run(job.entity, ctx):
                produced = True
                yield result
        except GatewayError as error:
            produced = True
            yield Result(error.outcome, message=str(error))
        except Exception as error:
            produced = True
            self.stats.internal_errors += 1
            logger.exception("Connector %s failed on entity %s", job.source, job.entity.id)
            yield Result(Outcome.ERROR, message=f"Internal error ({type(error).__name__}).")
        if not produced:
            self.stats.internal_errors += 1
            yield Result(Outcome.ERROR, message="The source reported no result.")

    def _store(self, job: _Job, result: Result, entries: Sequence[AuditEntry]) -> None:
        self.stats.count(result.outcome)
        if result.message is not None and result.outcome is not Outcome.NOT_FOUND:
            self.stats.messages.append(
                SourceMessage(job.source, job.entity.normalized, result.outcome, result.message)
            )
        with db.transaction(self._db):
            for finding in result.findings:
                subject = self._subject(job, finding.subject)
                if subject is None:
                    # The entity limit dropped the subject; the drop is counted.
                    continue
                row = db.insert_finding(
                    self._db,
                    case_id=self._case_id,
                    entity_id=subject.id,
                    run_id=self._run_id,
                    source=job.source,
                    kind=finding.kind,
                    data=finding.data,
                    evidence_url=finding.evidence_url,
                    fetched_at=finding.fetched_at,
                    confidence=finding.confidence,
                    confidence_reason=finding.confidence_reason,
                )
                for link in finding.links:
                    target = self._discover(link.target, job.depth + 1)
                    if target is None or target.id == subject.id:
                        continue
                    db.insert_relation(
                        self._db,
                        case_id=self._case_id,
                        src_id=subject.id,
                        dst_id=target.id,
                        type=link.type,
                        finding_id=row.id,
                    )
            self._store_calls(job, result, entries)
            if result.message is not None and result.outcome is not Outcome.NOT_FOUND:
                db.insert_source_message(
                    self._db,
                    run_id=self._run_id,
                    source=job.source,
                    entity=job.entity.normalized,
                    outcome=result.outcome,
                    message=result.message,
                    at=self._clock.now(),
                )

    def _store_calls(self, job: _Job, result: Result, entries: Sequence[AuditEntry]) -> None:
        if not entries:
            # The connector failed before it contacted anything; record it anyway.
            hosts = sorted(self._connectors[job.source].meta.hosts)
            entries = [
                AuditEntry(
                    source=job.source,
                    host=hosts[0] if hosts else _fallback_host(job.entity),
                    status=None,
                    outcome=result.outcome,
                    duration_ms=0,
                    at=self._clock.now(),
                )
            ]
        for entry in entries:
            db.insert_source_call(
                self._db,
                run_id=self._run_id,
                source=job.source,
                host=entry.host,
                status=entry.status,
                outcome=entry.outcome or result.outcome,
                duration_ms=entry.duration_ms,
                from_cache=False,
                at=entry.at,
            )

    def _subject(self, job: _Job, subject: EntityRef) -> Entity | None:
        if subject == ref(job.entity):
            return job.entity
        return self._discover(subject, job.depth)

    def _discover(self, target: EntityRef, depth: int) -> Entity | None:
        """The stored entity for a reference, queued for scanning if the rules allow."""
        known = self._seen.get(target)
        if known is None and target.type is EntityType.HOST:
            # A domain is also a host name; one entity stands for both.
            known = self._seen.get(EntityRef(EntityType.DOMAIN, target.value))
        if known is not None:
            return known
        if len(self._seen) >= self._limits.max_entities:
            self.stats.dropped_entities += 1
            return None
        entity = db.upsert_entity(
            self._db, self._case_id, target.type, target.value, self._clock.now()
        )
        self._seen[target] = entity
        self.stats.entities_seen = len(self._seen)
        if not self._sources_for(target):
            if target.type in (EntityType.DOMAIN, EntityType.HOST):
                self.stats.out_of_scope += 1
        elif depth > self._limits.depth:
            self.stats.beyond_depth += 1
        else:
            self._next.append((entity, depth))
        return entity


_SEVERITY = (
    Outcome.ERROR,
    Outcome.BLOCKED,
    Outcome.UNKNOWN,
    Outcome.SKIPPED,
    Outcome.FOUND,
    Outcome.NOT_FOUND,
)


def worst_outcome(outcomes: Iterable[Outcome]) -> Outcome | None:
    """The outcome a summary shows: a failure wins over a success."""
    present = set(outcomes)
    return next((outcome for outcome in _SEVERITY if outcome in present), None)


def _worse(current: Outcome | None, new: Outcome) -> Outcome:
    result = worst_outcome([new] if current is None else [current, new])
    assert result is not None
    return result


def _fallback_host(entity: Entity) -> str:
    """A host name to record for a call that never reached a host."""
    value = entity.normalized
    if entity.type is EntityType.EMAIL:
        value = value.rpartition("@")[2]
    try:
        return normalize_domain(value)
    except NormalizationError:
        return "local"
