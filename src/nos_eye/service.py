"""Service layer shared by the CLI and, later, the web UI."""

from __future__ import annotations

import asyncio
import re
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from pydantic import JsonValue

from nos_eye.connectors.base import Connector
from nos_eye.dorks.providers.base import SearchProvider
from nos_eye.dorks.render import VariableError, check_value
from nos_eye.dorks.runner import DorkResult, plan, run_api
from nos_eye.dorks.schema import Dork
from nos_eye.engine import (
    DEFAULT_CONCURRENCY,
    FAILED,
    Engine,
    ScanLimits,
    ScanStats,
    SourcePlan,
)
from nos_eye.models import Case, Confidence, EntityType, Outcome, Run, ScopeEntry
from nos_eye.net.clock import Clock
from nos_eye.net.dns import RecordLookup, Resolver
from nos_eye.net.gateway import Gateway
from nos_eye.normalize import NormalizationError, has_control_characters, normalize
from nos_eye.store import db

DEFAULT_RETENTION = timedelta(days=90)
MAX_RETENTION_DAYS = 3650
MAX_TEXT_LENGTH = 500
_RETENTION = re.compile(r"^\s*(\d+)\s*d\s*$", re.IGNORECASE)


class InputError(ValueError):
    """Raised when user input is invalid. The CLI reports it as a usage error."""


class CaseNotFoundError(LookupError):
    def __init__(self, case_id: int) -> None:
        super().__init__(f"Case {case_id} does not exist.")
        self.case_id = case_id


def parse_retention(text: str) -> timedelta:
    """Parse a retention period such as ``90d``."""
    match = _RETENTION.match(text)
    if match is None:
        raise InputError(f"invalid retention period {text!r}; use a number of days such as 90d")
    days = int(match.group(1))
    if not 1 <= days <= MAX_RETENTION_DAYS:
        raise InputError(f"retention must be between 1 and {MAX_RETENTION_DAYS} days")
    return timedelta(days=days)


def _clean_optional(value: str | None, field: str) -> str | None:
    """Strip the text and check it. Returns None for missing or blank text."""
    text = "" if value is None else value.strip()
    if not text:
        return None
    if has_control_characters(text):
        raise InputError(f"{field} must not contain control characters")
    if len(text) > MAX_TEXT_LENGTH:
        raise InputError(f"{field} must be at most {MAX_TEXT_LENGTH} characters")
    return text


def _clean_required(value: str, field: str) -> str:
    text = _clean_optional(value, field)
    if text is None:
        raise InputError(f"{field} must not be empty")
    return text


def create_case(
    connection: sqlite3.Connection,
    *,
    name: str,
    purpose: str,
    now: datetime,
    retention: timedelta = DEFAULT_RETENTION,
    authorization_note: str | None = None,
) -> Case:
    """Create a case. Every case needs a purpose and an expiry date."""
    return db.insert_case(
        connection,
        name=_clean_required(name, "case name"),
        purpose=_clean_required(purpose, "purpose"),
        authorization_note=_clean_optional(authorization_note, "authorization note"),
        created_at=now,
        expires_at=now + retention,
    )


def require_case(connection: sqlite3.Connection, case_id: int) -> Case:
    case = db.get_case(connection, case_id)
    if case is None:
        raise CaseNotFoundError(case_id)
    return case


def list_cases(connection: sqlite3.Connection) -> list[Case]:
    return db.list_cases(connection)


def delete_case(connection: sqlite3.Connection, case_id: int) -> None:
    if not db.delete_case(connection, case_id):
        raise CaseNotFoundError(case_id)


def add_scope(
    connection: sqlite3.Connection,
    case_id: int,
    kind: EntityType,
    value: str,
    *,
    authorized: bool,
) -> ScopeEntry:
    """Add a value to the case scope. Raises NormalizationError for bad values."""
    require_case(connection, case_id)
    return db.add_scope(connection, case_id, kind, value, authorized=authorized)


def list_scope(connection: sqlite3.Connection, case_id: int) -> list[ScopeEntry]:
    require_case(connection, case_id)
    return db.list_scope(connection, case_id)


def expired_cases(connection: sqlite3.Connection, now: datetime) -> list[Case]:
    return db.expired_cases(connection, now)


def purge_expired(connection: sqlite3.Connection, now: datetime) -> list[Case]:
    return db.purge_expired(connection, now)


# --- Scans ------------------------------------------------------------------------------


class RunStatus:
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    INTERRUPTED = "interrupted"
    FAILED = "failed"


@dataclass(frozen=True)
class ScanResult:
    run: Run
    stats: ScanStats
    limits: ScanLimits
    requests_used: int
    request_limit_reached: bool

    @property
    def limits_reached(self) -> list[str]:
        """The budget limits that cut the scan short, plus the depth limit if it applied."""
        reached = []
        if self.stats.beyond_depth:
            reached.append("depth")
        if self.stats.entity_limit_reached:
            reached.append("max_entities")
        if self.request_limit_reached:
            reached.append("max_requests")
        return reached


async def scan(
    connection: sqlite3.Connection,
    *,
    case_id: int,
    kind: EntityType,
    value: str,
    resolver: Resolver,
    lookup: RecordLookup,
    clock: Clock,
    connectors: Mapping[str, Connector],
    limits: ScanLimits,
    keys: Mapping[str, str] | None = None,
    concurrency: int = DEFAULT_CONCURRENCY,
    options: Mapping[str, JsonValue] | None = None,
    on_start: Callable[[Run], None] | None = None,
    sources: SourcePlan | None = None,
) -> ScanResult:
    """Scan one target in a case.

    The target is added to the case scope if it is not there yet, without
    marking it authorized. Results are stored as they arrive. If the scan is
    cancelled, the run is marked interrupted and the cancellation goes on.
    ``on_start`` is called with the new run before any source is contacted.
    """
    require_case(connection, case_id)
    try:
        target = normalize(kind, value)
    except NormalizationError as error:
        raise InputError(str(error)) from None
    now = clock.now()
    with db.transaction(connection):
        scope = db.list_scope(connection, case_id)
        if not any(entry.kind is kind and entry.value == target for entry in scope):
            db.add_scope(connection, case_id, kind, target, authorized=False)
            scope = db.list_scope(connection, case_id)
        root = db.upsert_entity(connection, case_id, kind, target, now)
        run = db.insert_run(
            connection,
            case_id,
            started_at=now,
            options={
                "kind": kind.value,
                "target": target,
                "depth": limits.depth,
                "max_entities": limits.max_entities,
                "max_requests": limits.max_requests,
                **(options or {}),
            },
            status=RunStatus.RUNNING,
        )
    if on_start is not None:
        on_start(run)
    gateway = Gateway(resolver=resolver, clock=clock, max_requests=limits.max_requests)
    engine = Engine(
        connection,
        case_id=case_id,
        run_id=run.id,
        gateway=gateway,
        lookup=lookup,
        clock=clock,
        connectors=connectors,
        scope=scope,
        limits=limits,
        concurrency=concurrency,
        keys=keys,
        sources=sources,
    )
    try:
        async with gateway:
            stats = await engine.run(root)
    except asyncio.CancelledError:
        _finish(connection, run.id, clock, RunStatus.INTERRUPTED)
        raise
    except BaseException:
        _finish(connection, run.id, clock, RunStatus.FAILED)
        raise
    partial = (
        any(stats.outcomes.get(outcome) for outcome in FAILED)
        or stats.entity_limit_reached
        or gateway.request_limit_reached
    )
    status = RunStatus.PARTIAL if partial else RunStatus.COMPLETED
    return ScanResult(
        run=_finish(connection, run.id, clock, status),
        stats=stats,
        limits=limits,
        requests_used=gateway.requests_used,
        request_limit_reached=gateway.request_limit_reached,
    )


def _finish(connection: sqlite3.Connection, run_id: int, clock: Clock, status: str) -> Run:
    with db.transaction(connection):
        return db.finish_run(connection, run_id, finished_at=clock.now(), status=status)


# --- dorks ------------------------------------------------------------------------------

DORK_KINDS = {
    "domain": EntityType.DOMAIN,
    "username": EntityType.USERNAME,
    "email": EntityType.EMAIL,
    "organization": EntityType.ORGANIZATION,
}


@dataclass(frozen=True)
class DorkRun:
    results: list[DorkResult]
    run: Run | None
    saved: int


def plan_dorks(
    connection: sqlite3.Connection,
    *,
    case_id: int,
    values: Mapping[str, str],
    dorks: Sequence[Dork],
    categories: Sequence[str] | None = None,
) -> list[DorkResult]:
    """Render the dorks for a target. Sends nothing."""
    require_case(connection, case_id)
    for kind, value in values.items():
        try:
            check_value(kind, value)
        except VariableError as error:
            raise InputError(str(error)) from None
    return plan(dorks, values, db.list_scope(connection, case_id), categories=categories)


async def run_dorks_api(
    connection: sqlite3.Connection,
    *,
    case_id: int,
    target_kind: str,
    values: Mapping[str, str],
    dorks: Sequence[Dork],
    provider: SearchProvider,
    api_key: str | None,
    resolver: Resolver,
    clock: Clock,
    max_requests: int,
    categories: Sequence[str] | None = None,
    save: bool = False,
) -> DorkRun:
    """Run dorks through a search API.

    Source calls are recorded without URLs. Results are written to the case
    only when `save` is set and the provider's terms allow storing them.
    """
    if save and not provider.results_storable:
        raise InputError(f"{provider.meta.name} results may not be stored: {provider.storage_note}")
    planned = plan_dorks(
        connection, case_id=case_id, values=values, dorks=dorks, categories=categories
    )
    target = values[target_kind]
    now = clock.now()
    with db.transaction(connection):
        root = db.upsert_entity(connection, case_id, DORK_KINDS[target_kind], target, now)
        run = db.insert_run(
            connection,
            case_id,
            started_at=now,
            options={
                "kind": "dorks",
                "target_kind": target_kind,
                "target": target,
                "provider": provider.meta.name,
                "max_requests": max_requests,
                "save": save,
            },
            status=RunStatus.RUNNING,
        )
    gateway = Gateway(resolver=resolver, clock=clock, max_requests=max_requests)
    try:
        async with gateway:
            results = await run_api(planned, provider, gateway, api_key)
    except BaseException:
        _finish(connection, run.id, clock, RunStatus.FAILED)
        raise
    saved = 0
    with db.transaction(connection):
        for result in results:
            for entry in result.audit:
                db.insert_source_call(
                    connection,
                    run_id=run.id,
                    source=provider.meta.name,
                    host=entry.host,
                    status=entry.status,
                    outcome=entry.outcome or result.outcome or Outcome.ERROR,
                    duration_ms=entry.duration_ms,
                    from_cache=entry.from_cache,
                    at=entry.at,
                )
            if result.reason and result.outcome not in (None, Outcome.FOUND, Outcome.NOT_FOUND):
                db.insert_source_message(
                    connection,
                    run_id=run.id,
                    source=provider.meta.name,
                    entity=target,
                    outcome=result.outcome,
                    message=f"{result.dork.id}: {result.reason}",
                    at=clock.now(),
                )
            if not (save and provider.results_storable):
                continue
            for hit in result.hits:
                db.insert_finding(
                    connection,
                    case_id=case_id,
                    entity_id=root.id,
                    run_id=run.id,
                    source=provider.meta.name,
                    kind="search_result",
                    data={
                        "dork": result.dork.id,
                        "query": result.query,
                        "title": hit.title,
                        "url": hit.url,
                        "snippet": hit.snippet,
                    },
                    evidence_url=hit.url,
                    fetched_at=clock.now(),
                    confidence=Confidence.WEAK,
                    confidence_reason=(
                        "A search engine listed this page for the query; "
                        "the page itself was not checked."
                    ),
                )
                saved += 1
    failed = any(result.outcome in FAILED for result in results)
    status = RunStatus.PARTIAL if failed or gateway.request_limit_reached else RunStatus.COMPLETED
    return DorkRun(results, _finish(connection, run.id, clock, status), saved)
