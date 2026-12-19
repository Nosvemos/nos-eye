"""Engine and scan service: scope, depth, budgets, failures, and interruption."""

from __future__ import annotations

import asyncio
import dataclasses
import sqlite3
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import respx
from fakes import FakeClock
from scanning import (
    TARGET_IP,
    FakeLookup,
    FakeNuclei,
    FakeProber,
    FakeTls,
    pinned,
    scan_lookup,
    scan_routes,
    source_resolver,
)

from nos_eye import service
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
from nos_eye.connectors.registry import builtin_connectors
from nos_eye.engine import ScanLimits, SourcePlan, authorized, in_scope
from nos_eye.models import Confidence, Entity, EntityType, Outcome, ScopeEntry
from nos_eye.net.limiter import Rate
from nos_eye.net.tls import TlsAnswer
from nos_eye.store import db


@pytest.fixture
def connection(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = db.open_database(tmp_path / "scan.db")
    yield connection
    connection.close()


@pytest.fixture
def case_id(connection: sqlite3.Connection) -> int:
    clock = FakeClock()
    case = service.create_case(connection, name="Own domain", purpose="self-audit", now=clock.now())
    return case.id


def scan(
    connection: sqlite3.Connection,
    case_id: int,
    *,
    connectors: dict[str, Connector] | None = None,
    lookup: FakeLookup | None = None,
    limits: ScanLimits | None = None,
    crtsh: dict[str, Any] | None = None,
) -> service.ScanResult:
    with respx.mock(assert_all_called=False) as mock:
        scan_routes(mock, crtsh=crtsh)
        return asyncio.run(
            service.scan(
                connection,
                case_id=case_id,
                kind=EntityType.DOMAIN,
                value="Example.COM",
                resolver=source_resolver(),
                lookup=lookup or scan_lookup(),
                clock=FakeClock(),
                connectors=connectors or builtin_connectors(),
                limits=limits or ScanLimits(),
            )
        )


def entity_values(connection: sqlite3.Connection, case_id: int) -> set[str]:
    rows = connection.execute("SELECT type, normalized FROM entities WHERE case_id = ?", (case_id,))
    return {f"{row[0]}:{row[1]}" for row in rows}


def sources_called(connection: sqlite3.Connection, run_id: int) -> dict[str, set[str]]:
    calls: dict[str, set[str]] = {}
    for call in db.list_run_source_calls(connection, run_id):
        calls.setdefault(call.source, set()).add(call.host)
    return calls


def test_full_scan_stores_every_finding_with_source_and_time(
    connection: sqlite3.Connection, case_id: int
) -> None:
    result = scan(connection, case_id)
    assert result.run.status == "completed"
    assert result.limits_reached == []

    findings = db.list_run_findings(connection, result.run.id)
    assert findings
    assert {finding.source for finding in findings} == {
        "dns",
        "crtsh",
        "rdap",
        "wayback",
        "internetdb",
        "asn",
    }
    for finding in findings:
        assert finding.source
        assert finding.fetched_at.tzinfo is not None
        assert finding.run_id == result.run.id

    entities = entity_values(connection, case_id)
    assert {
        "domain:example.com",
        "host:www.example.com",
        "host:mail.example.com",
        "host:example.org",
        "host:ns1.example.net",
        "ip:93.184.216.34",
        "organization:example hosting ltd",
    } <= entities
    # InternetDB names example.com as a host of the IP; the domain entity is reused.
    assert "host:example.com" not in entities
    # Each relation is backed by a finding of the same run.
    relations = db.list_run_relations(connection, result.run.id)
    assert relations
    finding_ids = {finding.id for finding in findings}
    assert all(relation.finding_id in finding_ids for relation in relations)
    # crt.sh succeeded, so the Cert Spotter fallback did not run.
    assert "certspotter" not in sources_called(connection, result.run.id)


def test_out_of_scope_names_are_recorded_but_not_scanned(
    connection: sqlite3.Connection, case_id: int
) -> None:
    lookup = scan_lookup()
    result = scan(connection, case_id, lookup=lookup)
    queried = {name for name, _ in lookup.queries}
    assert {"example.com", "www.example.com", "mail.example.com"} <= queried
    assert "example.org" not in queried
    assert "ns1.example.net" not in queried
    assert result.stats.out_of_scope >= 2
    # Hosts within scope get address lookups only.
    assert {rdtype for name, rdtype in lookup.queries if name == "www.example.com"} == {"A", "AAAA"}


def test_target_is_added_to_scope_without_authorization(
    connection: sqlite3.Connection, case_id: int
) -> None:
    scan(connection, case_id)
    [entry] = db.list_scope(connection, case_id)
    assert (entry.kind, entry.value, entry.authorized) == (EntityType.DOMAIN, "example.com", False)


def test_existing_authorization_is_kept(connection: sqlite3.Connection, case_id: int) -> None:
    db.add_scope(connection, case_id, EntityType.DOMAIN, "example.com", authorized=True)
    scan(connection, case_id)
    [entry] = db.list_scope(connection, case_id)
    assert entry.authorized is True


def test_crtsh_down_still_completes_as_partial(
    connection: sqlite3.Connection, case_id: int
) -> None:
    result = scan(connection, case_id, crtsh={"status_code": 502})
    assert result.run.status == "partial"
    calls = [c for c in db.list_run_source_calls(connection, result.run.id) if c.source == "crtsh"]
    assert [call.outcome for call in calls] == [Outcome.ERROR]
    assert calls[0].status == 502
    sources = {f.source for f in db.list_run_findings(connection, result.run.id)}
    # Cert Spotter stands in for crt.sh, and the other sources still ran.
    assert {"certspotter", "dns", "rdap", "wayback"} <= sources
    assert "crtsh" not in sources


def test_depth_zero_scans_only_the_target(connection: sqlite3.Connection, case_id: int) -> None:
    lookup = scan_lookup()
    result = scan(connection, case_id, lookup=lookup, limits=ScanLimits(depth=0))
    # Spamhaus DBL is asked through the local resolver too.
    assert {name for name, _ in lookup.queries} == {
        "example.com",
        "_dmarc.example.com",
        "example.com.dbl.spamhaus.org",
    }
    assert "internetdb" not in sources_called(connection, result.run.id)
    assert result.stats.beyond_depth > 0
    assert result.limits_reached == ["depth"]
    # The depth limit shapes the scan; it does not make the result partial.
    assert result.run.status == "completed"


def test_entity_budget(connection: sqlite3.Connection, case_id: int) -> None:
    result = scan(connection, case_id, limits=ScanLimits(max_entities=3))
    assert result.stats.entities_seen == 3
    assert result.stats.dropped_entities > 0
    assert "max_entities" in result.limits_reached
    assert result.run.status == "partial"
    assert len(entity_values(connection, case_id)) == 3


def test_request_budget(connection: sqlite3.Connection, case_id: int) -> None:
    result = scan(connection, case_id, limits=ScanLimits(max_requests=2))
    assert result.requests_used == 2
    assert "max_requests" in result.limits_reached
    assert result.run.status == "partial"
    calls = db.list_run_source_calls(connection, result.run.id)
    assert Outcome.SKIPPED in {call.outcome for call in calls}
    # DNS lookups count against the budget like HTTP requests, so exactly two
    # calls went out and every other one was refused before it was sent.
    assert sum(1 for call in calls if call.outcome is not Outcome.SKIPPED) == 2


def _meta(name: str) -> ConnectorMeta:
    return ConnectorMeta(
        name=name,
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset(),
        hosts=frozenset(),
        rate=Rate(1, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="unverified",
        terms_url=None,
        terms_checked_on=date(2026, 12, 17),
    )


@dataclass
class Broken:
    meta: ConnectorMeta = field(default_factory=lambda: _meta("crtsh"))

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        if entity.id < 0:
            yield Result(Outcome.NOT_FOUND)
        raise ValueError("bug")


@dataclass
class Silent:
    meta: ConnectorMeta = field(default_factory=lambda: _meta("wayback"))

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        return
        yield


def test_a_broken_connector_does_not_stop_the_scan(
    connection: sqlite3.Connection, case_id: int
) -> None:
    connectors = builtin_connectors()
    connectors["crtsh"] = Broken()
    connectors["wayback"] = Silent()
    result = scan(connection, case_id, connectors=connectors)
    assert result.run.status == "partial"
    assert result.stats.internal_errors == 2
    calls = {c.source: c for c in db.list_run_source_calls(connection, result.run.id)}
    assert calls["crtsh"].outcome is Outcome.ERROR
    assert calls["crtsh"].host == "example.com"
    assert calls["wayback"].outcome is Outcome.ERROR
    messages = {m.source: m.message for m in result.stats.messages}
    assert messages["crtsh"] == "Internal error (ValueError)."
    assert "dns" in {f.source for f in db.list_run_findings(connection, result.run.id)}


@dataclass
class Hanging:
    started: asyncio.Event
    meta: ConnectorMeta = field(default_factory=lambda: _meta("wayback"))

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        self.started.set()
        await asyncio.Event().wait()
        yield Result(Outcome.NOT_FOUND)


def test_interrupted_scan_keeps_its_findings(connection: sqlite3.Connection, case_id: int) -> None:
    async def main() -> None:
        started = asyncio.Event()
        connectors = {"dns": builtin_connectors()["dns"], "wayback": Hanging(started)}
        task = asyncio.create_task(
            service.scan(
                connection,
                case_id=case_id,
                kind=EntityType.DOMAIN,
                value="example.com",
                resolver=source_resolver(),
                lookup=scan_lookup(),
                clock=FakeClock(),
                connectors=connectors,
                limits=ScanLimits(),
            )
        )
        await started.wait()
        for _ in range(50):
            await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    [run] = connection.execute("SELECT id, status, finished_at FROM runs").fetchall()
    assert run["status"] == "interrupted"
    assert run["finished_at"] is not None
    assert db.list_run_findings(connection, run["id"])


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        (EntityType.DOMAIN, "example.com", True),
        (EntityType.HOST, "a.b.example.com", True),
        (EntityType.HOST, "badexample.com", False),
        (EntityType.HOST, "example.com.evil.example", False),
        (EntityType.HOST, "exact.example.net", True),
        (EntityType.HOST, "sub.exact.example.net", False),
        (EntityType.IP, "93.184.216.34", False),
    ],
)
def test_scope_rules(kind: EntityType, value: str, expected: bool) -> None:
    scope = [
        ScopeEntry(case_id=1, kind=EntityType.DOMAIN, value="example.com", authorized=False),
        ScopeEntry(case_id=1, kind=EntityType.HOST, value="exact.example.net", authorized=False),
    ]
    assert in_scope(EntityRef(kind, value), scope) is expected


@dataclass
class OtherSubject:
    """Reports a finding about another entity, as some sources may."""

    meta: ConnectorMeta = field(default_factory=lambda: _meta("wayback"))

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        finding = NewFinding(
            subject=EntityRef(EntityType.HOST, "elsewhere.example.com"),
            kind="test",
            data={},
            evidence_url=None,
            fetched_at=ctx.clock.now(),
            confidence=Confidence.WEAK,
            confidence_reason="test",
        )
        yield Result(Outcome.FOUND, (finding,))


def test_a_dropped_subject_does_not_crash_the_scan(
    connection: sqlite3.Connection, case_id: int
) -> None:
    connectors = builtin_connectors()
    connectors["wayback"] = OtherSubject()
    result = scan(connection, case_id, connectors=connectors, limits=ScanLimits(max_entities=1))
    assert result.run.status == "partial"
    assert result.stats.dropped_entities > 0
    assert "test" not in {f.kind for f in db.list_run_findings(connection, result.run.id)}


def test_deep_plan_adds_sources_for_domains_and_hosts(
    connection: sqlite3.Connection, case_id: int
) -> None:
    lookup = scan_lookup()
    with respx.mock(assert_all_called=False) as mock:
        scan_routes(mock)
        result = asyncio.run(
            service.scan(
                connection,
                case_id=case_id,
                kind=EntityType.DOMAIN,
                value="example.com",
                resolver=source_resolver(),
                lookup=lookup,
                clock=FakeClock(),
                connectors=builtin_connectors(),
                limits=ScanLimits(),
                sources=SourcePlan.of(deep=True),
            )
        )
    called = sources_called(connection, result.run.id)
    assert {"dnsextra", "commoncrawl", "asn"} <= set(called)
    assert ("www.example.com", "CNAME") in lookup.queries
    assert ("selector1._domainkey.example.com", "TXT") in lookup.queries
    kinds = {f.kind for f in db.list_run_findings(connection, result.run.id)}
    assert "crawled_url" in kinds


def test_standard_plan_has_no_deep_sources(connection: sqlite3.Connection, case_id: int) -> None:
    result = scan(connection, case_id)
    assert not {"dnsextra", "commoncrawl"} & set(sources_called(connection, result.run.id))


@dataclass
class NeedsAuthorization:
    """Counts its runs; the engine may run it only on an authorized domain."""

    meta: ConnectorMeta = field(
        default_factory=lambda: dataclasses.replace(_meta("hibp-domain"), needs_authorization=True)
    )
    runs: list[str] = field(default_factory=list)

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        self.runs.append(entity.normalized)
        yield Result(Outcome.NOT_FOUND)


def test_authorization_gated_source_is_skipped_without_authorization(
    connection: sqlite3.Connection, case_id: int
) -> None:
    gated = NeedsAuthorization()
    result = scan(connection, case_id, connectors={"hibp-domain": gated})
    assert gated.runs == []
    [message] = [m for m in result.stats.messages if m.source == "hibp-domain"]
    assert message.outcome is Outcome.SKIPPED
    assert "authorized" in message.message
    [call] = db.list_run_source_calls(connection, result.run.id)
    assert call.outcome is Outcome.SKIPPED


def test_authorization_gated_source_runs_on_an_authorized_domain(
    connection: sqlite3.Connection, case_id: int
) -> None:
    service.add_scope(connection, case_id, EntityType.DOMAIN, "example.com", authorized=True)
    gated = NeedsAuthorization()
    scan(connection, case_id, connectors={"hibp-domain": gated})
    assert gated.runs == ["example.com"]


def active_scan(
    connection: sqlite3.Connection,
    case_id: int,
    prober: FakeProber,
    *,
    deep: bool,
    tls: FakeTls | None = None,
    nuclei: FakeNuclei | None = None,
) -> service.ScanResult:
    with respx.mock(assert_all_called=False) as mock:
        scan_routes(mock)
        for host in ("s3.amazonaws.com", "storage.googleapis.com"):
            mock.get(scheme="https", host=pinned(host)).respond(
                404, content=b"<Error><Code>NoSuchBucket</Code></Error>"
            )
        return asyncio.run(
            service.scan(
                connection,
                case_id=case_id,
                kind=EntityType.DOMAIN,
                value="example.com",
                resolver=source_resolver(),
                lookup=scan_lookup(),
                clock=FakeClock(),
                connectors=builtin_connectors(),
                limits=ScanLimits(),
                sources=SourcePlan.of(deep=deep),
                prober=prober,
                tls=tls or FakeTls(),
                nuclei=nuclei or FakeNuclei(),
            )
        )


ACTIVE = {"subdomain-guess", "bucket-guess", "portscan", "tls-check", "waf", "nuclei"}


def test_active_checks_are_skipped_without_authorization(
    connection: sqlite3.Connection, case_id: int
) -> None:
    prober = FakeProber()
    tls = FakeTls()
    nuclei = FakeNuclei()
    result = active_scan(connection, case_id, prober, deep=True, tls=tls, nuclei=nuclei)
    skipped = {m.source for m in result.stats.messages if m.outcome is Outcome.SKIPPED}
    assert skipped >= ACTIVE
    assert prober.probes == []
    assert tls.handshakes == []
    assert nuclei.targets == []
    calls = db.list_run_source_calls(connection, result.run.id)
    assert all(call.outcome is Outcome.SKIPPED for call in calls if call.source in ACTIVE)


def test_active_checks_run_on_an_authorized_domain(
    connection: sqlite3.Connection, case_id: int
) -> None:
    service.add_scope(connection, case_id, EntityType.DOMAIN, "example.com", authorized=True)
    prober = FakeProber({(TARGET_IP, 443): "open"})
    tls = FakeTls({(TARGET_IP, None, True): TlsAnswer("accepted", "TLSv1.3")})
    nuclei = FakeNuclei()
    result = active_scan(connection, case_id, prober, deep=True, tls=tls, nuclei=nuclei)
    findings = db.list_run_findings(connection, result.run.id)
    guessed = {f.data["host"] for f in findings if f.kind == "guessed_subdomain"}
    assert guessed == {"www.example.com", "mail.example.com"}
    ports = [f for f in findings if f.kind == "open_ports"]
    assert ports
    assert all(f.data["open"] == [{"port": 443, "service": "https"}] for f in ports)
    assert {address for address, _, _ in prober.probes} == {TARGET_IP}
    calls = {call.source for call in db.list_run_source_calls(connection, result.run.id)}
    assert "bucket-guess" in calls
    kinds = {f.kind for f in findings}
    assert {"tls_check", "waf"} <= kinds
    assert {address for address, *_ in tls.handshakes} == {TARGET_IP}
    # nuclei is not installed in the fake: the source says so instead of failing.
    assert nuclei.targets
    skipped = {m.source: m.message for m in result.stats.messages if m.outcome is Outcome.SKIPPED}
    assert "not installed" in skipped["nuclei"]
    # leakix is opt-in: without its key it does not run at all.
    assert "leakix" not in calls


def test_standard_scan_does_not_probe_ports(connection: sqlite3.Connection, case_id: int) -> None:
    service.add_scope(connection, case_id, EntityType.DOMAIN, "example.com", authorized=True)
    prober = FakeProber()
    nuclei = FakeNuclei()
    active_scan(connection, case_id, prober, deep=False, nuclei=nuclei)
    assert prober.probes == []
    assert nuclei.targets == []


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        (EntityType.DOMAIN, "example.com", True),
        (EntityType.HOST, "mail.example.com", True),
        (EntityType.DOMAIN, "example.org", False),
        (EntityType.DOMAIN, "badexample.com", False),
        # An address is authorized through its domain.
        (EntityType.EMAIL, "someone@example.com", True),
        (EntityType.EMAIL, "someone@mail.example.com", True),
        (EntityType.EMAIL, "someone@example.org", False),
        (EntityType.EMAIL, "example.com@example.org", False),
        (EntityType.USERNAME, "example.com", False),
    ],
)
def test_authorization_rules(kind: EntityType, value: str, expected: bool) -> None:
    scope = [
        ScopeEntry(case_id=1, kind=EntityType.DOMAIN, value="example.com", authorized=True),
        ScopeEntry(case_id=1, kind=EntityType.DOMAIN, value="example.org", authorized=False),
    ]
    assert authorized(EntityRef(kind, value), scope) is expected


# An invented value shaped like an API key. It is not a real key.
DEMO_KEY = "demo_test_0000000000000000"


@dataclass
class OptIn:
    """A keyed source the user must turn on by setting its key."""

    meta: ConnectorMeta = field(
        default_factory=lambda: dataclasses.replace(
            _meta("wayback"), api_key_env="DEMO_KEY", key_required=True, opt_in=True
        )
    )
    runs: list[str] = field(default_factory=list)

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        self.runs.append(entity.normalized)
        yield Result(Outcome.NOT_FOUND)


def run_with_keys(
    connection: sqlite3.Connection, case_id: int, connector: OptIn, keys: dict[str, str]
) -> service.ScanResult:
    with respx.mock(assert_all_called=False) as mock:
        scan_routes(mock)
        return asyncio.run(
            service.scan(
                connection,
                case_id=case_id,
                kind=EntityType.DOMAIN,
                value="example.com",
                resolver=source_resolver(),
                lookup=scan_lookup(),
                clock=FakeClock(),
                connectors={"wayback": connector},
                limits=ScanLimits(),
                keys=keys,
            )
        )


def test_opt_in_source_without_its_key_is_left_out_silently(
    connection: sqlite3.Connection, case_id: int
) -> None:
    connector = OptIn()
    result = run_with_keys(connection, case_id, connector, {})
    assert connector.runs == []
    assert db.list_run_source_calls(connection, result.run.id) == []
    assert not [m for m in result.stats.messages if m.source == "wayback"]


def test_opt_in_source_runs_once_its_key_is_set(
    connection: sqlite3.Connection, case_id: int
) -> None:
    connector = OptIn()
    run_with_keys(connection, case_id, connector, {"DEMO_KEY": DEMO_KEY})
    assert connector.runs == ["example.com"]


def test_opt_in_needs_a_required_key() -> None:
    with pytest.raises(ValueError):
        dataclasses.replace(_meta("demo"), opt_in=True)


def _username_meta(name: str) -> ConnectorMeta:
    return dataclasses.replace(
        _meta(name),
        accepts=frozenset({EntityType.USERNAME}),
        produces=frozenset({EntityType.USERNAME}),
    )


@dataclass
class Prover:
    """A profile source that proves the owner also uses another name."""

    meta: ConnectorMeta = field(default_factory=lambda: _username_meta("keybase"))
    runs: list[str] = field(default_factory=list)

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        self.runs.append(entity.normalized)
        if entity.normalized != "sample_user":
            yield Result(Outcome.NOT_FOUND)
            return
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=ref(entity),
                    kind="proven_identity",
                    data={},
                    evidence_url="https://keybase.example/sample_user",
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.CONFIRMED,
                    confidence_reason="Invented proof.",
                    links=(
                        Link("proven_username", EntityRef.of(EntityType.USERNAME, "other_name")),
                    ),
                ),
            ),
        )


def scan_username(
    connection: sqlite3.Connection, case_id: int, prover: Prover, *, deep: bool
) -> service.ScanResult:
    return asyncio.run(
        service.scan(
            connection,
            case_id=case_id,
            kind=EntityType.USERNAME,
            value="sample_user",
            resolver=source_resolver(),
            lookup=scan_lookup(),
            clock=FakeClock(),
            connectors={"keybase": prover},
            limits=ScanLimits(),
            sources=SourcePlan.of(deep=deep),
        )
    )


def test_deep_scan_follows_a_proven_username_on_the_profile_apis(
    connection: sqlite3.Connection, case_id: int
) -> None:
    prover = Prover()
    scan_username(connection, case_id, prover, deep=True)
    assert prover.runs == ["sample_user", "other_name"]


def test_standard_scan_records_a_proven_username_without_scanning_it(
    connection: sqlite3.Connection, case_id: int
) -> None:
    prover = Prover()
    scan_username(connection, case_id, prover, deep=False)
    assert prover.runs == ["sample_user"]
    assert "username:other_name" in entity_values(connection, case_id)
