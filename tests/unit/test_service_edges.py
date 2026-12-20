"""Edge cases of the service layer: input limits, lost races, and runs that crash."""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Awaitable, Callable, Iterator
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest
from fakes import FakeClock
from scanning import scan_lookup, source_resolver

from nos_eye import service
from nos_eye.connectors.base import ConnectorMeta
from nos_eye.dorks.providers.base import SearchHit, SearchProvider
from nos_eye.dorks.schema import Dork
from nos_eye.engine import ScanLimits
from nos_eye.models import Case, EntityType, Run
from nos_eye.net import redact
from nos_eye.net.gateway import SourceHttp
from nos_eye.net.limiter import Rate
from nos_eye.store import db

GONE = 4_000_000  # Above the largest process ID Linux hands out by default.


@pytest.fixture
def connection(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = db.open_database(tmp_path / "service.db")
    yield connection
    connection.close()


@pytest.fixture
def case(connection: sqlite3.Connection) -> Case:
    return service.create_case(
        connection, name="Own domain", purpose="self-audit", now=FakeClock().now()
    )


def only_run(connection: sqlite3.Connection, case_id: int) -> Run:
    [run] = db.list_case_runs(connection, case_id)
    return run


# --- Cases ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "label"),
    [("name", "case name"), ("purpose", "purpose"), ("authorization_note", "authorization note")],
)
def test_text_longer_than_the_limit_is_refused(
    connection: sqlite3.Connection, field: str, label: str
) -> None:
    texts = {"name": "Own domain", "purpose": "self-audit", "authorization_note": "My own site."}
    texts[field] = "x" * (service.MAX_TEXT_LENGTH + 1)
    with pytest.raises(service.InputError, match=f"{label} must be at most 500 characters"):
        service.create_case(connection, now=FakeClock().now(), **texts)
    assert service.list_cases(connection) == []


def test_text_of_exactly_the_limit_is_accepted(connection: sqlite3.Connection) -> None:
    name = "x" * service.MAX_TEXT_LENGTH
    created = service.create_case(
        connection, name=name, purpose="self-audit", now=FakeClock().now()
    )
    assert created.name == name


def test_extending_a_case_deleted_in_the_meantime_reports_it_as_missing(
    connection: sqlite3.Connection, case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_set_expiry = db.set_case_expiry

    def deleted_just_before(
        connection: sqlite3.Connection, case_id: int, expires_at: datetime
    ) -> Case | None:
        # Another process deletes the case after it was looked up.
        db.delete_case(connection, case_id)
        return real_set_expiry(connection, case_id, expires_at)

    monkeypatch.setattr(db, "set_case_expiry", deleted_just_before)
    with pytest.raises(service.CaseNotFoundError, match=f"Case {case.id} does not exist"):
        service.extend_case(connection, case.id, timedelta(days=30), FakeClock().now())


def test_deleting_a_case_that_does_not_exist_reports_it_as_missing(
    connection: sqlite3.Connection, case: Case
) -> None:
    with pytest.raises(service.CaseNotFoundError) as caught:
        service.delete_case(connection, case.id + 1)
    assert caught.value.case_id == case.id + 1
    assert str(caught.value) == f"Case {case.id + 1} does not exist."
    # The case that does exist is kept, and can then be deleted.
    assert [kept.id for kept in service.list_cases(connection)] == [case.id]
    service.delete_case(connection, case.id)
    assert service.list_cases(connection) == []


# --- A scan that crashes ----------------------------------------------------------------


def crashing_scan(
    connection: sqlite3.Connection,
    case_id: int,
    monkeypatch: pytest.MonkeyPatch,
    error: BaseException,
) -> None:
    """Run a scan whose engine stops with `error`, as a failing disk or a bug would."""

    async def crash(self: object, root: object) -> None:
        raise error

    monkeypatch.setattr(service.Engine, "run", crash)
    asyncio.run(
        service.scan(
            connection,
            case_id=case_id,
            kind=EntityType.DOMAIN,
            value="example.com",
            resolver=source_resolver(),
            lookup=scan_lookup(),
            clock=FakeClock(),
            connectors={},
            limits=ScanLimits(),
        )
    )


def test_a_scan_that_crashes_is_stored_as_failed_with_the_reason(
    connection: sqlite3.Connection, case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(sqlite3.OperationalError, match="disk is full"):
        crashing_scan(
            connection, case.id, monkeypatch, sqlite3.OperationalError("database or disk is full")
        )
    run = only_run(connection, case.id)
    assert run.status == service.RunStatus.FAILED
    assert run.finished_at is not None
    assert run.summary == {
        "requests_used": 0,
        "request_limit_reached": False,
        "error": "OperationalError: database or disk is full",
    }


def test_a_crash_without_a_message_is_stored_by_its_type(
    connection: sqlite3.Connection, case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(RuntimeError):
        crashing_scan(connection, case.id, monkeypatch, RuntimeError())
    assert only_run(connection, case.id).summary["error"] == "RuntimeError"


def test_the_stored_reason_of_a_crash_has_no_api_key_and_is_cut_short(
    connection: sqlite3.Connection, case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    secrets = redact.SecretRegistry()
    secrets.add("test-key-12345")
    monkeypatch.setattr(redact, "SECRETS", secrets)
    message = "GET https://api.example.com/v1?key=test-key-12345 failed. " + "x" * 1000
    with pytest.raises(RuntimeError):
        crashing_scan(connection, case.id, monkeypatch, RuntimeError(message))
    reason = only_run(connection, case.id).summary["error"]
    assert isinstance(reason, str)
    assert reason.startswith("RuntimeError: GET https://api.example.com/v1?key=[REDACTED] failed.")
    assert len(reason) == 500
    stored = connection.execute("SELECT summary_json FROM runs").fetchone()[0]
    assert "test-key-12345" not in stored


# --- Abandoned runs ---------------------------------------------------------------------


def test_a_run_its_own_process_finished_in_the_meantime_is_not_overwritten(
    connection: sqlite3.Connection, case: Case
) -> None:
    clock = FakeClock()
    with db.transaction(connection):
        run = db.insert_run(
            connection,
            case.id,
            started_at=clock.now(),
            options={"kind": "domain", "target": "example.com"},
            summary={"pid": GONE},
        )

    def finishes_while_being_checked(pid: int) -> bool:
        # The scan ends on its own between the listing of running runs and the check.
        with db.transaction(connection):
            db.finish_run(
                connection,
                run.id,
                finished_at=clock.now(),
                status=service.RunStatus.COMPLETED,
                summary={"requests_used": 3},
            )
        return False

    closed = service.close_abandoned_runs(
        connection, clock.now(), alive=finishes_while_being_checked
    )
    assert closed == 0
    kept = db.get_run(connection, run.id)
    assert kept is not None
    assert kept.status == service.RunStatus.COMPLETED
    assert kept.summary == {"requests_used": 3}


# --- Dorks through a search API ---------------------------------------------------------

DORK = Dork(
    id="pages",
    title="Pages of the site",
    category="mentions",
    requires=("domain",),
    query="site:{domain}",
    why="Shows what a search engine lists for the domain.",
)


class StubProvider(SearchProvider):
    """A search API whose answer is whatever the test passes in. It sends nothing."""

    meta = ConnectorMeta(
        name="stub-search",
        accepts=frozenset(),
        produces=frozenset(),
        hosts=frozenset({"search.example"}),
        rate=Rate(1, per_seconds=1),
        api_key_env="STUB_SEARCH_KEY",
        key_required=True,
        storage="transient",
        commercial_use="unverified",
        terms_url=None,
        terms_checked_on=date(2026, 12, 20),
    )
    operators = frozenset({"site:"})
    results_storable = False
    storage_note = "Results of the stub are shown once and not saved."

    def __init__(self, answer: Callable[[str], Awaitable[list[SearchHit]]]) -> None:
        self.answer = answer

    async def search(self, query: str, http: SourceHttp) -> list[SearchHit]:
        return await self.answer(query)


async def run_dorks(connection: sqlite3.Connection, case_id: int, provider: StubProvider) -> None:
    await service.run_dorks_api(
        connection,
        case_id=case_id,
        target_kind="domain",
        values={"domain": "example.com"},
        dorks=[DORK],
        provider=provider,
        api_key="test-search-key",
        resolver=source_resolver(),
        clock=FakeClock(),
        max_requests=10,
    )


def test_a_search_provider_that_crashes_leaves_the_dork_run_failed(
    connection: sqlite3.Connection, case: Case
) -> None:
    async def crash(query: str) -> list[SearchHit]:
        raise RuntimeError(f"no answer for {query}")

    with pytest.raises(RuntimeError, match=r"no answer for site:example\.com"):
        asyncio.run(run_dorks(connection, case.id, StubProvider(crash)))
    run = only_run(connection, case.id)
    assert run.status == service.RunStatus.FAILED
    assert run.finished_at is not None
    assert run.summary["error"] == "RuntimeError: no answer for site:example.com"
    assert db.list_run_findings(connection, run.id) == []


def test_a_cancelled_dork_run_is_stored_as_interrupted(
    connection: sqlite3.Connection, case: Case
) -> None:
    async def main() -> None:
        started = asyncio.Event()

        async def hang(query: str) -> list[SearchHit]:
            started.set()
            await asyncio.Event().wait()
            return []

        task = asyncio.create_task(run_dorks(connection, case.id, StubProvider(hang)))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    run = only_run(connection, case.id)
    assert run.status == service.RunStatus.INTERRUPTED
    assert run.finished_at is not None
    assert run.summary == {"requests_used": 0, "request_limit_reached": False}
