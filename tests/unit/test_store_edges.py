"""Edge cases of the SQLite store: bad times, failed migrations, rollbacks, and lookups."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from nos_eye.models import EntityType
from nos_eye.store import db

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = db.open_database(tmp_path / "test.db")
    yield connection
    connection.close()


def _new_case(connection: sqlite3.Connection, name: str = "Test case") -> int:
    return db.insert_case(
        connection,
        name=name,
        purpose="self-audit",
        authorization_note=None,
        created_at=NOW,
        expires_at=NOW + timedelta(days=90),
    ).id


def _tables(connection: sqlite3.Connection) -> set[str]:
    rows = connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return {row[0] for row in rows}


def _is_closed(connection: sqlite3.Connection) -> bool:
    try:
        connection.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


# --- Time ---------------------------------------------------------------------------


def test_a_time_without_a_zone_is_refused_and_nothing_is_stored(conn: sqlite3.Connection) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        db.insert_case(
            conn,
            name="Test case",
            purpose="self-audit",
            authorization_note=None,
            created_at=datetime(2026, 12, 20, 12, 0),
            expires_at=NOW + timedelta(days=90),
        )
    assert db.list_cases(conn) == []


# --- Connection and migrations ----------------------------------------------------------


def test_a_sqlite_build_that_cannot_enforce_foreign_keys_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class WithoutForeignKeys(sqlite3.Connection):
        """Answers like a SQLite library compiled without foreign key support."""

        def execute(self, sql: str, *args: Any) -> sqlite3.Cursor:
            if sql == "PRAGMA foreign_keys":
                return super().execute("SELECT 0")
            return super().execute(sql, *args)

    opened: list[sqlite3.Connection] = []
    real_connect = sqlite3.connect

    def connect(path: Any, **options: Any) -> sqlite3.Connection:
        connection = real_connect(path, factory=WithoutForeignKeys, **options)
        opened.append(connection)
        return connection

    monkeypatch.setattr(sqlite3, "connect", connect)
    with pytest.raises(db.SchemaError, match="foreign keys"):
        db.connect(tmp_path / "test.db")
    # The connection is not left open behind the error.
    assert len(opened) == 1 and _is_closed(opened[0])


def test_an_in_memory_database_is_migrated_and_leaves_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    connection = db.open_database(db.MEMORY)
    try:
        assert db.schema_version(connection) == db.latest_version()
        case_id = _new_case(connection)
        assert [case.id for case in db.list_cases(connection)] == [case_id]
    finally:
        connection.close()
    assert list(tmp_path.iterdir()) == []


def test_a_failed_migration_is_rolled_back_as_a_whole(
    conn: sqlite3.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    shipped = db.load_migrations()
    broken = db.Migration(
        version=shipped[-1].version + 1,
        name="broken",
        sql="CREATE TABLE half_done (id INTEGER PRIMARY KEY);\n"
        "INSERT INTO no_such_table VALUES (1);",
    )
    monkeypatch.setattr(db, "load_migrations", lambda: [*shipped, broken])
    case_id = _new_case(conn)

    with pytest.raises(sqlite3.Error, match="no_such_table"):
        db.migrate(conn)

    # Neither the first statement of the migration nor its version number stays.
    assert not conn.in_transaction
    assert "half_done" not in _tables(conn)
    assert db.schema_version(conn) == shipped[-1].version
    # The database is still usable, with its data.
    assert db.get_case(conn, case_id) is not None
    assert _new_case(conn, "Second case") != case_id


def test_opening_a_database_from_a_newer_version_fails_and_closes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "future.db"
    with sqlite3.connect(path) as raw:
        raw.execute(f"PRAGMA user_version = {db.latest_version() + 1}")
    raw.close()
    opened: list[sqlite3.Connection] = []
    real_connect = db.connect

    def connect(target: str | Path) -> sqlite3.Connection:
        connection = real_connect(target)
        opened.append(connection)
        return connection

    monkeypatch.setattr(db, "connect", connect)
    with pytest.raises(db.SchemaError, match="newer than this nos-eye supports"):
        db.open_database(path)
    assert len(opened) == 1 and _is_closed(opened[0])


# --- Transactions -----------------------------------------------------------------------


def test_a_failed_transaction_leaves_nothing_behind(conn: sqlite3.Connection) -> None:
    with pytest.raises(RuntimeError, match="stop here"), db.transaction(conn):
        _new_case(conn, "Never stored")
        raise RuntimeError("stop here")
    assert db.list_cases(conn) == []
    # The connection is ready for the next transaction.
    assert not conn.in_transaction
    with db.transaction(conn):
        _new_case(conn, "Stored")
    assert [case.name for case in db.list_cases(conn)] == ["Stored"]


# --- Rows -------------------------------------------------------------------------------


def test_finishing_a_run_that_does_not_exist_is_an_error(conn: sqlite3.Connection) -> None:
    case_id = _new_case(conn)
    run = db.insert_run(conn, case_id, started_at=NOW, options={"kind": "domain"})
    with pytest.raises(sqlite3.DatabaseError, match="expected one row, got 0"):
        db.finish_run(conn, run.id + 1, finished_at=NOW, status="completed")
    # The run that does exist is not touched.
    kept = db.get_run(conn, run.id)
    assert kept is not None
    assert kept.status == run.status and kept.finished_at is None


def test_an_entity_is_found_by_its_normalized_value_within_one_case(
    conn: sqlite3.Connection,
) -> None:
    first = _new_case(conn, "First")
    second = _new_case(conn, "Second")
    stored = db.upsert_entity(conn, first, EntityType.DOMAIN, "Example.COM", NOW)

    found = db.find_entity(conn, first, EntityType.DOMAIN, "example.com")
    assert found is not None
    assert (found.id, found.type, found.normalized) == (stored.id, EntityType.DOMAIN, "example.com")
    # Another case, another type, or another value is a different entity.
    assert db.find_entity(conn, second, EntityType.DOMAIN, "example.com") is None
    assert db.find_entity(conn, first, EntityType.HOST, "example.com") is None
    assert db.find_entity(conn, first, EntityType.DOMAIN, "example.org") is None
