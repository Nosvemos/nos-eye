"""Tests for the SQLite store and its migrations."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.store import db

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)

EXPECTED_TABLES = {
    "cases",
    "source_messages",
    "case_scope",
    "entities",
    "findings",
    "relations",
    "runs",
    "source_calls",
}


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = db.open_database(tmp_path / "test.db")
    yield connection
    connection.close()


def _user_tables(connection: sqlite3.Connection) -> set[str]:
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {row[0] for row in rows}


def _row_counts(connection: sqlite3.Connection) -> dict[str, int]:
    return {
        table: connection.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]
        for table in sorted(_user_tables(connection))
    }


def _new_case(connection: sqlite3.Connection, name: str = "Test case") -> int:
    return db.insert_case(
        connection,
        name=name,
        purpose="self-audit",
        authorization_note=None,
        created_at=NOW,
        expires_at=NOW + timedelta(days=90),
    ).id


def _populate(connection: sqlite3.Connection, case_id: int) -> None:
    """Write at least one row for the case into every table."""
    db.add_scope(connection, case_id, EntityType.DOMAIN, "example.com", authorized=True)
    domain = db.upsert_entity(connection, case_id, EntityType.DOMAIN, "example.com", NOW)
    host = db.upsert_entity(connection, case_id, EntityType.HOST, "www.example.com", NOW)
    run = db.insert_run(connection, case_id, started_at=NOW, options={"depth": 2})
    finding = db.insert_finding(
        connection,
        case_id=case_id,
        entity_id=host.id,
        run_id=run.id,
        source="dns",
        kind="a_record",
        data={"ip": "192.0.2.1"},
        evidence_url=None,
        fetched_at=NOW,
        confidence=Confidence.CONFIRMED,
        confidence_reason="Answer from the authoritative name server.",
    )
    db.insert_relation(
        connection,
        case_id=case_id,
        src_id=domain.id,
        dst_id=host.id,
        type="has_host",
        finding_id=finding.id,
    )
    db.insert_source_call(
        connection,
        run_id=run.id,
        source="dns",
        host="ns1.example.com",
        status=None,
        outcome=Outcome.FOUND,
        duration_ms=12,
        from_cache=False,
        at=NOW,
    )
    db.insert_source_message(
        connection,
        run_id=run.id,
        source="crtsh",
        entity="example.com",
        outcome=Outcome.BLOCKED,
        message="crt.sh answered 429.",
        at=NOW,
    )


# --- Migrations ---------------------------------------------------------------


def test_upgrades_a_version_1_database_and_keeps_its_data(tmp_path: Path) -> None:
    path = tmp_path / "v1.db"
    connection = db.connect(path)
    [first] = [m for m in db.load_migrations() if m.version == 1]
    connection.executescript(f"BEGIN;\n{first.sql}\nPRAGMA user_version = 1;\nCOMMIT;")
    case_id = _new_case(connection)

    assert db.migrate(connection) == db.latest_version()

    assert db.get_case(connection, case_id) is not None
    assert "source_messages" in _user_tables(connection)


def test_migrates_empty_database_to_latest_schema(tmp_path: Path) -> None:
    path = tmp_path / "empty.db"
    sqlite3.connect(path).close()  # an empty database file, schema version 0

    connection = db.connect(path)
    assert db.schema_version(connection) == 0
    assert _user_tables(connection) == set()

    version = db.migrate(connection)

    assert version == db.latest_version()
    assert db.schema_version(connection) == db.latest_version()
    assert _user_tables(connection) == EXPECTED_TABLES
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    connection.close()


def test_migrating_twice_changes_nothing(conn: sqlite3.Connection) -> None:
    schema_before = conn.execute("SELECT sql FROM sqlite_master ORDER BY name").fetchall()

    assert db.migrate(conn) == db.latest_version()

    assert conn.execute("SELECT sql FROM sqlite_master ORDER BY name").fetchall() == schema_before


def test_migrations_are_numbered_without_gaps() -> None:
    versions = [migration.version for migration in db.load_migrations()]
    assert versions == list(range(1, len(versions) + 1))


def test_database_newer_than_code_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "future.db"
    with sqlite3.connect(path) as raw:
        raw.execute(f"PRAGMA user_version = {db.latest_version() + 1}")
    connection = db.connect(path)

    with pytest.raises(db.SchemaError):
        db.migrate(connection)
    connection.close()


def test_foreign_keys_are_enforced(conn: sqlite3.Connection) -> None:
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


# --- Entities -----------------------------------------------------------------


def test_spellings_of_same_entity_become_one_record(conn: sqlite3.Connection) -> None:
    case_id = _new_case(conn)
    later = NOW + timedelta(hours=1)

    first = db.upsert_entity(conn, case_id, EntityType.DOMAIN, "Example.COM.", NOW)
    second = db.upsert_entity(conn, case_id, EntityType.DOMAIN, "example.com", later)
    third = db.upsert_entity(conn, case_id, EntityType.DOMAIN, "  EXAMPLE.com ", NOW)

    assert first.id == second.id == third.id
    rows = conn.execute("SELECT value, normalized, first_seen, last_seen FROM entities").fetchall()
    assert len(rows) == 1
    value, normalized, first_seen, last_seen = rows[0]
    assert value == "Example.COM."
    assert normalized == "example.com"
    assert first_seen == db.to_db_time(NOW)
    assert last_seen == db.to_db_time(later)


def test_same_value_in_two_cases_is_two_records(conn: sqlite3.Connection) -> None:
    first_case = _new_case(conn, "First")
    second_case = _new_case(conn, "Second")

    a = db.upsert_entity(conn, first_case, EntityType.DOMAIN, "example.com", NOW)
    b = db.upsert_entity(conn, second_case, EntityType.DOMAIN, "example.com", NOW)

    assert a.id != b.id


def test_same_value_with_different_type_is_two_records(conn: sqlite3.Connection) -> None:
    case_id = _new_case(conn)

    a = db.upsert_entity(conn, case_id, EntityType.DOMAIN, "example.com", NOW)
    b = db.upsert_entity(conn, case_id, EntityType.HOST, "example.com", NOW)

    assert a.id != b.id


def test_unique_constraint_holds_without_the_helper(conn: sqlite3.Connection) -> None:
    case_id = _new_case(conn)
    db.upsert_entity(conn, case_id, EntityType.DOMAIN, "example.com", NOW)

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO entities (case_id, type, value, normalized, first_seen, last_seen)"
            " VALUES (?, 'domain', 'x', 'example.com', ?, ?)",
            (case_id, db.to_db_time(NOW), db.to_db_time(NOW)),
        )


# --- Relations need evidence -------------------------------------------------


def test_relation_without_finding_cannot_be_stored(conn: sqlite3.Connection) -> None:
    case_id = _new_case(conn)
    a = db.upsert_entity(conn, case_id, EntityType.DOMAIN, "example.com", NOW)
    b = db.upsert_entity(conn, case_id, EntityType.HOST, "www.example.com", NOW)

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO relations (case_id, src_id, dst_id, type, finding_id)"
            " VALUES (?, ?, ?, 'has_host', NULL)",
            (case_id, a.id, b.id),
        )
    with pytest.raises(sqlite3.IntegrityError):
        db.insert_relation(
            conn, case_id=case_id, src_id=a.id, dst_id=b.id, type="has_host", finding_id=9999
        )


def test_rows_cannot_point_into_another_case(conn: sqlite3.Connection) -> None:
    case_a = _new_case(conn, "A")
    case_b = _new_case(conn, "B")
    entity_b = db.upsert_entity(conn, case_b, EntityType.DOMAIN, "example.com", NOW)

    with pytest.raises(sqlite3.IntegrityError):
        db.insert_finding(
            conn,
            case_id=case_a,
            entity_id=entity_b.id,
            run_id=None,
            source="dns",
            kind="a_record",
            data={},
            evidence_url=None,
            fetched_at=NOW,
            confidence=Confidence.WEAK,
            confidence_reason="Test.",
        )


def test_source_call_rejects_full_url(conn: sqlite3.Connection) -> None:
    case_id = _new_case(conn)
    run = db.insert_run(conn, case_id, started_at=NOW, options={})

    with pytest.raises(ValueError):
        db.insert_source_call(
            conn,
            run_id=run.id,
            source="crtsh",
            host="https://crt.sh/?q=example.com",
            status=200,
            outcome=Outcome.FOUND,
            duration_ms=5,
            from_cache=False,
            at=NOW,
        )


# --- Deleting a case ------------------------------------------------------------


def test_deleting_the_only_case_leaves_no_rows_in_any_table(conn: sqlite3.Connection) -> None:
    case_id = _new_case(conn)
    _populate(conn, case_id)
    assert all(count > 0 for count in _row_counts(conn).values()), _row_counts(conn)

    assert db.delete_case(conn, case_id) is True

    assert _row_counts(conn) == dict.fromkeys(sorted(_user_tables(conn)), 0)


def test_deleting_a_case_keeps_other_cases_intact(conn: sqlite3.Connection) -> None:
    keep = _new_case(conn, "Keep")
    _populate(conn, keep)
    counts_with_one_case = _row_counts(conn)
    drop = _new_case(conn, "Drop")
    _populate(conn, drop)

    db.delete_case(conn, drop)

    assert _row_counts(conn) == counts_with_one_case


def test_deleting_a_missing_case_returns_false(conn: sqlite3.Connection) -> None:
    assert db.delete_case(conn, 12345) is False


# --- Expiry ---------------------------------------------------------------------


def test_expired_cases_are_listed_and_purged(conn: sqlite3.Connection) -> None:
    old = db.insert_case(
        conn,
        name="Old",
        purpose="self-audit",
        authorization_note=None,
        created_at=NOW - timedelta(days=100),
        expires_at=NOW - timedelta(days=10),
    )
    fresh = _new_case(conn, "Fresh")
    _populate(conn, old.id)

    assert [case.id for case in db.expired_cases(conn, NOW)] == [old.id]
    assert [case.id for case in db.purge_expired(conn, NOW)] == [old.id]
    assert [case.id for case in db.list_cases(conn)] == [fresh]
    assert db.expired_cases(conn, NOW) == []


def test_findings_past_their_own_expiry_are_purged(conn: sqlite3.Connection) -> None:
    case_id = _new_case(conn, "Kept")
    entity = db.upsert_entity(conn, case_id, EntityType.DOMAIN, "example.com", NOW)
    other = db.upsert_entity(conn, case_id, EntityType.HOST, "www.example.com", NOW)

    def finding(kind: str, expires_at: datetime | None) -> int:
        return db.insert_finding(
            conn,
            case_id=case_id,
            entity_id=entity.id,
            run_id=None,
            source="demo",
            kind=kind,
            data={},
            evidence_url=None,
            fetched_at=NOW,
            confidence=Confidence.WEAK,
            confidence_reason="test",
            expires_at=expires_at,
        ).id

    lasting = finding("lasting", None)
    later = finding("later", NOW + timedelta(hours=1))
    gone = finding("gone", NOW - timedelta(seconds=1))
    db.insert_relation(
        conn, case_id=case_id, src_id=entity.id, dst_id=other.id, type="has_host", finding_id=gone
    )

    assert db.purge_expired_findings(conn, NOW) == 1
    assert {f.id for f in db.list_case_findings(conn, case_id)} == {lasting, later}
    assert db.list_case_relations(conn, case_id) == []
