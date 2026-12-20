"""SQLite connection, migrations, and row access.

Connectors never call this module. The engine and the service layer do.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

from pydantic import JsonValue

from nos_eye.models import (
    Case,
    Confidence,
    Entity,
    EntityType,
    Finding,
    Outcome,
    Relation,
    Run,
    ScopeEntry,
    SourceCall,
    SourceMessage,
)
from nos_eye.normalize import normalize, normalize_domain, normalize_ip

MEMORY = ":memory:"
_MIGRATION_NAME = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")


class SchemaError(RuntimeError):
    """Raised when the database schema cannot be used by this version."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str


# --- Time ---------------------------------------------------------------------------


def to_db_time(moment: datetime) -> str:
    """Store times as ISO 8601 UTC text with second precision.

    One fixed format keeps text comparison in SQL equal to time comparison.
    """
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("times must be timezone-aware")
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def from_db_time(text: str) -> datetime:
    return datetime.fromisoformat(text)


def _optional_time(text: str | None) -> datetime | None:
    return None if text is None else from_db_time(text)


# --- Connection and migrations ---------------------------------------------------------


def _fold(text: str | None) -> str | None:
    return None if text is None else str(text).casefold()


def connect(path: str | Path) -> sqlite3.Connection:
    """Open a connection with foreign keys on. Does not migrate."""
    connection = sqlite3.connect(path, isolation_level=None)
    connection.row_factory = sqlite3.Row
    # SQLite's lower() folds ASCII letters only; search uses Python's rules instead.
    connection.create_function("fold", 1, _fold, deterministic=True)
    connection.execute("PRAGMA foreign_keys = ON")
    if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
        connection.close()
        raise SchemaError("this SQLite build cannot enforce foreign keys")
    # The web UI and the CLI may write to one file at the same time: wait for the
    # other writer instead of failing at once, and let readers work during a scan.
    connection.execute("PRAGMA busy_timeout = 5000")
    if str(path) != ":memory:":
        connection.execute("PRAGMA journal_mode = WAL")
    return connection


def load_migrations() -> list[Migration]:
    migrations: list[Migration] = []
    for entry in resources.files("nos_eye.store.migrations").iterdir():
        match = _MIGRATION_NAME.match(entry.name)
        if match is None:
            continue
        migrations.append(
            Migration(int(match.group(1)), match.group(2), entry.read_text(encoding="utf-8"))
        )
    migrations.sort(key=lambda migration: migration.version)
    return migrations


def latest_version() -> int:
    migrations = load_migrations()
    return migrations[-1].version if migrations else 0


def schema_version(connection: sqlite3.Connection) -> int:
    version: int = connection.execute("PRAGMA user_version").fetchone()[0]
    return version


def migrate(connection: sqlite3.Connection) -> int:
    """Apply every migration newer than the database. Returns the new version."""
    migrations = load_migrations()
    latest = migrations[-1].version if migrations else 0
    current = schema_version(connection)
    if current > latest:
        raise SchemaError(
            f"database schema version {current} is newer than this nos-eye supports ({latest})"
        )
    for migration in migrations:
        if migration.version <= current:
            continue
        script = (
            "BEGIN IMMEDIATE;\n"
            f"{migration.sql}\n"
            f"PRAGMA user_version = {migration.version};\n"
            "COMMIT;\n"
        )
        try:
            connection.executescript(script)
        except sqlite3.Error:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
    return schema_version(connection)


def open_database(path: str | Path) -> sqlite3.Connection:
    """Create the file if needed, connect, and migrate to the latest schema."""
    if str(path) != MEMORY:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    connection = connect(path)
    try:
        migrate(connection)
    except BaseException:
        connection.close()
        raise
    return connection


@contextmanager
def transaction(connection: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield connection
    except BaseException:
        connection.execute("ROLLBACK")
        raise
    connection.execute("COMMIT")


# --- Row conversion -------------------------------------------------------------------


def _json(data: Mapping[str, JsonValue]) -> str:
    return json.dumps(data, sort_keys=True, ensure_ascii=False)


def _case(row: sqlite3.Row) -> Case:
    return Case(
        id=row["id"],
        name=row["name"],
        purpose=row["purpose"],
        authorization_note=row["authorization_note"],
        created_at=from_db_time(row["created_at"]),
        expires_at=from_db_time(row["expires_at"]),
    )


def _scope(row: sqlite3.Row) -> ScopeEntry:
    return ScopeEntry(
        case_id=row["case_id"],
        kind=EntityType(row["kind"]),
        value=row["value"],
        authorized=bool(row["authorized"]),
    )


def _entity(row: sqlite3.Row) -> Entity:
    return Entity(
        id=row["id"],
        case_id=row["case_id"],
        type=EntityType(row["type"]),
        value=row["value"],
        normalized=row["normalized"],
        first_seen=from_db_time(row["first_seen"]),
        last_seen=from_db_time(row["last_seen"]),
    )


def _run(row: sqlite3.Row) -> Run:
    return Run(
        id=row["id"],
        case_id=row["case_id"],
        started_at=from_db_time(row["started_at"]),
        finished_at=_optional_time(row["finished_at"]),
        options=json.loads(row["options_json"]),
        status=row["status"],
        summary=json.loads(row["summary_json"]),
    )


def _finding(row: sqlite3.Row) -> Finding:
    return Finding(
        id=row["id"],
        case_id=row["case_id"],
        entity_id=row["entity_id"],
        run_id=row["run_id"],
        source=row["source"],
        kind=row["kind"],
        data=json.loads(row["data_json"]),
        evidence_url=row["evidence_url"],
        fetched_at=from_db_time(row["fetched_at"]),
        confidence=Confidence(row["confidence"]),
        confidence_reason=row["confidence_reason"],
        expires_at=_optional_time(row["expires_at"]),
    )


def _relation(row: sqlite3.Row) -> Relation:
    return Relation(
        id=row["id"],
        case_id=row["case_id"],
        src_id=row["src_id"],
        dst_id=row["dst_id"],
        type=row["type"],
        finding_id=row["finding_id"],
    )


def _source_call(row: sqlite3.Row) -> SourceCall:
    return SourceCall(
        id=row["id"],
        run_id=row["run_id"],
        source=row["source"],
        host=row["host"],
        status=row["status"],
        outcome=Outcome(row["outcome"]),
        duration_ms=row["duration_ms"],
        from_cache=bool(row["from_cache"]),
        at=from_db_time(row["at"]),
    )


def _source_message(row: sqlite3.Row) -> SourceMessage:
    return SourceMessage(
        id=row["id"],
        run_id=row["run_id"],
        source=row["source"],
        entity=row["entity"],
        outcome=Outcome(row["outcome"]),
        message=row["message"],
        at=from_db_time(row["at"]),
    )


def _one(connection: sqlite3.Connection, sql: str, params: tuple[Any, ...]) -> sqlite3.Row:
    # fetchall() runs the statement to completion, so a RETURNING statement
    # does not keep its write lock while the cursor is alive.
    rows: list[sqlite3.Row] = connection.execute(sql, params).fetchall()
    if len(rows) != 1:
        raise sqlite3.DatabaseError(f"expected one row, got {len(rows)}")
    return rows[0]


# --- Cases ------------------------------------------------------------------------------


def insert_case(
    connection: sqlite3.Connection,
    *,
    name: str,
    purpose: str,
    authorization_note: str | None,
    created_at: datetime,
    expires_at: datetime,
) -> Case:
    row = _one(
        connection,
        "INSERT INTO cases (name, purpose, authorization_note, created_at, expires_at)"
        " VALUES (?, ?, ?, ?, ?) RETURNING *",
        (name, purpose, authorization_note, to_db_time(created_at), to_db_time(expires_at)),
    )
    return _case(row)


def get_case(connection: sqlite3.Connection, case_id: int) -> Case | None:
    row = connection.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    return None if row is None else _case(row)


def set_case_expiry(
    connection: sqlite3.Connection, case_id: int, expires_at: datetime
) -> Case | None:
    row = connection.execute(
        "UPDATE cases SET expires_at = ? WHERE id = ? RETURNING *",
        (to_db_time(expires_at), case_id),
    ).fetchone()
    return None if row is None else _case(row)


def list_cases(connection: sqlite3.Connection) -> list[Case]:
    return [_case(row) for row in connection.execute("SELECT * FROM cases ORDER BY id")]


def delete_case(connection: sqlite3.Connection, case_id: int) -> bool:
    """Delete a case and, through the cascades, everything attached to it."""
    cursor = connection.execute("DELETE FROM cases WHERE id = ?", (case_id,))
    return cursor.rowcount > 0


def expired_cases(connection: sqlite3.Connection, now: datetime) -> list[Case]:
    rows = connection.execute(
        "SELECT * FROM cases WHERE expires_at <= ? ORDER BY id", (to_db_time(now),)
    )
    return [_case(row) for row in rows]


def purge_expired(connection: sqlite3.Connection, now: datetime) -> list[Case]:
    """Delete every expired case. Returns the cases that were deleted."""
    with transaction(connection):
        rows = connection.execute(
            "DELETE FROM cases WHERE expires_at <= ? RETURNING *", (to_db_time(now),)
        ).fetchall()
    return sorted((_case(row) for row in rows), key=lambda case: case.id)


def purge_expired_findings(connection: sqlite3.Connection, now: datetime) -> int:
    """Delete findings past their own expiry date, with the links that rest on them.

    A finding has an expiry date only when its source's terms limit how long
    it may be kept; most findings have none and live as long as their case.
    """
    with transaction(connection):
        cursor = connection.execute(
            "DELETE FROM findings WHERE expires_at IS NOT NULL AND expires_at <= ?",
            (to_db_time(now),),
        )
    return cursor.rowcount


# --- Scope ------------------------------------------------------------------------------


def add_scope(
    connection: sqlite3.Connection,
    case_id: int,
    kind: EntityType,
    value: str,
    *,
    authorized: bool,
) -> ScopeEntry:
    """Add a normalized value to the case scope, or update its authorization."""
    row = _one(
        connection,
        "INSERT INTO case_scope (case_id, kind, value, authorized) VALUES (?, ?, ?, ?)"
        " ON CONFLICT (case_id, kind, value) DO UPDATE SET authorized = excluded.authorized"
        " RETURNING *",
        (case_id, kind.value, normalize(kind, value), int(authorized)),
    )
    return _scope(row)


def list_scope(connection: sqlite3.Connection, case_id: int) -> list[ScopeEntry]:
    rows = connection.execute(
        "SELECT * FROM case_scope WHERE case_id = ? ORDER BY kind, value", (case_id,)
    )
    return [_scope(row) for row in rows]


# --- Entities, runs, findings, relations, source calls ---------------------------------


def upsert_entity(
    connection: sqlite3.Connection,
    case_id: int,
    entity_type: EntityType,
    value: str,
    seen_at: datetime,
) -> Entity:
    """Return the entity for this value, creating it on first sight.

    Spellings that normalize to the same value share one row. The first
    spelling is kept in ``value``; ``first_seen`` and ``last_seen`` widen.
    """
    seen = to_db_time(seen_at)
    row = _one(
        connection,
        "INSERT INTO entities (case_id, type, value, normalized, first_seen, last_seen)"
        " VALUES (?, ?, ?, ?, ?, ?)"
        " ON CONFLICT (case_id, type, normalized) DO UPDATE SET"
        " first_seen = min(first_seen, excluded.first_seen),"
        " last_seen = max(last_seen, excluded.last_seen)"
        " RETURNING *",
        (case_id, entity_type.value, value.strip(), normalize(entity_type, value), seen, seen),
    )
    return _entity(row)


def insert_run(
    connection: sqlite3.Connection,
    case_id: int,
    *,
    started_at: datetime,
    options: Mapping[str, JsonValue],
    status: str = "running",
    summary: Mapping[str, JsonValue] | None = None,
) -> Run:
    row = _one(
        connection,
        "INSERT INTO runs (case_id, started_at, options_json, status, summary_json)"
        " VALUES (?, ?, ?, ?, ?) RETURNING *",
        (case_id, to_db_time(started_at), _json(options), status, _json(summary or {})),
    )
    return _run(row)


def runs_with_status(connection: sqlite3.Connection, status: str) -> list[Run]:
    """Every run in that state, in any case, oldest first."""
    rows = connection.execute(
        "SELECT * FROM runs WHERE status = ? ORDER BY id", (status,)
    ).fetchall()
    return [_run(row) for row in rows]


def insert_finding(
    connection: sqlite3.Connection,
    *,
    case_id: int,
    entity_id: int,
    run_id: int | None,
    source: str,
    kind: str,
    data: Mapping[str, JsonValue],
    evidence_url: str | None,
    fetched_at: datetime,
    confidence: Confidence,
    confidence_reason: str,
    expires_at: datetime | None = None,
) -> Finding:
    row = _one(
        connection,
        "INSERT INTO findings (case_id, entity_id, run_id, source, kind, data_json,"
        " evidence_url, fetched_at, confidence, confidence_reason, expires_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *",
        (
            case_id,
            entity_id,
            run_id,
            source,
            kind,
            _json(data),
            evidence_url,
            to_db_time(fetched_at),
            confidence.value,
            confidence_reason,
            None if expires_at is None else to_db_time(expires_at),
        ),
    )
    return _finding(row)


def insert_relation(
    connection: sqlite3.Connection,
    *,
    case_id: int,
    src_id: int,
    dst_id: int,
    type: str,
    finding_id: int,
) -> Relation:
    """Store a relation. ``finding_id`` is the evidence and is required."""
    row = _one(
        connection,
        "INSERT INTO relations (case_id, src_id, dst_id, type, finding_id)"
        " VALUES (?, ?, ?, ?, ?) RETURNING *",
        (case_id, src_id, dst_id, type, finding_id),
    )
    return _relation(row)


def _normalize_host(host: str) -> str:
    try:
        return normalize_ip(host)
    except ValueError:
        return normalize_domain(host)


def insert_source_call(
    connection: sqlite3.Connection,
    *,
    run_id: int,
    source: str,
    host: str,
    status: int | None,
    outcome: Outcome,
    duration_ms: int,
    from_cache: bool,
    at: datetime,
) -> SourceCall:
    """Record one call to a source. Only the host is kept, never the URL."""
    row = _one(
        connection,
        "INSERT INTO source_calls (run_id, source, host, status, outcome, duration_ms,"
        " from_cache, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING *",
        (
            run_id,
            source,
            _normalize_host(host),
            status,
            outcome.value,
            duration_ms,
            int(from_cache),
            to_db_time(at),
        ),
    )
    return _source_call(row)


def insert_source_message(
    connection: sqlite3.Connection,
    *,
    run_id: int,
    source: str,
    entity: str,
    outcome: Outcome,
    message: str,
    at: datetime,
) -> SourceMessage:
    """Record why a source ended the way it did, for example a missing API key."""
    row = _one(
        connection,
        "INSERT INTO source_messages (run_id, source, entity, outcome, message, at)"
        " VALUES (?, ?, ?, ?, ?, ?) RETURNING *",
        (run_id, source, entity, outcome.value, message, to_db_time(at)),
    )
    return _source_message(row)


# --- Reading a run back -----------------------------------------------------------------


def finish_run(
    connection: sqlite3.Connection,
    run_id: int,
    *,
    finished_at: datetime,
    status: str,
    summary: Mapping[str, JsonValue] | None = None,
) -> Run:
    row = _one(
        connection,
        "UPDATE runs SET finished_at = ?, status = ?, summary_json = ? WHERE id = ? RETURNING *",
        (to_db_time(finished_at), status, _json(summary or {}), run_id),
    )
    return _run(row)


def get_run(connection: sqlite3.Connection, run_id: int) -> Run | None:
    row = connection.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    return None if row is None else _run(row)


def get_entities(connection: sqlite3.Connection, ids: Iterable[int]) -> list[Entity]:
    wanted = sorted(set(ids))
    entities: list[Entity] = []
    # SQLite limits the number of parameters, so ask in chunks.
    for start in range(0, len(wanted), 500):
        chunk = wanted[start : start + 500]
        marks = ", ".join("?" * len(chunk))
        rows = connection.execute(
            f"SELECT * FROM entities WHERE id IN ({marks}) ORDER BY id",
            tuple(chunk),
        )
        entities.extend(_entity(row) for row in rows)
    return entities


def list_run_findings(connection: sqlite3.Connection, run_id: int) -> list[Finding]:
    rows = connection.execute("SELECT * FROM findings WHERE run_id = ? ORDER BY id", (run_id,))
    return [_finding(row) for row in rows]


def list_run_relations(connection: sqlite3.Connection, run_id: int) -> list[Relation]:
    """Relations whose evidence was found in this run."""
    rows = connection.execute(
        "SELECT relations.* FROM relations JOIN findings ON findings.id = relations.finding_id"
        " WHERE findings.run_id = ? ORDER BY relations.id",
        (run_id,),
    )
    return [_relation(row) for row in rows]


def list_run_source_calls(connection: sqlite3.Connection, run_id: int) -> list[SourceCall]:
    rows = connection.execute("SELECT * FROM source_calls WHERE run_id = ? ORDER BY id", (run_id,))
    return [_source_call(row) for row in rows]


def list_run_source_messages(connection: sqlite3.Connection, run_id: int) -> list[SourceMessage]:
    rows = connection.execute(
        "SELECT * FROM source_messages WHERE run_id = ? ORDER BY id", (run_id,)
    )
    return [_source_message(row) for row in rows]


# --- Browsing: one entity, recent runs, search across cases -------------------------------


def get_entity(connection: sqlite3.Connection, case_id: int, entity_id: int) -> Entity | None:
    row = connection.execute(
        "SELECT * FROM entities WHERE id = ? AND case_id = ?", (entity_id, case_id)
    ).fetchone()
    return None if row is None else _entity(row)


def find_entity(
    connection: sqlite3.Connection, case_id: int, type_: EntityType, normalized: str
) -> Entity | None:
    row = connection.execute(
        "SELECT * FROM entities WHERE case_id = ? AND type = ? AND normalized = ?",
        (case_id, type_.value, normalized),
    ).fetchone()
    return None if row is None else _entity(row)


def list_entity_findings(connection: sqlite3.Connection, entity_id: int) -> list[Finding]:
    rows = connection.execute(
        "SELECT * FROM findings WHERE entity_id = ? ORDER BY id", (entity_id,)
    )
    return [_finding(row) for row in rows]


def list_entity_relations(connection: sqlite3.Connection, entity_id: int) -> list[Relation]:
    """Relations that start or end at the entity."""
    rows = connection.execute(
        "SELECT * FROM relations WHERE src_id = ? OR dst_id = ? ORDER BY id",
        (entity_id, entity_id),
    )
    return [_relation(row) for row in rows]


def list_recent_runs(connection: sqlite3.Connection, limit: int) -> list[Run]:
    rows = connection.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,))
    return [_run(row) for row in rows]


def last_run_per_case(connection: sqlite3.Connection) -> dict[int, Run]:
    """Each case's newest run, however long ago it was."""
    rows = connection.execute(
        "SELECT * FROM runs WHERE id IN (SELECT MAX(id) FROM runs GROUP BY case_id)"
    )
    return {int(row["case_id"]): _run(row) for row in rows}


# A rescan stores what it sees again. One finding is one (entity, source, kind,
# data), the rule `rescans.merge_rescans` applies to the rows themselves.
_DISTINCT_FINDINGS = "SELECT DISTINCT case_id, entity_id, source, kind, data_json FROM findings"


def count_rows(connection: sqlite3.Connection) -> dict[str, int]:
    """How many cases, runs, entities, and findings the database holds.

    A finding that several scans saw counts once.
    """
    counts = {
        table: int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        for table in ("cases", "runs", "entities")
    }
    counts["findings"] = int(
        connection.execute(f"SELECT COUNT(*) FROM ({_DISTINCT_FINDINGS})").fetchone()[0]
    )
    return counts


def count_findings_by_case(connection: sqlite3.Connection) -> dict[int, int]:
    """The findings of each case, a finding that several scans saw counted once."""
    rows = connection.execute(
        f"SELECT case_id, COUNT(*) FROM ({_DISTINCT_FINDINGS}) GROUP BY case_id"
    )
    return {int(case_id): int(count) for case_id, count in rows}


def count_findings_by_entity(connection: sqlite3.Connection, case_id: int) -> dict[int, int]:
    """The findings of each entity of a case, counted as `count_findings_by_case` does."""
    rows = connection.execute(
        f"SELECT entity_id, COUNT(*) FROM ({_DISTINCT_FINDINGS} WHERE case_id = ?)"
        " GROUP BY entity_id",
        (case_id,),
    )
    return {int(entity_id): int(count) for entity_id, count in rows}


def _like(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def search_entities(
    connection: sqlite3.Connection, text: str, *, case_id: int | None = None, limit: int
) -> list[Entity]:
    """Entities whose value contains the text, case-insensitively."""
    pattern = _like(text.casefold())
    sql = (
        "SELECT * FROM entities WHERE (fold(normalized) LIKE ? ESCAPE '\\'"
        " OR fold(value) LIKE ? ESCAPE '\\')"
    )
    params: list[object] = [pattern, pattern]
    if case_id is not None:
        sql += " AND case_id = ?"
        params.append(case_id)
    sql += " ORDER BY case_id, type, normalized LIMIT ?"
    params.append(limit)
    return [_entity(row) for row in connection.execute(sql, params)]


def search_findings(
    connection: sqlite3.Connection, text: str, *, case_id: int | None = None, limit: int
) -> list[Finding]:
    """Findings whose kind, data, or evidence link contains the text."""
    pattern = _like(text.casefold())
    sql = (
        "SELECT * FROM findings WHERE (fold(data_json) LIKE ? ESCAPE '\\'"
        " OR fold(coalesce(evidence_url, '')) LIKE ? ESCAPE '\\'"
        " OR fold(kind) LIKE ? ESCAPE '\\')"
    )
    params: list[object] = [pattern, pattern, pattern]
    if case_id is not None:
        sql += " AND case_id = ?"
        params.append(case_id)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    return [_finding(row) for row in connection.execute(sql, params)]


# --- Reading a whole case back ----------------------------------------------------------


def list_case_runs(connection: sqlite3.Connection, case_id: int) -> list[Run]:
    rows = connection.execute("SELECT * FROM runs WHERE case_id = ? ORDER BY id", (case_id,))
    return [_run(row) for row in rows]


def list_case_entities(connection: sqlite3.Connection, case_id: int) -> list[Entity]:
    rows = connection.execute("SELECT * FROM entities WHERE case_id = ? ORDER BY id", (case_id,))
    return [_entity(row) for row in rows]


def list_case_findings(connection: sqlite3.Connection, case_id: int) -> list[Finding]:
    rows = connection.execute("SELECT * FROM findings WHERE case_id = ? ORDER BY id", (case_id,))
    return [_finding(row) for row in rows]


def list_case_relations(connection: sqlite3.Connection, case_id: int) -> list[Relation]:
    rows = connection.execute("SELECT * FROM relations WHERE case_id = ? ORDER BY id", (case_id,))
    return [_relation(row) for row in rows]


def list_case_source_calls(connection: sqlite3.Connection, case_id: int) -> list[SourceCall]:
    rows = connection.execute(
        "SELECT source_calls.* FROM source_calls JOIN runs ON runs.id = source_calls.run_id"
        " WHERE runs.case_id = ? ORDER BY source_calls.id",
        (case_id,),
    )
    return [_source_call(row) for row in rows]


def list_case_source_messages(connection: sqlite3.Connection, case_id: int) -> list[SourceMessage]:
    rows = connection.execute(
        "SELECT source_messages.* FROM source_messages"
        " JOIN runs ON runs.id = source_messages.run_id"
        " WHERE runs.case_id = ? ORDER BY source_messages.id",
        (case_id,),
    )
    return [_source_message(row) for row in rows]
