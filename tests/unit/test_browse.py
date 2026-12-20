"""Read-only views over stored cases: one entity in detail, and search across cases."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from nos_eye import browse
from nos_eye.models import Confidence, Entity, EntityType
from nos_eye.store import db

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = db.open_database(tmp_path / "browse.db")
    yield connection
    connection.close()


def _case(connection: sqlite3.Connection, name: str) -> int:
    return db.insert_case(
        connection,
        name=name,
        purpose="self-audit",
        authorization_note=None,
        created_at=NOW,
        expires_at=NOW + timedelta(days=90),
    ).id


def _entity(connection: sqlite3.Connection, case_id: int, kind: EntityType, value: str) -> Entity:
    return db.upsert_entity(connection, case_id, kind, value, NOW)


def _finding(
    connection: sqlite3.Connection, case_id: int, entity: Entity, kind: str, data: dict[str, str]
) -> int:
    return db.insert_finding(
        connection,
        case_id=case_id,
        entity_id=entity.id,
        run_id=None,
        source="dns",
        kind=kind,
        data=data,  # type: ignore[arg-type]
        evidence_url=None,
        fetched_at=NOW,
        confidence=Confidence.CONFIRMED,
        confidence_reason="Read from DNS.",
    ).id


def test_entity_view_lists_findings_relations_and_pivots(conn: sqlite3.Connection) -> None:
    case = _case(conn, "Infra")
    domain = _entity(conn, case, EntityType.DOMAIN, "example.com")
    host = _entity(conn, case, EntityType.HOST, "mail.example.com")
    ip = _entity(conn, case, EntityType.IP, "192.0.2.1")
    mx = _finding(conn, case, domain, "mx", {"host": "mail.example.com"})
    a = _finding(conn, case, host, "a", {"address": "192.0.2.1"})
    db.insert_relation(
        conn, case_id=case, src_id=domain.id, dst_id=host.id, type="mx", finding_id=mx
    )
    db.insert_relation(
        conn, case_id=case, src_id=host.id, dst_id=ip.id, type="resolves_to", finding_id=a
    )

    view = browse.entity_view(conn, case, host.id)
    assert view is not None
    assert [f.kind for f in view.findings] == ["a"]
    assert view.sources == ["dns"]
    directions = {(link.direction, link.type, link.other.normalized) for link in view.links}
    assert directions == {("in", "mx", "example.com"), ("out", "resolves_to", "192.0.2.1")}
    assert any(p.url == "https://crt.sh/?q=mail.example.com" for p in view.pivots)


def test_entity_view_shows_a_finding_seen_by_two_scans_once(conn: sqlite3.Connection) -> None:
    case = _case(conn, "Infra")
    domain = _entity(conn, case, EntityType.DOMAIN, "example.com")
    host = _entity(conn, case, EntityType.HOST, "mail.example.com")
    old = _finding(conn, case, domain, "mx", {"host": "mail.example.com"})
    new = _finding(conn, case, domain, "mx", {"host": "mail.example.com"})
    other = _finding(conn, case, domain, "mx", {"host": "mx2.example.com"})
    for finding_id in (old, new):
        db.insert_relation(
            conn, case_id=case, src_id=domain.id, dst_id=host.id, type="mx", finding_id=finding_id
        )

    view = browse.entity_view(conn, case, domain.id)
    assert view is not None
    assert [f.id for f in view.findings] == [new, other]
    assert view.seen == {new: 2, other: 1}
    assert set(view.first_fetched) == {new, other}
    assert [(link.type, link.finding_id) for link in view.links] == [("mx", new)]
    assert db.count_rows(conn)["findings"] == 2
    assert db.count_findings_by_case(conn) == {case: 2}
    assert db.count_findings_by_entity(conn, case) == {domain.id: 2}


def test_entity_view_is_limited_to_its_case(conn: sqlite3.Connection) -> None:
    first = _case(conn, "One")
    second = _case(conn, "Two")
    entity = _entity(conn, first, EntityType.DOMAIN, "example.com")
    assert browse.entity_view(conn, second, entity.id) is None
    assert browse.entity_view(conn, first, entity.id + 100) is None


def test_search_matches_values_and_finding_data_in_every_case(conn: sqlite3.Connection) -> None:
    first = _case(conn, "One")
    second = _case(conn, "Two")
    domain = _entity(conn, first, EntityType.DOMAIN, "Example.COM")
    other = _entity(conn, second, EntityType.DOMAIN, "example.org")
    _finding(conn, first, domain, "txt", {"text": "v=spf1 include:mail.example.net -all"})
    _finding(conn, second, other, "txt", {"text": "nothing here"})

    hits = browse.search(conn, "EXAMPLE")
    assert {e.normalized for e in hits.entities} == {"example.com", "example.org"}
    assert set(hits.cases) == {first, second}

    hits = browse.search(conn, "include:mail")
    assert [f.case_id for f in hits.findings] == [first]
    assert hits.finding_entities[hits.findings[0].entity_id].normalized == "example.com"

    scoped = browse.search(conn, "example", case_id=second)
    assert {e.normalized for e in scoped.entities} == {"example.org"}


def test_search_wildcards_are_plain_text(conn: sqlite3.Connection) -> None:
    case = _case(conn, "One")
    _entity(conn, case, EntityType.DOMAIN, "example.com")
    assert browse.search(conn, "%%").entities == []
    assert browse.search(conn, "__").entities == []
    assert browse.search(conn, "\\\\").entities == []


def test_search_stops_at_the_limit(conn: sqlite3.Connection) -> None:
    case = _case(conn, "Many")
    for number in range(5):
        _entity(conn, case, EntityType.HOST, f"h{number}.example.com")
    hits = browse.search(conn, "example", limit=3)
    assert len(hits.entities) == 3
    assert hits.truncated


def test_search_that_shows_every_match_is_not_cut_short(conn: sqlite3.Connection) -> None:
    case = _case(conn, "Few")
    for number in range(3):
        _entity(conn, case, EntityType.HOST, f"h{number}.example.com")
    hits = browse.search(conn, "example", limit=3)
    assert len(hits.entities) == 3
    assert not hits.truncated


@pytest.mark.parametrize("text", ["", " ", "a", "x" * 201])
def test_search_rejects_too_short_or_too_long_text(conn: sqlite3.Connection, text: str) -> None:
    with pytest.raises(browse.QueryError):
        browse.search(conn, text)


def test_counts_and_recent_runs(conn: sqlite3.Connection) -> None:
    case = _case(conn, "One")
    for _ in range(3):
        db.insert_run(conn, case, started_at=NOW, options={})
    assert db.count_rows(conn) == {"cases": 1, "runs": 3, "entities": 0, "findings": 0}
    assert [run.id for run in db.list_recent_runs(conn, 2)] == [3, 2]


def test_search_ignores_case_beyond_ascii(conn: sqlite3.Connection) -> None:
    # SQLite's own lower() only folds ASCII letters.
    case = _case(conn, "One")
    domain = _entity(conn, case, EntityType.DOMAIN, "example.com")
    _finding(conn, case, domain, "txt", {"text": "ÉCOLE ΑΒΓ"})
    assert len(browse.search(conn, "école").findings) == 1
    assert len(browse.search(conn, "αβγ").findings) == 1
