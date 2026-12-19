"""Read-only views over stored cases: one entity in detail, and search across cases.

Nothing here touches the network. The views only read what scans stored, so
they work offline and add no new data about anyone.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import datetime

from nos_eye.models import Case, Entity, Finding
from nos_eye.pivots import Pivot, pivot_links
from nos_eye.rescans import merge_rescans
from nos_eye.store import db

SEARCH_LIMIT = 200
MIN_QUERY = 2
MAX_QUERY = 200


class QueryError(ValueError):
    """The search text is too short or too long."""


@dataclass(frozen=True)
class Link:
    """A relation seen from one entity: which way it points, its type, and the other end."""

    direction: str  # "out" or "in"
    type: str
    other: Entity
    finding_id: int


@dataclass(frozen=True)
class EntityView:
    entity: Entity
    findings: list[Finding]
    links: list[Link]
    pivots: list[Pivot]
    sources: list[str] = field(default_factory=list)
    # By finding id: how many scans saw the finding, and when the first one did.
    seen: dict[int, int] = field(default_factory=dict)
    first_fetched: dict[int, datetime] = field(default_factory=dict)


def entity_view(connection: sqlite3.Connection, case_id: int, entity_id: int) -> EntityView | None:
    """An entity of a case with its findings, its relations, and pivot links."""
    entity = db.get_entity(connection, case_id, entity_id)
    if entity is None:
        return None
    # A rescan stores what it sees again; the page shows each finding once, as
    # the case report does.
    merged = merge_rescans(
        db.list_entity_findings(connection, entity.id),
        db.list_entity_relations(connection, entity.id),
    )
    findings, relations = merged.findings, merged.relations
    others = {
        e.id: e
        for e in db.get_entities(
            connection, {r.dst_id if r.src_id == entity.id else r.src_id for r in relations}
        )
    }
    links: list[Link] = []
    for relation in relations:
        outgoing = relation.src_id == entity.id
        other = others.get(relation.dst_id if outgoing else relation.src_id)
        if other is None or other.case_id != case_id:
            continue
        links.append(
            Link(
                direction="out" if outgoing else "in",
                type=relation.type,
                other=other,
                finding_id=relation.finding_id,
            )
        )
    links.sort(key=lambda link: (link.type, link.other.type.value, link.other.normalized))
    try:
        pivots = pivot_links(entity.type, entity.normalized)
    except ValueError:
        pivots = []
    return EntityView(
        entity=entity,
        findings=findings,
        links=links,
        pivots=pivots,
        sources=sorted({finding.source for finding in findings}),
        seen=dict(merged.seen),
        first_fetched=dict(merged.first_fetched),
    )


@dataclass(frozen=True)
class SearchHits:
    query: str
    entities: list[Entity]
    findings: list[Finding]
    finding_entities: dict[int, Entity]
    cases: dict[int, Case]
    limit: int
    # True when more entities or findings match than `limit` allows to show.
    truncated: bool


def clean_query(text: str) -> str:
    query = " ".join(text.split())
    if len(query) < MIN_QUERY:
        raise QueryError(f"Enter at least {MIN_QUERY} characters to search.")
    if len(query) > MAX_QUERY:
        raise QueryError(f"Search text can be at most {MAX_QUERY} characters.")
    return query


def search(
    connection: sqlite3.Connection,
    text: str,
    *,
    case_id: int | None = None,
    limit: int = SEARCH_LIMIT,
) -> SearchHits:
    """Entities and findings, in every case or one, whose stored text contains `text`."""
    query = clean_query(text)
    # One row more than is shown tells a full page apart from a cut one.
    entities = db.search_entities(connection, query, case_id=case_id, limit=limit + 1)
    findings = db.search_findings(connection, query, case_id=case_id, limit=limit + 1)
    truncated = len(entities) > limit or len(findings) > limit
    entities = entities[:limit]
    findings = findings[:limit]
    finding_entities = {
        e.id: e for e in db.get_entities(connection, {f.entity_id for f in findings})
    }
    case_ids = {e.case_id for e in entities} | {f.case_id for f in findings}
    cases = {case.id: case for case in db.list_cases(connection) if case.id in case_ids}
    return SearchHits(
        query=query,
        entities=entities,
        findings=findings,
        finding_entities=finding_entities,
        cases=cases,
        limit=limit,
        truncated=truncated,
    )
