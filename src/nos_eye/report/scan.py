"""The JSON report of one scan run.

Everything in it is read back from the database, so the report shows what was
stored, not what the engine believed it stored.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Mapping
from datetime import datetime

from pydantic import JsonValue

from nos_eye.connectors.base import Connector
from nos_eye.engine import worst_outcome
from nos_eye.models import Case, Finding
from nos_eye.service import ScanResult
from nos_eye.store import db

REPORT_VERSION = 1
# Account findings from dedicated connectors, with the site name the report shows.
API_ACCOUNT_SITES = {
    "github_account": "GitHub",
    "gitlab_account": "GitLab",
    "hackernews_account": "Hacker News",
}
ACCOUNT_KINDS = frozenset({"account", "profile", *API_ACCOUNT_SITES})
NOT_CHECKED = frozenset({"blocked", "error", "unknown", "skipped"})


_RANK = {"confirmed": 0, "likely": 1, "weak": 2}


def _one_per_url(findings: list[Finding]) -> list[Finding]:
    """Account findings, one per profile URL: the most confident, then the first."""
    best: dict[str, Finding] = {}
    order: list[Finding] = []
    for finding in findings:
        if finding.kind not in ACCOUNT_KINDS or not finding.evidence_url:
            order.append(finding)
            continue
        key = finding.evidence_url.rstrip("/").lower()
        current = best.get(key)
        if current is None:
            best[key] = finding
            order.append(finding)
        elif _RANK[finding.confidence.value] < _RANK[current.confidence.value]:
            order[order.index(current)] = finding
            best[key] = finding
    return order


def _time(moment: datetime | None) -> str | None:
    return None if moment is None else moment.isoformat()


def build_scan_report(
    connection: sqlite3.Connection,
    case: Case,
    result: ScanResult,
    connectors: Mapping[str, Connector],
) -> dict[str, JsonValue]:
    run = result.run
    findings = db.list_run_findings(connection, run.id)
    relations = db.list_run_relations(connection, run.id)
    calls = db.list_run_source_calls(connection, run.id)
    entity_ids = {finding.entity_id for finding in findings}
    entity_ids.update(relation.src_id for relation in relations)
    entity_ids.update(relation.dst_id for relation in relations)
    entities = db.get_entities(connection, entity_ids)
    names = {entity.id: f"{entity.type.value}:{entity.normalized}" for entity in entities}

    sources: list[JsonValue] = []
    for name in sorted({call.source for call in calls}):
        own = [call for call in calls if call.source == name]
        counts = Counter(call.outcome.value for call in own)
        status = worst_outcome(call.outcome for call in own)
        connector = connectors.get(name)
        meta = connector.meta if connector is not None else None
        sources.append(
            {
                "name": name,
                "status": None if status is None else status.value,
                "calls": len(own),
                "outcomes": dict(sorted(counts.items())),
                "findings": sum(1 for finding in findings if finding.source == name),
                "terms_url": None if meta is None else meta.terms_url,
                "commercial_use": None if meta is None else meta.commercial_use,
            }
        )

    reasons: dict[str, list[str]] = {}
    for message in result.stats.messages:
        reasons.setdefault(message.source, []).append(message.message)
    not_checked: list[JsonValue] = []
    for source in sources:
        assert isinstance(source, dict)
        source_status = source["status"]
        if source_status in NOT_CHECKED:
            name = str(source["name"])
            not_checked.append(
                {
                    "name": name,
                    "status": source_status,
                    "reasons": list[JsonValue](dict.fromkeys(reasons.get(name, []))),
                }
            )
    accounts: list[JsonValue] = [
        {
            "source": finding.source,
            "site": str(
                finding.data.get("site_name")
                or finding.data.get("site")
                or API_ACCOUNT_SITES.get(finding.kind, finding.source)
            ),
            "url": finding.evidence_url,
            "confidence": finding.confidence.value,
            "confidence_reason": finding.confidence_reason,
            "fetched_at": _time(finding.fetched_at),
        }
        for finding in _one_per_url(findings)
        if finding.kind in ACCOUNT_KINDS
    ]

    return {
        "version": REPORT_VERSION,
        "case": {"id": case.id, "name": case.name, "purpose": case.purpose},
        "run": {
            "id": run.id,
            "status": run.status,
            "started_at": _time(run.started_at),
            "finished_at": _time(run.finished_at),
        },
        "target": dict(run.options),
        "limits": {
            "depth": result.limits.depth,
            "max_entities": result.limits.max_entities,
            "max_requests": result.limits.max_requests,
            "requests_used": result.requests_used,
            "entities_seen": result.stats.entities_seen,
            "entities_dropped": result.stats.dropped_entities,
            "beyond_depth": result.stats.beyond_depth,
            "out_of_scope": result.stats.out_of_scope,
            "reached": list[JsonValue](result.limits_reached),
        },
        "sources": sources,
        "not_checked": not_checked,
        "accounts": accounts,
        "entities": [
            {
                "id": entity.id,
                "type": entity.type.value,
                "value": entity.normalized,
                "first_seen": _time(entity.first_seen),
            }
            for entity in entities
        ],
        "findings": [
            {
                "id": finding.id,
                "entity": names.get(finding.entity_id),
                "source": finding.source,
                "kind": finding.kind,
                "fetched_at": _time(finding.fetched_at),
                "confidence": finding.confidence.value,
                "confidence_reason": finding.confidence_reason,
                "evidence_url": finding.evidence_url,
                "data": dict(finding.data),
            }
            for finding in findings
        ],
        "relations": [
            {
                "from": names.get(relation.src_id),
                "to": names.get(relation.dst_id),
                "type": relation.type,
                "finding": relation.finding_id,
            }
            for relation in relations
        ],
        "messages": [
            {
                "source": message.source,
                "entity": message.entity,
                "outcome": message.outcome.value,
                "message": message.message,
            }
            for message in result.stats.messages
        ],
    }
