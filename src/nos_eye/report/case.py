"""The report of a whole case: every run, finding, relation, and inferred relation.

The report is a plain dictionary, read back from the database. The HTML, CSV,
and JSON writers all start from it, so they show the same data.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Mapping
from datetime import datetime

from pydantic import JsonValue

from nos_eye import __version__
from nos_eye.connectors.base import Connector
from nos_eye.correlate import RULES, CaseData, correlate, label
from nos_eye.models import Case, Outcome
from nos_eye.report.graph import build_graph
from nos_eye.rescans import merge_rescans
from nos_eye.store import db

CASE_REPORT_VERSION = 1
NOT_CHECKED = frozenset({Outcome.BLOCKED, Outcome.ERROR, Outcome.UNKNOWN, Outcome.SKIPPED})

CONFIDENCE_MEANING: dict[str, str] = {
    "confirmed": "The source states it directly, for example a DNS answer or an API record.",
    "likely": "Strong evidence that is still indirect, for example a valid certificate.",
    "weak": "May be outdated or a coincidence; check it before relying on it.",
}

METHOD_NOTES = (
    "nos-eye queried only the sources listed in this report, through official APIs, DNS, "
    "and public pages, within the limits each source sets. Each source's rate limit, "
    "storage rule, and terms are recorded in docs/sources.md of the nos-eye project.",
    "Every finding names its source, when it was fetched, and, where one exists, a link "
    "to the evidence. Inferred relations list the findings they rest on.",
    "A source that could not be checked (blocked, error, unknown, or skipped) is listed "
    "under 'Sources not checked'. Missing findings from such a source say nothing about "
    "the target.",
    "Addresses of CDNs and shared hosting, large DNS providers, and shared provider "
    "certificates are not treated as evidence of a relation. Rejected candidates are "
    "listed with the reason.",
    "nos-eye does not log in anywhere, does not use leaked data, and does not contact "
    "login, sign-up, or password-reset pages.",
)


def _time(moment: datetime | None) -> str | None:
    return None if moment is None else moment.isoformat()


def build_case_report(
    connection: sqlite3.Connection,
    case: Case,
    connectors: Mapping[str, Connector],
    now: datetime,
) -> dict[str, JsonValue]:
    runs = db.list_case_runs(connection, case.id)
    entities = db.list_case_entities(connection, case.id)
    stored = db.list_case_findings(connection, case.id)
    merged = merge_rescans(stored, db.list_case_relations(connection, case.id))
    findings, relations = merged.findings, merged.relations
    calls = db.list_case_source_calls(connection, case.id)
    messages = db.list_case_source_messages(connection, case.id)
    by_id = {entity.id: entity for entity in entities}
    names = {entity.id: label(entity) for entity in entities}

    inferred = correlate(CaseData(entities, findings, relations, now, calls))

    sources: list[JsonValue] = []
    not_checked: list[JsonValue] = []
    source_names = sorted({call.source for call in calls} | {m.source for m in messages})
    for name in source_names:
        own = [call for call in calls if call.source == name]
        counts = Counter(call.outcome.value for call in own)
        meta = connectors[name].meta if name in connectors else None
        sources.append(
            {
                "name": name,
                "calls": len(own),
                "outcomes": dict(sorted(counts.items())),
                "findings": sum(1 for finding in findings if finding.source == name),
                "terms_url": None if meta is None else meta.terms_url,
                "commercial_use": None if meta is None else meta.commercial_use,
            }
        )
        failed_calls = [call for call in own if call.outcome in NOT_CHECKED]
        failed_messages = [m for m in messages if m.source == name and m.outcome in NOT_CHECKED]
        if not failed_calls and not failed_messages:
            continue
        statuses = Counter(call.outcome.value for call in failed_calls)
        statuses.update(message.outcome.value for message in failed_messages if not own)
        reasons: dict[str, None] = {}
        for message in failed_messages:
            reasons.setdefault(f"{message.entity}: {message.message}", None)
        not_checked.append(
            {
                "name": name,
                "statuses": dict(sorted(statuses.items())),
                "failed_calls": len(failed_calls),
                "calls": len(own),
                "reasons": list[JsonValue](reasons),
            }
        )

    confidence = Counter(finding.confidence.value for finding in findings)
    types = Counter(entity.type.value for entity in entities)
    graph = build_graph(
        (
            (names[r.src_id], names[r.dst_id], r.type)
            for r in relations
            if r.src_id in names and r.dst_id in names
        ),
        ((c.rule, c.members, c.via) for c in inferred.correlations),
    )
    partial = any(run.status != "completed" for run in runs)

    return {
        "version": CASE_REPORT_VERSION,
        "generated_at": now.isoformat(),
        "tool": f"nos-eye {__version__}",
        "case": {
            "id": case.id,
            "name": case.name,
            "purpose": case.purpose,
            "authorization_note": case.authorization_note,
            "created_at": _time(case.created_at),
            "expires_at": _time(case.expires_at),
        },
        "summary": {
            "runs": len(runs),
            "entities": len(entities),
            "findings": len(findings),
            # Every stored copy, rescans included; "findings" counts each one once.
            "observations": len(stored),
            "relations": len(relations),
            "inferred_relations": len(inferred.correlations),
            "sources": len(sources),
            "sources_not_checked": len(not_checked),
            "incomplete_runs": partial,
            "findings_by_confidence": dict(sorted(confidence.items())),
            "entities_by_type": dict(sorted(types.items())),
        },
        "runs": [
            {
                "id": run.id,
                "status": run.status,
                "started_at": _time(run.started_at),
                "finished_at": _time(run.finished_at),
                "options": dict(run.options),
            }
            for run in runs
        ],
        "findings": [
            {
                "id": finding.id,
                "entity": names.get(finding.entity_id),
                "entity_type": by_id[finding.entity_id].type.value
                if finding.entity_id in by_id
                else None,
                "run": finding.run_id,
                "source": finding.source,
                "kind": finding.kind,
                "fetched_at": _time(finding.fetched_at),
                "first_fetched_at": _time(merged.first_fetched.get(finding.id)),
                "times_seen": merged.seen.get(finding.id, 1),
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
        "inferred": [
            {
                "rule": correlation.rule,
                "members": list[JsonValue](correlation.members),
                "via": correlation.via,
                "confidence": correlation.confidence.value,
                "reason": correlation.reason,
                "evidence": list[JsonValue](correlation.evidence),
            }
            for correlation in inferred.correlations
        ],
        "excluded": [
            {
                "rule": exclusion.rule,
                "value": exclusion.value,
                "members": list[JsonValue](exclusion.members),
                "reason": exclusion.reason,
            }
            for exclusion in inferred.excluded
        ],
        "sources": sources,
        "not_checked": not_checked,
        "method": {
            "notes": list[JsonValue](METHOD_NOTES),
            "rules": [{"name": name, "description": text} for name, text, _ in RULES],
            "confidence": dict(CONFIDENCE_MEANING),
        },
        "graph": graph.to_json(),
    }
