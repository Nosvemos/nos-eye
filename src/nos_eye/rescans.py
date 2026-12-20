"""Merging what repeated scans of a case stored more than once.

The case report, the entity page, and the counts on the dashboard all use the
same rule, so the same case never shows two different numbers.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from nos_eye.models import Finding, Relation


@dataclass(frozen=True)
class Merged:
    findings: list[Finding]
    relations: list[Relation]
    seen: Counter[int]
    first_fetched: dict[int, datetime]


def merge_rescans(findings: Sequence[Finding], relations: Sequence[Relation]) -> Merged:
    """One finding per (entity, source, kind, data), the newest copy kept.

    A rescan stores what it sees again. Counting every copy would inflate the
    totals and make one certificate look like several, so repeats are merged and
    the number of times each finding was seen is kept instead.
    """
    kept: dict[tuple[int, str, str, str], Finding] = {}
    alias: dict[int, tuple[int, str, str, str]] = {}
    seen: Counter[tuple[int, str, str, str]] = Counter()
    first: dict[tuple[int, str, str, str], datetime] = {}
    for finding in sorted(findings, key=lambda f: f.id):
        key = (
            finding.entity_id,
            finding.source,
            finding.kind,
            json.dumps(finding.data, sort_keys=True, ensure_ascii=False),
        )
        kept[key] = finding
        alias[finding.id] = key
        seen[key] += 1
        first.setdefault(key, finding.fetched_at)
    final = {finding_id: kept[key].id for finding_id, key in alias.items()}
    merged_relations: dict[tuple[int, int, str], Relation] = {}
    for relation in sorted(relations, key=lambda r: r.id):
        target = final.get(relation.finding_id, relation.finding_id)
        merged_relations[(relation.src_id, relation.dst_id, relation.type)] = relation.model_copy(
            update={"finding_id": target}
        )
    return Merged(
        findings=sorted(kept.values(), key=lambda f: f.id),
        relations=sorted(merged_relations.values(), key=lambda r: r.id),
        seen=Counter({kept[key].id: count for key, count in seen.items()}),
        first_fetched={kept[key].id: moment for key, moment in first.items()},
    )
