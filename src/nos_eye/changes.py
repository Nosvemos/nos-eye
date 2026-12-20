"""What changed between two runs of the same target.

A finding is matched across runs by its entity, source, kind, and data; its
confidence is compared separately. A finding that the newer run did not
produce again counts as gone only when that run reached the entity and the
source answered without a failure. Otherwise it is listed as not rechecked,
with the reason, so a blocked or skipped source is never read as the data
having disappeared.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Iterable

from pydantic import JsonValue

from nos_eye import service
from nos_eye.correlate import label
from nos_eye.models import Finding, Outcome, Run
from nos_eye.store import db

NOT_ANSWERED = frozenset({Outcome.BLOCKED, Outcome.UNKNOWN, Outcome.ERROR, Outcome.SKIPPED})
Key = tuple[str, str, str, str]
# Runs that went to the end, so a finding missing from them was really looked for.
COMPARABLE = frozenset({service.RunStatus.COMPLETED, service.RunStatus.PARTIAL})


def _target(run: Run) -> tuple[str, str]:
    return str(run.options.get("kind", "")), str(run.options.get("target", ""))


def pick_runs(
    connection: sqlite3.Connection,
    case_id: int,
    *,
    from_run: int | None = None,
    to_run: int | None = None,
) -> tuple[Run, Run]:
    """The two runs to compare.

    By default: the newest finished run that has an earlier run of the same
    target, and that earlier run. So a later scan of another target does not
    hide a pair that can be compared.
    """
    service.require_case(connection, case_id)
    runs = db.list_case_runs(connection, case_id)
    by_id = {run.id: run for run in runs}
    for wanted in (from_run, to_run):
        if wanted is not None and wanted not in by_id:
            raise service.InputError(f"Case {case_id} has no run {wanted}.")
    # Interrupted and failed runs stopped part way, so they are compared only on request.
    finished = [run for run in runs if run.status in COMPARABLE]
    if to_run is not None:
        new = by_id[to_run]
    elif finished:
        new = finished[-1]
    else:
        raise service.InputError(f"Case {case_id} has no completed run.")
    if from_run is not None:
        if from_run >= new.id:
            raise service.InputError("The earlier run must come before the later one.")
        return by_id[from_run], new
    if to_run is None:
        for candidate in reversed(finished):
            before = [
                run
                for run in finished
                if run.id < candidate.id and _target(run) == _target(candidate)
            ]
            if before:
                return before[-1], candidate
    earlier = [run for run in finished if run.id < new.id and _target(run) == _target(new)]
    if not earlier:
        kind, target = _target(new)
        raise service.InputError(
            f"There is no earlier run of {kind} {target} in case {case_id} to compare "
            f"run {new.id} with. Scan the same target again, or choose an earlier run."
        )
    return earlier[-1], new


def _outcomes(connection: sqlite3.Connection, run_id: int) -> dict[str, Counter[str]]:
    counts: dict[str, Counter[str]] = {}
    for call in db.list_run_source_calls(connection, run_id):
        counts.setdefault(call.source, Counter())[call.outcome.value] += 1
    return counts


def _index(findings: Iterable[Finding], names: dict[int, str]) -> dict[Key, Finding]:
    index: dict[Key, Finding] = {}
    for finding in findings:
        key = (
            names.get(finding.entity_id, str(finding.entity_id)),
            finding.source,
            finding.kind,
            json.dumps(finding.data, sort_keys=True, ensure_ascii=False),
        )
        index.setdefault(key, finding)
    return index


def _row(key: Key, finding: Finding) -> dict[str, JsonValue]:
    return {
        "id": finding.id,
        "entity": key[0],
        "source": finding.source,
        "kind": finding.kind,
        "data": dict(finding.data),
        "confidence": finding.confidence.value,
        "evidence_url": finding.evidence_url,
    }


def _run_info(run: Run) -> dict[str, JsonValue]:
    kind, target = _target(run)
    return {
        "id": run.id,
        "kind": kind,
        "target": target,
        "status": run.status,
        "started_at": run.started_at.isoformat(),
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
    }


def _why_not_rechecked(
    source: str, entity: str, reached: set[str], outcomes: dict[str, Counter[str]], new: Run
) -> str | None:
    if new.status not in COMPARABLE:
        return f"run {new.id} is {new.status}, so it did not check everything"
    counts = outcomes.get(source)
    if not counts:
        return f"{source}: not called"
    failures = [(name, n) for name, n in sorted(counts.items()) if Outcome(name) in NOT_ANSWERED]
    if failures:
        return f"{source}: " + ", ".join(f"{n} {name}" for name, n in failures)
    if entity not in reached:
        return f"{entity} was not reached in the newer run"
    return None


def run_changes(
    connection: sqlite3.Connection, case_id: int, old: Run, new: Run
) -> dict[str, JsonValue]:
    names = {entity.id: label(entity) for entity in db.list_case_entities(connection, case_id)}
    before = _index(db.list_run_findings(connection, old.id), names)
    after = _index(db.list_run_findings(connection, new.id), names)
    old_outcomes = _outcomes(connection, old.id)
    new_outcomes = _outcomes(connection, new.id)
    kind, target = _target(new)
    reached = {key[0] for key in after} | {f"{kind}:{target}"}

    added = [_row(key, finding) for key, finding in after.items() if key not in before]
    gone: list[JsonValue] = []
    not_rechecked: list[JsonValue] = []
    changed: list[JsonValue] = []
    unchanged = 0
    for key, finding in before.items():
        if key in after:
            unchanged += 1
            if after[key].confidence is not finding.confidence:
                changed.append(
                    {
                        "entity": key[0],
                        "source": finding.source,
                        "kind": finding.kind,
                        "data": dict(finding.data),
                        "from": finding.confidence.value,
                        "to": after[key].confidence.value,
                    }
                )
            continue
        why = _why_not_rechecked(finding.source, key[0], reached, new_outcomes, new)
        if why is None:
            gone.append(_row(key, finding))
        else:
            not_rechecked.append({**_row(key, finding), "why": why})
    sources: dict[str, JsonValue] = {
        name: {
            "from": dict(sorted(old_outcomes.get(name, Counter()).items())),
            "to": dict(sorted(new_outcomes.get(name, Counter()).items())),
        }
        for name in sorted(set(old_outcomes) | set(new_outcomes))
    }
    return {
        "case": case_id,
        "from": _run_info(old),
        "to": _run_info(new),
        "summary": {
            "added": len(added),
            "gone": len(gone),
            "not_rechecked": len(not_rechecked),
            "unchanged": unchanged,
            "confidence_changed": len(changed),
        },
        "added": list[JsonValue](added),
        "gone": gone,
        "not_rechecked": not_rechecked,
        "confidence_changed": changed,
        "unchanged": unchanged,
        "sources": sources,
    }
