"""What `nos-eye sources` and `nos-eye sites` show: sources, their keys, limits, and terms.

A key is reported only as set or not set. Its value is never read into the
output, so it cannot leak into a terminal log or a JSON file.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Mapping
from datetime import datetime

from pydantic import JsonValue

from nos_eye.connectors.base import ConnectorMeta
from nos_eye.net.limiter import Rate
from nos_eye.store import db
from nos_eye.username.checker import SOURCE_PREFIX
from nos_eye.username.schema import SiteList

READY = "ready"
NEEDS_KEY = "needs key"
UNITS = ((1, "second"), (60, "minute"), (3600, "hour"), (86400, "day"))


def format_rate(rate: Rate) -> str:
    for seconds, unit in UNITS:
        if rate.per_seconds == seconds:
            return f"{rate.requests}/{unit}"
    return f"{rate.requests} per {rate.per_seconds:g} s"


def key_is_set(meta: ConnectorMeta, environ: Mapping[str, str]) -> bool:
    return bool(meta.api_key_env and environ.get(meta.api_key_env, "").strip())


def status(meta: ConnectorMeta, environ: Mapping[str, str]) -> str:
    if meta.key_required and not key_is_set(meta, environ):
        return NEEDS_KEY
    return READY


def recent_outcomes(connection: sqlite3.Connection, since: datetime) -> dict[str, dict[str, int]]:
    """Outcome counts per source for the calls made since `since`, in every case."""
    rows = connection.execute(
        "SELECT source, outcome, COUNT(*) FROM source_calls WHERE at >= ? GROUP BY source, outcome",
        (db.to_db_time(since),),
    ).fetchall()
    counts: dict[str, Counter[str]] = {}
    for source, outcome, count in rows:
        counts.setdefault(source, Counter())[outcome] += count
    return {source: dict(sorted(counter.items())) for source, counter in counts.items()}


def source_row(
    meta: ConnectorMeta,
    *,
    kind: str,
    environ: Mapping[str, str],
    recent: Mapping[str, Mapping[str, int]],
) -> dict[str, JsonValue]:
    return {
        "name": meta.name,
        "kind": kind,
        "accepts": list[JsonValue](sorted(entity.value for entity in meta.accepts)),
        "status": status(meta, environ),
        "needs_authorization": meta.needs_authorization,
        "key": {
            "env": meta.api_key_env,
            "required": meta.key_required,
            "set": key_is_set(meta, environ),
        },
        "rate": format_rate(meta.rate),
        "storage": meta.storage,
        "commercial_use": meta.commercial_use,
        "terms_url": meta.terms_url,
        "terms_checked_on": meta.terms_checked_on.isoformat(),
        "recent": dict(recent.get(meta.name, {})),
    }


def site_summary(
    site_list: SiteList, recent: Mapping[str, Mapping[str, int]]
) -> dict[str, JsonValue]:
    """Counts of the username sites by health state, and their recent outcomes together."""
    states: Counter[str] = Counter(site.health.state for site in site_list.sites)
    outcomes: Counter[str] = Counter()
    for site in site_list.sites:
        # Each site answers under its own source name, as the checker records it.
        outcomes.update(recent.get(f"{SOURCE_PREFIX}{site.id}", {}))
    return {
        "total": len(site_list.sites),
        "verified": states["verified"],
        "unverified": states["unverified"],
        "failed": states["failed"],
        "recent": dict(sorted(outcomes.items())),
    }


SITE_STATES = ("verified", "unverified", "failed")


def site_rows(
    site_list: SiteList,
    recent: Mapping[str, Mapping[str, int]],
    *,
    state: str | None = None,
) -> list[dict[str, JsonValue]]:
    """Every username site with its id, health state, and recent outcomes.

    The id is what `--sites` and the scan dialog's site field take.
    """
    rows: list[dict[str, JsonValue]] = []
    for site in sorted(site_list.sites, key=lambda item: item.id):
        if state is not None and site.health.state != state:
            continue
        checked = site.health.checked_at
        rows.append(
            {
                "id": site.id,
                "name": site.name,
                "category": site.category,
                "state": site.health.state,
                "checked_at": None if checked is None else checked.isoformat(),
                "note": site.health.note,
                "recent": dict(recent.get(f"{SOURCE_PREFIX}{site.id}", {})),
            }
        )
    return rows
