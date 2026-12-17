"""Response cache on disk. Only sources with storage="allowed" may use it."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from nos_eye.store.db import from_db_time, to_db_time

_SCHEMA = """
CREATE TABLE IF NOT EXISTS responses (
    key TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    status INTEGER NOT NULL,
    headers TEXT NOT NULL,
    body BLOB NOT NULL,
    stored_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
) STRICT
"""


@dataclass(frozen=True)
class CachedResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    stored_at: datetime


class ResponseCache:
    """A SQLite file of responses, keyed by a hash that never contains a secret.

    The file is created on the first write, never on a read.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    @contextmanager
    def _connect(self, *, create: bool) -> Iterator[sqlite3.Connection | None]:
        if not create and not self.path.exists():
            yield None
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute(_SCHEMA)
            yield connection

    def get(self, key: str, *, now: datetime) -> CachedResponse | None:
        with self._connect(create=False) as connection:
            if connection is None:
                return None
            row = connection.execute(
                "SELECT status, headers, body, stored_at, expires_at FROM responses WHERE key = ?",
                (key,),
            ).fetchone()
            if row is None:
                return None
            if from_db_time(row[4]) <= now:
                connection.execute("DELETE FROM responses WHERE key = ?", (key,))
                return None
            return CachedResponse(
                status=row[0],
                headers=dict(json.loads(row[1])),
                body=bytes(row[2]),
                stored_at=from_db_time(row[3]),
            )

    def put(
        self,
        key: str,
        *,
        source: str,
        storage: str,
        status: int,
        headers: Mapping[str, str],
        body: bytes,
        now: datetime,
        ttl: timedelta,
    ) -> None:
        if storage != "allowed":
            raise ValueError("Responses from transient sources must not be written to disk.")
        if ttl <= timedelta(0):
            raise ValueError("The cache lifetime must be positive.")
        with self._connect(create=True) as connection:
            assert connection is not None
            connection.execute(
                "INSERT INTO responses (key, source, status, headers, body, stored_at,"
                " expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT (key) DO UPDATE SET source = excluded.source,"
                " status = excluded.status, headers = excluded.headers,"
                " body = excluded.body, stored_at = excluded.stored_at,"
                " expires_at = excluded.expires_at",
                (
                    key,
                    source,
                    status,
                    json.dumps(dict(headers), sort_keys=True),
                    body,
                    to_db_time(now),
                    to_db_time(now + ttl),
                ),
            )

    def count(self) -> int:
        with self._connect(create=False) as connection:
            if connection is None:
                return 0
            return int(connection.execute("SELECT count(*) FROM responses").fetchone()[0])

    def purge_expired(self, *, now: datetime) -> int:
        """Delete expired entries and return how many were deleted."""
        with self._connect(create=False) as connection:
            if connection is None:
                return 0
            cursor = connection.execute(
                "DELETE FROM responses WHERE expires_at <= ?", (to_db_time(now),)
            )
            return cursor.rowcount
