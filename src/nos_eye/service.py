"""Service layer shared by the CLI and, later, the web UI."""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta

from nos_eye.models import Case, EntityType, ScopeEntry
from nos_eye.normalize import has_control_characters
from nos_eye.store import db

DEFAULT_RETENTION = timedelta(days=90)
MAX_RETENTION_DAYS = 3650
MAX_TEXT_LENGTH = 500
_RETENTION = re.compile(r"^\s*(\d+)\s*d\s*$", re.IGNORECASE)


class InputError(ValueError):
    """Raised when user input is invalid. The CLI reports it as a usage error."""


class CaseNotFoundError(LookupError):
    def __init__(self, case_id: int) -> None:
        super().__init__(f"Case {case_id} does not exist.")
        self.case_id = case_id


def parse_retention(text: str) -> timedelta:
    """Parse a retention period such as ``90d``."""
    match = _RETENTION.match(text)
    if match is None:
        raise InputError(f"invalid retention period {text!r}; use a number of days such as 90d")
    days = int(match.group(1))
    if not 1 <= days <= MAX_RETENTION_DAYS:
        raise InputError(f"retention must be between 1 and {MAX_RETENTION_DAYS} days")
    return timedelta(days=days)


def _clean_optional(value: str | None, field: str) -> str | None:
    """Strip the text and check it. Returns None for missing or blank text."""
    text = "" if value is None else value.strip()
    if not text:
        return None
    if has_control_characters(text):
        raise InputError(f"{field} must not contain control characters")
    if len(text) > MAX_TEXT_LENGTH:
        raise InputError(f"{field} must be at most {MAX_TEXT_LENGTH} characters")
    return text


def _clean_required(value: str, field: str) -> str:
    text = _clean_optional(value, field)
    if text is None:
        raise InputError(f"{field} must not be empty")
    return text


def create_case(
    connection: sqlite3.Connection,
    *,
    name: str,
    purpose: str,
    now: datetime,
    retention: timedelta = DEFAULT_RETENTION,
    authorization_note: str | None = None,
) -> Case:
    """Create a case. Every case needs a purpose and an expiry date."""
    return db.insert_case(
        connection,
        name=_clean_required(name, "case name"),
        purpose=_clean_required(purpose, "purpose"),
        authorization_note=_clean_optional(authorization_note, "authorization note"),
        created_at=now,
        expires_at=now + retention,
    )


def require_case(connection: sqlite3.Connection, case_id: int) -> Case:
    case = db.get_case(connection, case_id)
    if case is None:
        raise CaseNotFoundError(case_id)
    return case


def list_cases(connection: sqlite3.Connection) -> list[Case]:
    return db.list_cases(connection)


def delete_case(connection: sqlite3.Connection, case_id: int) -> None:
    if not db.delete_case(connection, case_id):
        raise CaseNotFoundError(case_id)


def add_scope(
    connection: sqlite3.Connection,
    case_id: int,
    kind: EntityType,
    value: str,
    *,
    authorized: bool,
) -> ScopeEntry:
    """Add a value to the case scope. Raises NormalizationError for bad values."""
    require_case(connection, case_id)
    return db.add_scope(connection, case_id, kind, value, authorized=authorized)


def list_scope(connection: sqlite3.Connection, case_id: int) -> list[ScopeEntry]:
    require_case(connection, case_id)
    return db.list_scope(connection, case_id)


def expired_cases(connection: sqlite3.Connection, now: datetime) -> list[Case]:
    return db.expired_cases(connection, now)


def purge_expired(connection: sqlite3.Connection, now: datetime) -> list[Case]:
    return db.purge_expired(connection, now)
