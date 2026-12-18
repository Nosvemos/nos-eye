"""Core data model: cases, scope, entities, findings, relations, and runs.

The tables behind these models are described in section 5 of docs/PLAN.md.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import AwareDatetime, BaseModel, ConfigDict, JsonValue


class EntityType(StrEnum):
    DOMAIN = "domain"
    HOST = "host"
    IP = "ip"
    ASN = "asn"
    CERTIFICATE = "certificate"
    ORGANIZATION = "organization"
    EMAIL = "email"
    USERNAME = "username"
    ACCOUNT = "account"
    URL = "url"


class Outcome(StrEnum):
    """How a single source call ended. See section 5 of docs/PLAN.md."""

    FOUND = "found"
    NOT_FOUND = "not_found"
    BLOCKED = "blocked"
    UNKNOWN = "unknown"
    ERROR = "error"
    SKIPPED = "skipped"


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    WEAK = "weak"


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Case(_Record):
    id: int
    name: str
    purpose: str
    authorization_note: str | None
    created_at: AwareDatetime
    expires_at: AwareDatetime

    def is_expired(self, now: datetime) -> bool:
        return self.expires_at <= now


class ScopeEntry(_Record):
    case_id: int
    kind: EntityType
    value: str
    authorized: bool


class Entity(_Record):
    id: int
    case_id: int
    type: EntityType
    value: str
    normalized: str
    first_seen: AwareDatetime
    last_seen: AwareDatetime


class Run(_Record):
    id: int
    case_id: int
    started_at: AwareDatetime
    finished_at: AwareDatetime | None
    options: dict[str, JsonValue]
    status: str
    # What the run ended with: limits reached, requests used, and why it failed.
    summary: dict[str, JsonValue] = {}


class Finding(_Record):
    id: int
    case_id: int
    entity_id: int
    run_id: int | None
    source: str
    kind: str
    data: dict[str, JsonValue]
    evidence_url: str | None
    fetched_at: AwareDatetime
    confidence: Confidence
    confidence_reason: str
    expires_at: AwareDatetime | None


class Relation(_Record):
    id: int
    case_id: int
    src_id: int
    dst_id: int
    type: str
    finding_id: int


class SourceCall(_Record):
    id: int
    run_id: int
    source: str
    host: str
    status: int | None
    outcome: Outcome
    duration_ms: int
    from_cache: bool
    at: AwareDatetime


class SourceMessage(_Record):
    """Why a source ended the way it did for one entity."""

    id: int
    run_id: int
    source: str
    entity: str
    outcome: Outcome
    message: str
    at: AwareDatetime
