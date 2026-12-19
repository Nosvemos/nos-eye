"""Helpers shared by the Certificate Transparency connectors."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.models import Confidence, EntityType

MAX_CERTIFICATES = 200


def host_links(subject: EntityRef, names: Iterable[str]) -> tuple[list[str], tuple[Link, ...]]:
    """Clean certificate names and link each host name to the subject.

    Values that are not host names, such as the email addresses of S/MIME
    certificates, are dropped. A wildcard is kept in the names but linked as
    the name below it.
    """
    kept: list[str] = []
    links: list[Link] = []
    seen: set[str] = {subject.value}
    for raw in names:
        name = raw.strip().lower()
        if not name or "@" in name:
            continue
        base = name[2:] if name.startswith("*.") else name
        host = EntityRef.maybe(EntityType.HOST, base)
        if host is None:
            continue
        if name not in kept:
            kept.append(name)
        if host.value not in seen:
            seen.add(host.value)
            links.append(Link("named_in_certificate", host))
    return kept, tuple(links)


def parse_time(value: object) -> datetime | None:
    """Parse an ISO 8601 time; a time without a zone is taken as UTC."""
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def certificate_confidence(not_after: datetime | None, now: datetime) -> tuple[Confidence, str]:
    if not_after is None:
        return Confidence.WEAK, "Certificate without a readable expiry date; it may have expired"
    if not_after > now:
        return Confidence.LIKELY, "Certificate in a Certificate Transparency log and still valid"
    return Confidence.WEAK, "Certificate has expired; its names may no longer be in use"


def iso(moment: datetime | None) -> str | None:
    return None if moment is None else moment.isoformat()
