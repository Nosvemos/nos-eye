"""Wayback Machine CDX: archived URLs of a domain and its sub-domains.

Results are capped, and query strings are removed before anything is stored,
because archived URLs can carry tokens or personal data in their queries.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, date, datetime
from urllib.parse import urlsplit, urlunsplit

from pydantic import JsonValue

from nos_eye.connectors.base import (
    Connector,
    ConnectorMeta,
    Context,
    EntityRef,
    Link,
    NewFinding,
    Result,
    check_status,
    ref,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.limiter import Rate

HOST = "web.archive.org"
URL = f"https://{HOST}/cdx/search/cdx"
FIELDS = ["original", "timestamp", "statuscode", "mimetype"]
MAX_URLS = 100


class WaybackConnector(Connector):
    meta = ConnectorMeta(
        name="wayback",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset({EntityType.URL, EntityType.HOST}),
        hosts=frozenset({HOST}),
        rate=Rate(15, per_seconds=60),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="unverified",
        terms_url="https://archive.org/about/terms",
        terms_checked_on=date(2026, 12, 17),
        timeout=60.0,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        response = await http.get(
            URL,
            params={
                "url": entity.normalized,
                "matchType": "domain",
                "output": "json",
                "fl": ",".join(FIELDS),
                "collapse": "urlkey",
                "limit": str(MAX_URLS),
            },
        )
        check_status(response)
        if not response.body.strip():
            yield Result(Outcome.UNKNOWN, message="The Wayback Machine sent an empty response.")
            return
        rows = _rows(response.json())
        if not rows:
            yield Result(Outcome.NOT_FOUND, message="The Wayback Machine has no captures.")
            return
        now = ctx.clock.now()
        subject = ref(entity)
        seen_urls: set[EntityRef] = set()
        seen_hosts: set[str] = {subject.value}
        findings = []
        for original, timestamp, status, mimetype in rows:
            url = _without_query(original)
            target = EntityRef.maybe(EntityType.URL, url) if url is not None else None
            if target is None or target in seen_urls:
                continue
            seen_urls.add(target)
            links = [Link("archived_url", target)]
            host = EntityRef.maybe(EntityType.HOST, urlsplit(target.value).hostname)
            if host is not None and host.value not in seen_hosts:
                seen_hosts.add(host.value)
                links.append(Link("archived_host", host))
            captured = _capture_time(timestamp)
            data: dict[str, JsonValue] = {
                "url": target.value,
                "captured_at": captured.isoformat() if captured is not None else None,
                "status": status,
                "mimetype": mimetype,
            }
            findings.append(
                NewFinding(
                    subject=subject,
                    kind="archived_url",
                    data=data,
                    evidence_url=f"https://{HOST}/web/{timestamp}/{target.value}",
                    fetched_at=now,
                    confidence=Confidence.WEAK,
                    confidence_reason="Archived capture; the URL may no longer exist",
                    links=tuple(links),
                )
            )
        if not findings:
            yield Result(Outcome.UNKNOWN, message="No archived URL could be read.")
            return
        yield Result(Outcome.FOUND, tuple(findings))


def _rows(body: object) -> list[tuple[str, str, str, str]]:
    """Check the shape of the response. The first row names the fields."""
    if not isinstance(body, list):
        raise _malformed()
    if not body:
        return []
    header, *rows = body
    if header != FIELDS:
        raise _malformed()
    result = []
    for row in rows:
        if (
            not isinstance(row, list)
            or len(row) != len(FIELDS)
            or not all(isinstance(value, str) for value in row)
        ):
            raise _malformed()
        result.append((row[0], row[1], row[2], row[3]))
    return result


def _malformed() -> MalformedResponseError:
    return MalformedResponseError(
        "The Wayback Machine returned JSON in an unexpected shape.", host=HOST
    )


def _without_query(url: str) -> str | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _capture_time(timestamp: str) -> datetime | None:
    try:
        return datetime.strptime(timestamp, "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    except ValueError:
        return None
