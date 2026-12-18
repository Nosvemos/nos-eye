"""Common Crawl index: URLs of a domain and its sub-domains in the latest crawl.

Two requests per domain: the list of crawls (``collinfo.json``) and one query
to the newest crawl's CDX index. Results are capped, and query strings are
removed before anything is stored, as for the Wayback Machine.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from datetime import UTC, date, datetime
from urllib.parse import urlencode, urlsplit, urlunsplit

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
from nos_eye.net.errors import MalformedResponseError, UnexpectedStatusError
from nos_eye.net.limiter import Rate

HOST = "index.commoncrawl.org"
COLLINFO = f"https://{HOST}/collinfo.json"
FIELDS = "url,timestamp,status,mime"
MAX_URLS = 100
QUERY_LIMIT = 300


class CommonCrawlConnector(Connector):
    meta = ConnectorMeta(
        name="commoncrawl",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset({EntityType.URL, EntityType.HOST}),
        hosts=frozenset({HOST}),
        rate=Rate(1, per_seconds=2),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="not_stated",
        terms_url="https://commoncrawl.org/terms-of-use",
        terms_checked_on=date(2026, 12, 18),
        timeout=60.0,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        response = await http.get(COLLINFO)
        check_status(response)
        collection, api = latest_collection(response.json())
        params = {
            "url": entity.normalized,
            "matchType": "domain",
            "output": "json",
            "fl": FIELDS,
            "limit": str(QUERY_LIMIT),
        }
        response = await http.get(api, params=params)
        if response.status == 404:
            if b"no captures" in response.body.lower():
                yield Result(Outcome.NOT_FOUND, message=f"Crawl {collection} has no captures.")
                return
            raise UnexpectedStatusError(f"{HOST} answered with status 404.", host=HOST, status=404)
        check_status(response)
        if not response.body.strip():
            yield Result(Outcome.UNKNOWN, message="The Common Crawl index sent an empty response.")
            return
        rows = parse_lines(response.body)
        evidence = f"{api}?{urlencode(params)}"
        now = ctx.clock.now()
        subject = ref(entity)
        seen_urls: set[EntityRef] = set()
        seen_hosts: set[str] = {subject.value}
        findings = []
        for row in rows:
            url = _without_query(row["url"])
            target = EntityRef.maybe(EntityType.URL, url) if url is not None else None
            if target is None or target in seen_urls:
                continue
            seen_urls.add(target)
            links = [Link("crawled_url", target)]
            host = EntityRef.maybe(EntityType.HOST, urlsplit(target.value).hostname)
            if host is not None and host.value not in seen_hosts:
                seen_hosts.add(host.value)
                links.append(Link("crawled_host", host))
            captured = _capture_time(row["timestamp"])
            data: dict[str, JsonValue] = {
                "url": target.value,
                "captured_at": captured.isoformat() if captured is not None else None,
                "status": row.get("status"),
                "mime": row.get("mime"),
                "collection": collection,
            }
            findings.append(
                NewFinding(
                    subject=subject,
                    kind="crawled_url",
                    data=data,
                    evidence_url=evidence,
                    fetched_at=now,
                    confidence=Confidence.WEAK,
                    confidence_reason="Crawled copy; the URL may no longer exist",
                    links=tuple(links),
                )
            )
            if len(findings) >= MAX_URLS:
                break
        if not findings:
            yield Result(Outcome.UNKNOWN, message="No crawled URL could be read.")
            return
        yield Result(Outcome.FOUND, tuple(findings))


def latest_collection(body: object) -> tuple[str, str]:
    """The id and CDX API URL of the newest crawl; collinfo.json lists it first."""
    if not isinstance(body, list) or not body or not isinstance(body[0], dict):
        raise _malformed()
    first = body[0]
    collection, api = first.get("id"), first.get("cdx-api")
    if not isinstance(collection, str) or not isinstance(api, str):
        raise _malformed()
    if not api.startswith(f"https://{HOST}/"):
        raise MalformedResponseError("The crawl list names an unexpected index host.", host=HOST)
    return collection, api


def parse_lines(body: bytes) -> list[dict[str, str]]:
    """One JSON object per line, each with at least a url and a timestamp."""
    rows = []
    for line in body.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            raise _malformed() from None
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("url"), str)
            or not isinstance(row.get("timestamp"), str)
        ):
            raise _malformed()
        rows.append({key: value for key, value in row.items() if isinstance(value, str)})
    return rows


def _malformed() -> MalformedResponseError:
    return MalformedResponseError(
        "The Common Crawl index returned data in an unexpected shape.", host=HOST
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
