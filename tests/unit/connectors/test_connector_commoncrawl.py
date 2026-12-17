"""Common Crawl index connector: the five cases of PLAN.md section 14."""

from __future__ import annotations

import json

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.commoncrawl import CommonCrawlConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")
COLLINFO = [
    {
        "id": "CC-MAIN-2026-49",
        "name": "December 2026 Index",
        "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-49-index",
    },
    {"id": "CC-MAIN-2026-44", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-44-index"},
]
ROWS = [
    {
        "url": "https://example.com/",
        "timestamp": "20261201010101",
        "status": "200",
        "mime": "text/html",
    },
    {
        "url": "https://www.example.com/a?token=secret",
        "timestamp": "20261202010101",
        "status": "200",
    },
    {
        "url": "https://www.example.com/a?token=other",
        "timestamp": "20261203010101",
        "status": "200",
    },
    {"url": "https://docs.example.com/guide", "timestamp": "bad", "status": "404"},
]


def ndjson(rows: list[dict[str, str]]) -> bytes:
    return "\n".join(json.dumps(row) for row in rows).encode()


def routes(mock: respx.MockRouter) -> tuple[respx.Route, respx.Route]:
    host = pinned("index.commoncrawl.org")
    collinfo = mock.get(scheme="https", host=host, path="/collinfo.json")
    index = mock.get(scheme="https", host=host, path="/CC-MAIN-2026-49-index")
    return collinfo, index


def run() -> list:  # type: ignore[type-arg]
    return ConnectorHarness().run(CommonCrawlConnector(), DOMAIN)


def test_normal_response() -> None:
    with respx.mock(assert_all_called=False) as mock:
        collinfo, index = routes(mock)
        collinfo.respond(json=COLLINFO)
        index.respond(content=ndjson(ROWS))
        [result] = run()
    assert result.outcome is Outcome.FOUND
    urls = [f.data["url"] for f in result.findings]
    # Query strings are dropped, and duplicates that remain are merged.
    assert urls == [
        "https://example.com/",
        "https://www.example.com/a",
        "https://docs.example.com/guide",
    ]
    first, second, third = result.findings
    assert first.kind == "crawled_url"
    assert first.confidence is Confidence.WEAK
    assert first.data["collection"] == "CC-MAIN-2026-49"
    assert first.data["captured_at"] == "2026-12-01T01:01:01+00:00"
    assert third.data["captured_at"] is None
    assert second.links == (
        Link("crawled_url", EntityRef(EntityType.URL, "https://www.example.com/a")),
        Link("crawled_host", EntityRef(EntityType.HOST, "www.example.com")),
    )
    assert "secret" not in str([f.data for f in result.findings])
    request = index.calls.last.request
    assert request.url.params["matchType"] == "domain"
    assert request.url.params["url"] == "example.com"


def test_no_captures_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        collinfo, index = routes(mock)
        collinfo.respond(json=COLLINFO)
        index.respond(404, json={"message": "No Captures found for: example.com"})
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND


def test_empty_body_is_unknown() -> None:
    with respx.mock(assert_all_called=False) as mock:
        collinfo, index = routes(mock)
        collinfo.respond(json=COLLINFO)
        index.respond(200, content=b"")
        [result] = run()
    assert result.outcome is Outcome.UNKNOWN


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        collinfo, _ = routes(mock)
        collinfo.respond(503)
        with pytest.raises(BlockedError):
            run()


@pytest.mark.parametrize(
    ("collinfo_body", "index_body"),
    [
        (b"{}", b""),
        (json.dumps([{"id": "x", "cdx-api": "https://evil.example/x"}]).encode(), b""),
        (json.dumps(COLLINFO).encode(), b"<html>"),
        (json.dumps(COLLINFO).encode(), b'{"timestamp": "1"}'),
    ],
)
def test_malformed_response(collinfo_body: bytes, index_body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        collinfo, index = routes(mock)
        collinfo.respond(200, content=collinfo_body)
        index.respond(200, content=index_body)
        with pytest.raises(MalformedResponseError):
            run()


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        collinfo, index = routes(mock)
        collinfo.respond(json=COLLINFO)
        index.mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run()
