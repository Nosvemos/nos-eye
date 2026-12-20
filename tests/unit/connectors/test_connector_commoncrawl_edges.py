"""Common Crawl index connector: odd answers from the crawl list and the index."""

from __future__ import annotations

import json
from typing import Any

import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import Result
from nos_eye.connectors.commoncrawl import CommonCrawlConnector
from nos_eye.models import EntityType, Outcome
from nos_eye.net.errors import MalformedResponseError, UnexpectedStatusError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")
API = "https://index.commoncrawl.org/CC-MAIN-2026-49-index"
COLLINFO = [{"id": "CC-MAIN-2026-49", "name": "December 2026 Index", "cdx-api": API}]


def row(url: str, timestamp: str = "20261201010101") -> dict[str, str]:
    return {"url": url, "timestamp": timestamp, "status": "200", "mime": "text/html"}


def ndjson(rows: list[dict[str, str]]) -> bytes:
    return "\n".join(json.dumps(item) for item in rows).encode()


def routes(mock: respx.MockRouter) -> tuple[respx.Route, respx.Route]:
    host = pinned("index.commoncrawl.org")
    collinfo = mock.get(scheme="https", host=host, path="/collinfo.json")
    index = mock.get(scheme="https", host=host, path="/CC-MAIN-2026-49-index")
    return collinfo, index


def run_with_index(**answer: Any) -> Result:
    """The connector's result when the index answers with `answer`."""
    with respx.mock(assert_all_called=False) as mock:
        collinfo, index = routes(mock)
        collinfo.respond(json=COLLINFO)
        index.respond(**answer)
        [result] = ConnectorHarness().run(CommonCrawlConnector(), DOMAIN)
    return result


def test_404_without_the_no_captures_message_is_an_error_not_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        collinfo, index = routes(mock)
        collinfo.respond(json=COLLINFO)
        index.respond(404, text="<html>Not Found</html>")
        results: list[Result] = []
        with pytest.raises(UnexpectedStatusError) as info:
            ConnectorHarness().run(CommonCrawlConnector(), DOMAIN, into=results)

    assert info.value.status == 404
    assert info.value.host == "index.commoncrawl.org"
    assert info.value.outcome is Outcome.ERROR
    assert results == []


@pytest.mark.parametrize(
    "entry",
    [
        {"id": "CC-MAIN-2026-49"},
        {"cdx-api": API},
        {"id": 202649, "cdx-api": API},
        {"id": "CC-MAIN-2026-49", "cdx-api": ["https://index.commoncrawl.org/x"]},
    ],
    ids=["no-api", "no-id", "numeric-id", "api-list"],
)
def test_crawl_list_entry_without_an_id_or_api_url_is_malformed(entry: dict[str, Any]) -> None:
    with respx.mock(assert_all_called=False) as mock:
        collinfo, index = routes(mock)
        collinfo.respond(json=[entry])
        with pytest.raises(MalformedResponseError) as info:
            ConnectorHarness().run(CommonCrawlConnector(), DOMAIN)

    assert info.value.host == "index.commoncrawl.org"
    assert not index.called


def test_results_are_capped_at_one_hundred_urls() -> None:
    rows = [row(f"https://www.example.com/page-{number}") for number in range(150)]

    result = run_with_index(content=ndjson(rows))

    assert result.outcome is Outcome.FOUND
    urls = [finding.data["url"] for finding in result.findings]
    assert urls == [f"https://www.example.com/page-{number}" for number in range(100)]


def test_blank_lines_between_rows_are_ignored() -> None:
    body = b"\n".join(
        [
            b"",
            json.dumps(row("https://example.com/")).encode(),
            b"",
            b"   ",
            json.dumps(row("https://www.example.com/a")).encode(),
            b"",
        ]
    )

    result = run_with_index(content=body)

    assert result.outcome is Outcome.FOUND
    assert [finding.data["url"] for finding in result.findings] == [
        "https://example.com/",
        "https://www.example.com/a",
    ]


def test_row_with_an_unparsable_url_is_skipped() -> None:
    rows = [
        row("https://example.com/"),
        # An unclosed bracket: not a URL any parser accepts.
        row("https://[2001:db8::1/broken"),
        row("https://docs.example.com/guide"),
    ]

    result = run_with_index(content=ndjson(rows))

    assert [finding.data["url"] for finding in result.findings] == [
        "https://example.com/",
        "https://docs.example.com/guide",
    ]


def test_rows_without_a_single_readable_url_are_unknown_not_not_found() -> None:
    rows = [row("not a url"), row("https://[2001:db8::1/broken"), row("ftp://example.com/file")]

    result = run_with_index(content=ndjson(rows))

    assert result.outcome is Outcome.UNKNOWN
    assert result.message == "No crawled URL could be read."
    assert result.findings == ()
