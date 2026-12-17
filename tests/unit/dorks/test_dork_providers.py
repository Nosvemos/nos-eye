"""Brave and Mojeek providers: the five connector tests from PLAN.md section 14."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fakes import FakeClock
from scanning import pinned, source_resolver

from nos_eye.dorks.providers import BraveProvider, MojeekProvider, SearchHit, SearchProvider
from nos_eye.net.cache import ResponseCache
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError
from nos_eye.net.gateway import Gateway, MemoryAuditSink

KEY = "test-key-not-real"


def search(provider: SearchProvider, query: str = "site:example.com") -> list[SearchHit]:
    async def main() -> list[SearchHit]:
        async with Gateway(resolver=source_resolver(), clock=FakeClock()) as gateway:
            policy = provider.meta.policy()
            assert policy is not None
            http = gateway.for_source(policy, api_key=KEY, audit=MemoryAuditSink())
            return await provider.search(query, http)

    return asyncio.run(main())


BRAVE_BODY = {
    "query": {"original": "site:example.com"},
    "web": {
        "results": [
            {"title": "Example", "url": "https://example.com/a.pdf", "description": "A file"},
        ]
    },
}
MOJEEK_BODY = {
    "response": {
        "status": "OK",
        "head": {"query": "site:example.com"},
        "results": [{"url": "https://example.com/", "title": "Example", "desc": "Home"}],
    }
}

CASES: list[tuple[SearchProvider, str, str, dict[str, Any]]] = [
    (BraveProvider(), "api.search.brave.com", "/res/v1/web/search", BRAVE_BODY),
    (MojeekProvider(), "api.mojeek.com", "/search", MOJEEK_BODY),
]
IDS = ["brave", "mojeek"]


@pytest.mark.parametrize(("provider", "host", "path", "body"), CASES, ids=IDS)
def test_normal_response(provider: SearchProvider, host: str, path: str, body: Any) -> None:
    with respx.mock() as mock:
        route = mock.get(scheme="https", host=pinned(host), path=path).respond(json=body)
        hits = search(provider)
    assert len(hits) == 1 and hits[0].url.startswith("https://example.com/")
    request = route.calls.last.request
    assert request.url.params["q"] == "site:example.com"
    if isinstance(provider, BraveProvider):
        assert request.headers["x-subscription-token"] == KEY
    else:
        assert request.url.params["api_key"] == KEY


@pytest.mark.parametrize(
    ("provider", "host", "body"),
    [
        (BraveProvider(), "api.search.brave.com", {"query": {}}),
        (BraveProvider(), "api.search.brave.com", {"web": {"results": []}}),
        (MojeekProvider(), "api.mojeek.com", {"response": {"status": "OK", "results": []}}),
    ],
)
def test_empty_response(provider: SearchProvider, host: str, body: Any) -> None:
    with respx.mock() as mock:
        mock.get(scheme="https", host=pinned(host)).respond(json=body)
        assert search(provider) == []


@pytest.mark.parametrize(("provider", "host", "path", "body"), CASES, ids=IDS)
def test_429_is_blocked(provider: SearchProvider, host: str, path: str, body: Any) -> None:
    with respx.mock() as mock:
        mock.get(scheme="https", host=pinned(host)).respond(429, headers={"retry-after": "0"})
        with pytest.raises(BlockedError):
            search(provider)


@pytest.mark.parametrize(
    ("provider", "host", "body"),
    [
        (BraveProvider(), "api.search.brave.com", ["not", "an", "object"]),
        (BraveProvider(), "api.search.brave.com", {"web": {"results": "x"}}),
        (BraveProvider(), "api.search.brave.com", {"web": {"results": [{"url": "ftp://x"}]}}),
        (MojeekProvider(), "api.mojeek.com", {"nothing": True}),
        (MojeekProvider(), "api.mojeek.com", {"response": {"status": "OK", "results": [1]}}),
        (MojeekProvider(), "api.mojeek.com", {"response": {"status": "ERROR: Bad query"}}),
    ],
)
def test_malformed_content(provider: SearchProvider, host: str, body: Any) -> None:
    with respx.mock() as mock:
        mock.get(scheme="https", host=pinned(host)).respond(json=body)
        with pytest.raises(MalformedResponseError):
            search(provider)


def test_mojeek_daily_limit_is_blocked() -> None:
    with respx.mock() as mock:
        mock.get(scheme="https", host=pinned("api.mojeek.com")).respond(
            json={"response": {"status": "ERROR: Daily Limit Reached"}}
        )
        with pytest.raises(BlockedError):
            search(MojeekProvider())


@pytest.mark.parametrize(("provider", "host", "path", "body"), CASES, ids=IDS)
def test_timeout(provider: SearchProvider, host: str, path: str, body: Any) -> None:
    with respx.mock() as mock:
        mock.get(scheme="https", host=pinned(host)).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            search(provider)


def test_brave_terms_are_recorded() -> None:
    meta = BraveProvider().meta
    assert meta.storage == "transient"
    assert BraveProvider.results_storable is False
    assert meta.key_required and meta.api_key_env == "BRAVE_API_KEY"


def test_brave_results_never_reach_the_disk_cache(tmp_path: Path) -> None:
    cache_path = tmp_path / "cache.db"
    cache = ResponseCache(cache_path)

    async def main() -> None:
        async with Gateway(resolver=source_resolver(), clock=FakeClock(), cache=cache) as gateway:
            provider = BraveProvider()
            policy = provider.meta.policy()
            assert policy is not None
            http = gateway.for_source(policy, api_key=KEY, audit=MemoryAuditSink())
            await provider.search("site:example.com", http)

    with respx.mock() as mock:
        mock.get(scheme="https", host=pinned("api.search.brave.com")).respond(json=BRAVE_BODY)
        asyncio.run(main())
    with sqlite3.connect(cache_path) as raw:
        tables = [
            row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type='table'")
        ]
        rows = [row for table in tables for row in raw.execute(f"SELECT * FROM {table}")]
    assert rows == []
