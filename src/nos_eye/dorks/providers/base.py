"""What a search provider is. Providers reach the network only through SourceHttp."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from nos_eye.connectors.base import ConnectorMeta
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.gateway import SourceHttp

MAX_RESULTS = 20
_TEXT_LIMIT = 500


@dataclass(frozen=True)
class SearchHit:
    title: str
    url: str
    snippet: str


class SearchProvider(ABC):
    """One search API.

    `operators` lists the query syntax the provider documents. A dork that
    needs anything else is skipped, never sent with the operator dropped.
    `results_storable` says whether the terms allow keeping results; when it
    is False, results are shown once and never written to the database.
    """

    meta: ConnectorMeta
    operators: frozenset[str]
    results_storable: bool
    storage_note: str

    @abstractmethod
    async def search(self, query: str, http: SourceHttp) -> list[SearchHit]: ...

    def unsupported(self, used: set[str]) -> list[str]:
        return sorted(used - self.operators)


def clip(value: object) -> str:
    return str(value)[:_TEXT_LIMIT] if value is not None else ""


def hit_from(
    item: object, *, url_key: str, title_key: str, snippet_key: str, host: str
) -> SearchHit:
    if not isinstance(item, dict):
        raise MalformedResponseError("A search result is not an object.", host=host)
    url = item.get(url_key)
    if not isinstance(url, str) or not url.startswith(("https://", "http://")):
        raise MalformedResponseError("A search result has no web address.", host=host)
    return SearchHit(
        title=clip(item.get(title_key)), url=url[:2000], snippet=clip(item.get(snippet_key))
    )
