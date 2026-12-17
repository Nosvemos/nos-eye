"""Mojeek Search API (docs/sources.md, "Mojeek Search API")."""

from __future__ import annotations

from datetime import date

from nos_eye.connectors.base import ConnectorMeta, check_status
from nos_eye.dorks.providers.base import MAX_RESULTS, SearchHit, SearchProvider, hit_from
from nos_eye.net.errors import BlockedError, MalformedResponseError
from nos_eye.net.gateway import SourceHttp
from nos_eye.net.limiter import Rate

HOST = "api.mojeek.com"
KEY_ENV = "MOJEEK_API_KEY"


class MojeekProvider(SearchProvider):
    meta = ConnectorMeta(
        name="mojeek",
        accepts=frozenset(),
        produces=frozenset(),
        hosts=frozenset({HOST}),
        rate=Rate(1, per_seconds=1),
        api_key_env=KEY_ENV,
        key_required=True,
        # Without storage rights the terms allow at most a one-hour cache.
        storage="transient",
        commercial_use="allowed",
        terms_url="https://www.mojeek.com/about/legal/api-terms.html",
        terms_checked_on=date(2026, 12, 18),
    )
    # https://docs.mojeek.com/search-operators
    operators = frozenset({"site:", "intitle:", "inurl:", "intext:", "inanchor:", "-", '"'})
    results_storable = True
    storage_note = (
        "Mojeek results are saved only with --save, which needs a Mojeek plan with storage rights."
    )

    async def search(self, query: str, http: SourceHttp) -> list[SearchHit]:
        if not http.api_key:
            raise ValueError("MOJEEK_API_KEY is required.")
        response = await http.get(
            f"https://{HOST}/search",
            params={"q": query, "api_key": http.api_key, "fmt": "json", "t": str(MAX_RESULTS)},
        )
        check_status(response)
        body = response.json()
        inner = body.get("response") if isinstance(body, dict) else None
        if not isinstance(inner, dict):
            raise MalformedResponseError("Mojeek returned JSON in an unexpected shape.", host=HOST)
        status = inner.get("status")
        if isinstance(status, str) and status.startswith("ERROR"):
            message = status.removeprefix("ERROR:").strip() or "unknown error"
            if "limit" in message.lower():
                raise BlockedError(f"Mojeek refused the query: {message}.", host=HOST, status=200)
            raise MalformedResponseError(f"Mojeek reported an error: {message}.", host=HOST)
        results = inner.get("results", [])
        if not isinstance(results, list):
            raise MalformedResponseError(
                "Mojeek returned results in an unexpected shape.", host=HOST
            )
        return [
            hit_from(item, url_key="url", title_key="title", snippet_key="desc", host=HOST)
            for item in results[:MAX_RESULTS]
        ]
