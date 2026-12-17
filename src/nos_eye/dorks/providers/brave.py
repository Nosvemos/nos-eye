"""Brave Search API (docs/sources.md, "Brave Search API")."""

from __future__ import annotations

from datetime import date

from nos_eye.connectors.base import ConnectorMeta, check_status
from nos_eye.dorks.providers.base import MAX_RESULTS, SearchHit, SearchProvider, hit_from
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.gateway import SourceHttp
from nos_eye.net.limiter import Rate

HOST = "api.search.brave.com"
KEY_ENV = "BRAVE_API_KEY"


class BraveProvider(SearchProvider):
    meta = ConnectorMeta(
        name="brave",
        accepts=frozenset(),
        produces=frozenset(),
        hosts=frozenset({HOST}),
        rate=Rate(1, per_seconds=1),
        api_key_env=KEY_ENV,
        key_required=True,
        # The terms forbid storing or caching results.
        storage="transient",
        commercial_use="allowed",
        terms_url="https://api-dashboard.search.brave.com/terms-of-service",
        terms_checked_on=date(2026, 12, 18),
    )
    # https://search.brave.com/help/operators
    operators = frozenset(
        {"site:", "filetype:", "ext:", "intitle:", "inbody:", "inpage:", "-", '"', "OR"}
    )
    results_storable = False
    storage_note = "Brave's terms forbid storing results, so they are shown once and not saved."

    async def search(self, query: str, http: SourceHttp) -> list[SearchHit]:
        if not http.api_key:
            raise ValueError("BRAVE_API_KEY is required.")
        response = await http.get(
            f"https://{HOST}/res/v1/web/search",
            params={"q": query, "count": str(MAX_RESULTS), "text_decorations": "false"},
            headers={"accept": "application/json", "x-subscription-token": http.api_key},
        )
        check_status(response)
        body = response.json()
        if not isinstance(body, dict):
            raise MalformedResponseError("Brave returned JSON in an unexpected shape.", host=HOST)
        web = body.get("web")
        if web is None:
            return []
        results = web.get("results") if isinstance(web, dict) else None
        if not isinstance(results, list):
            raise MalformedResponseError(
                "Brave returned results in an unexpected shape.", host=HOST
            )
        return [
            hit_from(item, url_key="url", title_key="title", snippet_key="description", host=HOST)
            for item in results[:MAX_RESULTS]
        ]
