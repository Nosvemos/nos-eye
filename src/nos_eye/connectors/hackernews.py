"""Hacker News: whether an account has a given username.

The official Firebase API answers ``null`` for a name that has no account.
Only the id, the creation date, and the karma are kept; the free-text "about"
field can hold personal details and is not stored.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from datetime import UTC, date, datetime
from urllib.parse import quote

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
    username_of,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.limiter import Rate

HOST = "hacker-news.firebaseio.com"
PROFILE = "https://news.ycombinator.com/user?id="
# Hacker News names: letters, digits, '-' and '_'. Names are case-sensitive.
USERNAME = re.compile(r"^[A-Za-z0-9_-]{2,15}$")


class HackerNewsConnector(Connector):
    meta = ConnectorMeta(
        name="hackernews",
        accepts=frozenset({EntityType.USERNAME}),
        produces=frozenset({EntityType.ACCOUNT}),
        hosts=frozenset({HOST}),
        rate=Rate(2, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="not_stated",
        terms_url="https://github.com/HackerNews/API",
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        name = username_of(entity)
        if not USERNAME.match(name):
            yield Result(Outcome.SKIPPED, message="Hacker News does not allow this username.")
            return
        http = ctx.require_http()
        response = await http.get(f"https://{HOST}/v0/user/{quote(name)}.json")
        check_status(response)
        body = response.json()
        if body is None:
            yield Result(Outcome.NOT_FOUND, message="Hacker News has no account with this name.")
            return
        if not isinstance(body, dict) or body.get("id") != name:
            raise MalformedResponseError(
                "Hacker News returned JSON in an unexpected shape.", host=HOST
            )
        url = PROFILE + quote(name)
        data: dict[str, JsonValue] = {"id": name, "profile_url": url}
        created = body.get("created")
        if isinstance(created, int) and not isinstance(created, bool):
            data["created_at"] = datetime.fromtimestamp(created, UTC).isoformat()
        karma = body.get("karma")
        if isinstance(karma, int) and not isinstance(karma, bool):
            data["karma"] = karma
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=ref(entity),
                    kind="hackernews_account",
                    data=data,
                    evidence_url=url,
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.CONFIRMED,
                    confidence_reason=(
                        "The Hacker News API returned this account. The same name does not "
                        "mean the same person."
                    ),
                    links=(Link("has_account", EntityRef.of(EntityType.ACCOUNT, url)),),
                ),
            ),
        )
