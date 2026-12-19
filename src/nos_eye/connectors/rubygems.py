"""RubyGems: the gems a username can push on RubyGems.org.

The documented owner endpoint lists every gem the account owns or maintains.
Each gem's name, version, version date, download count, and page are kept;
author names, email addresses, and the rest of the gem metadata are not.

An unknown handle is `404` ("Owner could not be found."); an account that owns
no gem answers an empty list. Both are `not_found`, with different messages.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from datetime import date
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

HOST = "rubygems.org"
PROFILE = "https://rubygems.org/profiles/"
GEM = "https://rubygems.org/gems/"
# RubyGems handles start with a letter, then letters, digits, '_' and '-'.
HANDLE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")
MAX_GEMS = 100


class RubyGemsConnector(Connector):
    meta = ConnectorMeta(
        name="rubygems",
        accepts=frozenset({EntityType.USERNAME}),
        produces=frozenset({EntityType.ACCOUNT}),
        hosts=frozenset({HOST}),
        rate=Rate(2, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="not_stated",
        terms_url="https://rubygems.org/policies/acceptable-use",
        terms_checked_on=date(2026, 12, 19),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        name = username_of(entity)
        if not HANDLE.match(name):
            yield Result(Outcome.SKIPPED, message="RubyGems does not allow this username.")
            return
        http = ctx.require_http()
        response = await http.get(
            f"https://{HOST}/api/v1/owners/{quote(name)}/gems.json",
            headers={"accept": "application/json"},
        )
        if response.status == 404:
            yield Result(Outcome.NOT_FOUND, message="RubyGems has no account with this name.")
            return
        check_status(response)
        body = response.json()
        if not isinstance(body, list):
            raise _malformed()
        gems: list[JsonValue] = []
        for item in body:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                raise _malformed()
            if len(gems) < MAX_GEMS:
                gems.append(_gem(item))
        if not gems:
            yield Result(Outcome.NOT_FOUND, message="The RubyGems account owns no gems.")
            return
        url = PROFILE + quote(name)
        data: dict[str, JsonValue] = {"username": name, "profile_url": url, "gems": gems}
        if len(body) > len(gems):
            data["total"] = len(body)
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=ref(entity),
                    kind="rubygems_gems",
                    data=data,
                    evidence_url=url,
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.CONFIRMED,
                    confidence_reason=(
                        "RubyGems.org lists these gems for this account. The same name does "
                        "not mean the same person."
                    ),
                    links=(Link("has_account", EntityRef.of(EntityType.ACCOUNT, url)),),
                ),
            ),
        )


def _gem(item: dict[str, object]) -> dict[str, JsonValue]:
    name = str(item["name"])
    kept: dict[str, JsonValue] = {"name": name, "url": GEM + quote(name)}
    for key, as_key in (("version", "version"), ("version_created_at", "date")):
        value = item.get(key)
        if isinstance(value, str):
            kept[as_key] = value
    downloads = item.get("downloads")
    if isinstance(downloads, int) and not isinstance(downloads, bool):
        kept["downloads"] = downloads
    return kept


def _malformed() -> MalformedResponseError:
    return MalformedResponseError("RubyGems returned JSON in an unexpected shape.", host=HOST)
