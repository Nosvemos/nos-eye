"""GitHub: whether a user or organization account has a given name.

Only public account facts are kept: the login, account type, profile URL,
creation date, and the number of public repositories. Name, location, email,
company, and biography are personal details and are not stored.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from datetime import date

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
from nos_eye.net.errors import BlockedError, MalformedResponseError
from nos_eye.net.limiter import Rate

HOST = "api.github.com"
TOKEN_ENV = "GITHUB_TOKEN"
API_VERSION = "2022-11-28"
# GitHub's rule for user and organization names.
LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
_KEPT = ("login", "id", "type", "html_url", "created_at", "updated_at", "public_repos")


class GitHubConnector(Connector):
    meta = ConnectorMeta(
        name="github",
        accepts=frozenset({EntityType.USERNAME}),
        produces=frozenset({EntityType.ACCOUNT}),
        hosts=frozenset({HOST}),
        rate=Rate(1, per_seconds=1),
        api_key_env=TOKEN_ENV,
        key_required=False,
        storage="allowed",
        commercial_use="allowed",
        terms_url="https://docs.github.com/en/site-policy/github-terms/github-terms-of-service",
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        login = username_of(entity)
        if not LOGIN.match(login):
            yield Result(Outcome.SKIPPED, message="GitHub does not allow this username.")
            return
        http = ctx.require_http()
        headers = {"accept": "application/vnd.github+json", "x-github-api-version": API_VERSION}
        if http.api_key:
            headers["authorization"] = f"Bearer {http.api_key}"
        response = await http.get(f"https://{HOST}/users/{login}", headers=headers)
        if response.status == 404:
            yield Result(Outcome.NOT_FOUND, message="GitHub has no account with this name.")
            return
        if response.status in (403, 429) and response.headers.get("x-ratelimit-remaining") == "0":
            raise BlockedError(
                "GitHub's hourly limit is used up; set GITHUB_TOKEN for a higher limit.",
                host=HOST,
                status=response.status,
            )
        check_status(response)
        body = response.json()
        if not isinstance(body, dict) or not isinstance(body.get("login"), str):
            raise MalformedResponseError("GitHub returned JSON in an unexpected shape.", host=HOST)
        if body["login"].lower() != login.lower():
            raise MalformedResponseError("GitHub answered for a different account.", host=HOST)
        data: dict[str, JsonValue] = {
            key: body[key]
            for key in _KEPT
            if isinstance(body.get(key), str | int) and not isinstance(body.get(key), bool)
        }
        url = data.get("html_url")
        account = EntityRef.maybe(EntityType.ACCOUNT, url)
        if not isinstance(url, str) or account is None or not url.startswith("https://github.com/"):
            raise MalformedResponseError("GitHub returned an unexpected profile URL.", host=HOST)
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=ref(entity),
                    kind="github_account",
                    data=data,
                    evidence_url=url,
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.CONFIRMED,
                    confidence_reason=(
                        "GitHub's API returned this account. The same name does not mean "
                        "the same person."
                    ),
                    links=(Link("has_account", account),),
                ),
            ),
        )
