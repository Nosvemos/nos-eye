"""GitLab.com: whether an account has a given username.

The public users API is asked for an exact username. Only the username, the
numeric id, the account state, and the profile URL are kept. The display name
and avatar are personal details and are not stored.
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
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.limiter import Rate

HOST = "gitlab.com"
URL = f"https://{HOST}/api/v4/users"
# GitLab usernames: letters, digits, '_', '.', and '-'; not starting with a special character.
USERNAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$")


class GitLabConnector(Connector):
    meta = ConnectorMeta(
        name="gitlab",
        accepts=frozenset({EntityType.USERNAME}),
        produces=frozenset({EntityType.ACCOUNT}),
        hosts=frozenset({HOST}),
        rate=Rate(1, per_seconds=60),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="allowed",
        terms_url="https://handbook.gitlab.com/handbook/legal/api-terms/",
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        name = username_of(entity)
        if not USERNAME.match(name):
            yield Result(Outcome.SKIPPED, message="GitLab does not allow this username.")
            return
        http = ctx.require_http()
        response = await http.get(URL, params={"username": name})
        check_status(response)
        body = response.json()
        if not isinstance(body, list):
            raise _malformed()
        if not body:
            yield Result(Outcome.NOT_FOUND, message="GitLab has no account with this name.")
            return
        user = body[0]
        if not isinstance(user, dict) or not isinstance(user.get("username"), str):
            raise _malformed()
        if user["username"].lower() != name.lower():
            raise MalformedResponseError("GitLab answered for a different account.", host=HOST)
        url = user.get("web_url")
        account = EntityRef.maybe(EntityType.ACCOUNT, url)
        if not isinstance(url, str) or account is None or not url.startswith(f"https://{HOST}/"):
            raise MalformedResponseError("GitLab returned an unexpected profile URL.", host=HOST)
        data: dict[str, JsonValue] = {"username": user["username"], "web_url": url}
        if isinstance(user.get("id"), int) and not isinstance(user.get("id"), bool):
            data["id"] = user["id"]
        if isinstance(user.get("state"), str):
            data["state"] = user["state"]
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=ref(entity),
                    kind="gitlab_account",
                    data=data,
                    evidence_url=url,
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.CONFIRMED,
                    confidence_reason=(
                        "GitLab's API returned this account. The same name does not mean "
                        "the same person."
                    ),
                    links=(Link("has_account", account),),
                ),
            ),
        )


def _malformed() -> MalformedResponseError:
    return MalformedResponseError("GitLab returned JSON in an unexpected shape.", host=HOST)
