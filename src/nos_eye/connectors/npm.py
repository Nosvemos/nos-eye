"""npm: the packages a username maintains on the public npm registry.

The registry search is asked for packages with this maintainer, and only the
packages whose maintainer list really holds the name are kept. Maintainer and
publisher email addresses are in the answer but are never stored; a package's
name, version, date, and page are kept.

A user who exists but maintains no package cannot be told apart from a name
that does not exist, so both are `not_found` "no packages".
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

HOST = "registry.npmjs.org"
PROFILE = "https://www.npmjs.com/~"
PACKAGE = "https://www.npmjs.com/package/"
# npm user names are lower case: letters, digits, '-', '.', and '_'.
USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,213}$")
PAGE_SIZE = 100


class NpmConnector(Connector):
    meta = ConnectorMeta(
        name="npm",
        accepts=frozenset({EntityType.USERNAME}),
        produces=frozenset({EntityType.ACCOUNT}),
        hosts=frozenset({HOST}),
        rate=Rate(1, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="allowed",
        terms_url="https://docs.npmjs.com/policies/open-source-terms",
        terms_checked_on=date(2026, 12, 19),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        name = username_of(entity)
        if not USERNAME.match(name):
            yield Result(Outcome.SKIPPED, message="npm does not allow this username.")
            return
        http = ctx.require_http()
        response = await http.get(
            f"https://{HOST}/-/v1/search",
            params={"text": f"maintainer:{name}", "size": str(PAGE_SIZE)},
        )
        check_status(response)
        body = response.json()
        if not isinstance(body, dict) or not isinstance(body.get("objects"), list):
            raise _malformed()
        packages: list[JsonValue] = []
        for item in body["objects"]:
            package = item.get("package") if isinstance(item, dict) else None
            if not isinstance(package, dict) or not isinstance(package.get("name"), str):
                raise _malformed()
            if _maintains(package, name):
                packages.append(_package(package))
        if not packages:
            yield Result(
                Outcome.NOT_FOUND, message="npm lists no packages maintained by this name."
            )
            return
        url = PROFILE + quote(name)
        data: dict[str, JsonValue] = {"username": name, "profile_url": url, "packages": packages}
        total = body.get("total")
        if isinstance(total, int) and not isinstance(total, bool) and total > len(body["objects"]):
            data["search_total"] = total
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=ref(entity),
                    kind="npm_packages",
                    data=data,
                    evidence_url=url,
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.CONFIRMED,
                    confidence_reason=(
                        "The npm registry lists these packages with this maintainer. The same "
                        "name does not mean the same person."
                    ),
                    links=(Link("has_account", EntityRef.of(EntityType.ACCOUNT, url)),),
                ),
            ),
        )


def _maintains(package: dict[str, object], name: str) -> bool:
    maintainers = package.get("maintainers")
    if not isinstance(maintainers, list):
        return False
    return any(
        isinstance(maintainer, dict) and maintainer.get("username") == name
        for maintainer in maintainers
    )


def _package(package: dict[str, object]) -> dict[str, JsonValue]:
    name = str(package["name"])
    kept: dict[str, JsonValue] = {"name": name, "url": PACKAGE + quote(name, safe="@/")}
    for key in ("version", "date"):
        value = package.get(key)
        if isinstance(value, str):
            kept[key] = value
    return kept


def _malformed() -> MalformedResponseError:
    return MalformedResponseError(
        "The npm registry returned JSON in an unexpected shape.", host=HOST
    )
