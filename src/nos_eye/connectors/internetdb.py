"""Shodan InternetDB: open ports and tags that Shodan saw on an IP address.

Shodan collected the data; nos-eye only reads it. It is updated weekly, and its
free use is limited to non-commercial purposes.
"""

from __future__ import annotations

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
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.limiter import Rate

HOST = "internetdb.shodan.io"
_LISTS = ("ports", "cpes", "hostnames", "tags", "vulns")


class InternetDbConnector(Connector):
    meta = ConnectorMeta(
        name="internetdb",
        accepts=frozenset({EntityType.IP}),
        produces=frozenset({EntityType.HOST}),
        hosts=frozenset({HOST}),
        rate=Rate(1, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="forbidden",
        terms_url="https://internetdb.shodan.io/",
        terms_checked_on=date(2026, 12, 17),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        response = await http.get(f"https://{HOST}/{entity.normalized}")
        if response.status == 404:
            yield Result(Outcome.NOT_FOUND, message="Shodan InternetDB has no data for this IP.")
            return
        check_status(response)
        body = response.json()
        if not isinstance(body, dict) or not all(
            isinstance(body.get(key, []), list) for key in _LISTS
        ):
            raise MalformedResponseError(
                "Shodan InternetDB returned JSON in an unexpected shape.", host=HOST
            )
        data: dict[str, JsonValue] = {key: list[JsonValue](body.get(key, [])) for key in _LISTS}
        subject = ref(entity)
        links = []
        for name in data["hostnames"]:  # type: ignore[union-attr]
            host = EntityRef.maybe(EntityType.HOST, name)
            if host is not None:
                links.append(Link("reverse_hostname", host))
        finding = NewFinding(
            subject=subject,
            kind="internetdb",
            data=data,
            evidence_url=response.url,
            fetched_at=ctx.clock.now(),
            confidence=Confidence.WEAK,
            confidence_reason="Collected by Shodan, updated weekly; not observed by nos-eye",
            links=tuple(links),
        )
        yield Result(Outcome.FOUND, (finding,))
