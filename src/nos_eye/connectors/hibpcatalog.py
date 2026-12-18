"""Have I Been Pwned breach catalog: known breaches of the service on a domain.

This answers "was the organization's own service breached?". It reads HIBP's
public breach catalog, which needs no key and holds no personal data: only
the breach name, dates, the number of affected addresses, and the types of
data exposed. Data from HIBP is licensed CC BY 4.0 and findings name it.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import date
from urllib.parse import quote

from nos_eye.connectors.base import (
    Connector,
    ConnectorMeta,
    Context,
    NewFinding,
    Result,
    check_status,
    ref,
)
from nos_eye.connectors.hibp import HOST
from nos_eye.connectors.hibpmodel import breach_record, trusted
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.limiter import Rate

MAX_BREACHES = 200


class HibpCatalogConnector(Connector):
    meta = ConnectorMeta(
        name="hibp-catalog",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset(),
        hosts=frozenset({HOST}),
        # The catalog has no documented limit; nos-eye stays at the lowest plan's rate.
        rate=Rate(1, per_seconds=6),
        api_key_env=None,
        key_required=False,
        storage="allowed",
        commercial_use="allowed",
        terms_url="https://haveibeenpwned.com/API/v3#AcceptableUse",
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        response = await http.get(
            f"https://{HOST}/api/v3/breaches",
            params={"Domain": entity.normalized},
            headers={"accept": "application/json"},
        )
        check_status(response)
        body = response.json()
        if not isinstance(body, list):
            raise MalformedResponseError("HIBP returned JSON in an unexpected shape.", host=HOST)
        findings = []
        now = ctx.clock.now()
        for item in body[:MAX_BREACHES]:
            data = breach_record(item)
            name = str(data["name"])
            is_trusted = trusted(item)
            findings.append(
                NewFinding(
                    subject=ref(entity),
                    kind="service_breach",
                    data=data,
                    evidence_url=f"https://{HOST}/api/v3/breach/{quote(name, safe='')}",
                    fetched_at=now,
                    confidence=Confidence.CONFIRMED if is_trusted else Confidence.WEAK,
                    confidence_reason=(
                        "Have I Been Pwned lists a breach of the service on this domain "
                        "(data from haveibeenpwned.com, CC BY 4.0)."
                        if is_trusted
                        else "Have I Been Pwned lists this breach, but marks it as unverified "
                        "or fabricated (data from haveibeenpwned.com, CC BY 4.0)."
                    ),
                )
            )
        if not findings:
            yield Result(
                Outcome.NOT_FOUND,
                message="HIBP's catalog lists no breach of a service on this domain.",
            )
            return
        yield Result(Outcome.FOUND, tuple(findings))
