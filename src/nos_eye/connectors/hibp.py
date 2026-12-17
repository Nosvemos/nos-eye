"""Have I Been Pwned: names of known breaches that include an email address.

Only the breach name, its date, and the types of data it exposed are stored,
as PLAN.md section 7 requires. No breached data is downloaded or searched.
Data from HIBP is licensed CC BY 4.0 and reports name it as the source.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import date
from urllib.parse import quote

from pydantic import JsonValue

from nos_eye.connectors.base import (
    Connector,
    ConnectorMeta,
    Context,
    NewFinding,
    Result,
    check_status,
    ref,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError
from nos_eye.net.limiter import Rate

HOST = "haveibeenpwned.com"
KEY_ENV = "HIBP_API_KEY"
SOURCE_URL = "https://haveibeenpwned.com/"
MAX_BREACHES = 500


class HibpConnector(Connector):
    meta = ConnectorMeta(
        name="hibp",
        accepts=frozenset({EntityType.EMAIL}),
        produces=frozenset(),
        hosts=frozenset({HOST}),
        # The limit depends on the subscription; 10 per minute is the lowest plan.
        rate=Rate(1, per_seconds=6),
        api_key_env=KEY_ENV,
        key_required=True,
        storage="allowed",
        commercial_use="allowed",
        terms_url="https://haveibeenpwned.com/API/v3#AcceptableUse",
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        if not http.api_key:  # pragma: no cover - the engine skips before this
            yield Result(Outcome.SKIPPED, message=f"Set {KEY_ENV} to use hibp.")
            return
        address = quote(entity.normalized, safe="")
        response = await http.get(
            f"https://{HOST}/api/v3/breachedaccount/{address}",
            params={"truncateResponse": "false"},
            headers={"hibp-api-key": http.api_key, "accept": "application/json"},
        )
        if response.status == 404:
            yield Result(
                Outcome.NOT_FOUND,
                message=(
                    "HIBP has no publicly disclosable breach for this address. "
                    "That does not prove it was never in one."
                ),
            )
            return
        if response.status == 401:
            raise BlockedError(f"HIBP rejected the key in {KEY_ENV}.", host=HOST, status=401)
        check_status(response)
        body = response.json()
        if not isinstance(body, list):
            raise MalformedResponseError("HIBP returned JSON in an unexpected shape.", host=HOST)
        findings = []
        now = ctx.clock.now()
        for item in body[:MAX_BREACHES]:
            if not isinstance(item, dict) or not isinstance(item.get("Name"), str):
                raise MalformedResponseError("HIBP returned a breach without a name.", host=HOST)
            classes = item.get("DataClasses")
            data: dict[str, JsonValue] = {
                "name": item["Name"][:200],
                "breach_date": item["BreachDate"]
                if isinstance(item.get("BreachDate"), str)
                else None,
                "data_classes": [str(c)[:100] for c in classes]
                if isinstance(classes, list)
                else [],
            }
            trusted = item.get("IsVerified") is not False and item.get("IsFabricated") is not True
            findings.append(
                NewFinding(
                    subject=ref(entity),
                    kind="breach",
                    data=data,
                    evidence_url=SOURCE_URL,
                    fetched_at=now,
                    confidence=Confidence.CONFIRMED if trusted else Confidence.WEAK,
                    confidence_reason=(
                        "Have I Been Pwned lists this address in the breach "
                        "(data from haveibeenpwned.com, CC BY 4.0)."
                        if trusted
                        else "Have I Been Pwned lists this address, but marks the breach "
                        "as unverified or fabricated (data from haveibeenpwned.com, CC BY 4.0)."
                    ),
                )
            )
        if not findings:
            yield Result(Outcome.NOT_FOUND, message="HIBP returned no breaches.")
            return
        yield Result(Outcome.FOUND, tuple(findings))
