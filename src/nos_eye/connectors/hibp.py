"""Have I Been Pwned: names of known breaches that include an email address.

Only the breach's name, title, domain, dates, size, flags, and the types of
data it exposed are stored, as PLAN.md section 7 requires. No breached data
is downloaded or searched.
Data from HIBP is licensed CC BY 4.0 and reports name it as the source.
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
from nos_eye.connectors.hibpmodel import breach_record, trusted
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError
from nos_eye.net.limiter import Rate

HOST = "haveibeenpwned.com"
KEY_ENV = "HIBP_API_KEY"
BREACH_URL = f"https://{HOST}/api/v3/breach/"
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
            data = breach_record(item)
            is_trusted = trusted(item)
            findings.append(
                NewFinding(
                    subject=ref(entity),
                    kind="breach",
                    data=data,
                    evidence_url=f"{BREACH_URL}{quote(str(data['name']), safe='')}",
                    fetched_at=now,
                    confidence=Confidence.CONFIRMED if is_trusted else Confidence.WEAK,
                    confidence_reason=(
                        "Have I Been Pwned lists this address in the breach "
                        "(data from haveibeenpwned.com, CC BY 4.0)."
                        if is_trusted
                        else "Have I Been Pwned lists this address, but marks the breach "
                        "as unverified or fabricated (data from haveibeenpwned.com, CC BY 4.0)."
                    ),
                )
            )
        if not findings:
            yield Result(Outcome.NOT_FOUND, message="HIBP returned no breaches.")
            return
        yield Result(Outcome.FOUND, tuple(findings))
