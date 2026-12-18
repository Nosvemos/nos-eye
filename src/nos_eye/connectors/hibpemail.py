"""Have I Been Pwned checks of one email address beyond its breaches.

- `hibp-pastes` lists the public pastes HIBP has seen the address in. Only the
  paste site, title, date, and how many addresses the paste held are kept:
  never the paste's id or link, so nos-eye never points at the leaked text.
- `hibp-stealer-email` lists the websites an infostealer captured the
  address's credentials for. HIBP answers only when the address's domain is
  verified in the key owner's dashboard, and nos-eye runs it only when that
  domain is marked authorized in the case scope. HIBP returns no passwords.

Data from HIBP is licensed CC BY 4.0 and findings name it as the source.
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
from nos_eye.connectors.hibp import HOST, KEY_ENV
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError
from nos_eye.net.limiter import Rate

MAX_PASTES = 200
MAX_WEBSITES = 500
TERMS_URL = "https://haveibeenpwned.com/API/v3#AcceptableUse"


def _text(item: dict[str, object], key: str, limit: int = 200) -> str | None:
    value = item.get(key)
    return value[:limit] if isinstance(value, str) else None


class HibpPastesConnector(Connector):
    meta = ConnectorMeta(
        name="hibp-pastes",
        accepts=frozenset({EntityType.EMAIL}),
        produces=frozenset(),
        hosts=frozenset({HOST}),
        # The limit depends on the subscription; 10 per minute is the lowest plan.
        rate=Rate(1, per_seconds=6),
        api_key_env=KEY_ENV,
        key_required=True,
        storage="allowed",
        commercial_use="allowed",
        terms_url=TERMS_URL,
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        url = f"https://{HOST}/api/v3/pasteaccount/{quote(entity.normalized, safe='')}"
        response = await http.get(
            url,
            headers={"hibp-api-key": http.api_key or "", "accept": "application/json"},
        )
        if response.status == 404:
            yield Result(
                Outcome.NOT_FOUND,
                message=(
                    "HIBP has seen this address in no public paste. "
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
        for item in body[:MAX_PASTES]:
            if not isinstance(item, dict) or not isinstance(item.get("Source"), str):
                raise MalformedResponseError("HIBP returned a paste without a source.", host=HOST)
            count = item.get("EmailCount")
            data: dict[str, JsonValue] = {
                "site": item["Source"][:100],
                "title": _text(item, "Title"),
                "date": _text(item, "Date", 40),
                "addresses_in_paste": count
                if isinstance(count, int) and not isinstance(count, bool)
                else None,
            }
            findings.append(
                NewFinding(
                    subject=ref(entity),
                    kind="paste",
                    data=data,
                    evidence_url=url,
                    fetched_at=now,
                    confidence=Confidence.CONFIRMED,
                    confidence_reason=(
                        "Have I Been Pwned found this address in a public paste "
                        "(data from haveibeenpwned.com, CC BY 4.0)."
                    ),
                )
            )
        if not findings:
            yield Result(Outcome.NOT_FOUND, message="HIBP returned no paste.")
            return
        yield Result(Outcome.FOUND, tuple(findings))


class HibpStealerEmailConnector(Connector):
    meta = ConnectorMeta(
        name="hibp-stealer-email",
        accepts=frozenset({EntityType.EMAIL}),
        produces=frozenset(),
        hosts=frozenset({HOST}),
        rate=Rate(1, per_seconds=6),
        api_key_env=KEY_ENV,
        key_required=True,
        storage="allowed",
        commercial_use="allowed",
        terms_url=TERMS_URL,
        terms_checked_on=date(2026, 12, 18),
        needs_authorization=True,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        url = f"https://{HOST}/api/v3/stealerlogsbyemail/{quote(entity.normalized, safe='')}"
        response = await http.get(
            url,
            headers={"hibp-api-key": http.api_key or "", "accept": "application/json"},
        )
        if response.status == 404:
            yield Result(
                Outcome.NOT_FOUND,
                message="HIBP has no infostealer log entry for this address.",
            )
            return
        if response.status == 401:
            raise BlockedError(f"HIBP rejected the key in {KEY_ENV}.", host=HOST, status=401)
        if response.status == 403:
            raise BlockedError(
                "HIBP refused the stealer log search (403). It needs a Pro subscription and "
                "the address's domain verified in your HIBP dashboard.",
                host=HOST,
                status=403,
            )
        check_status(response)
        body = response.json()
        if not isinstance(body, list) or not all(isinstance(item, str) for item in body):
            raise MalformedResponseError("HIBP returned JSON in an unexpected shape.", host=HOST)
        if not body:
            yield Result(Outcome.NOT_FOUND, message="HIBP returned no stealer log entry.")
            return
        websites = sorted({str(site)[:200] for site in body})
        finding = NewFinding(
            subject=ref(entity),
            kind="stealer_log_websites",
            data={
                "count": len(websites),
                "websites": list[JsonValue](websites[:MAX_WEBSITES]),
                "truncated": len(websites) > MAX_WEBSITES,
            },
            evidence_url=url,
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=(
                "Have I Been Pwned's stealer logs hold credentials an infostealer captured "
                "for this address on these websites (data from haveibeenpwned.com, CC BY 4.0)."
            ),
        )
        yield Result(Outcome.FOUND, (finding,))
