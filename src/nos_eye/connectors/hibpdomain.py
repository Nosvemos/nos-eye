"""Have I Been Pwned domain search: which addresses on your own domain are exposed.

These are early-warning checks for an organization's own domain:

- `hibp-domain` lists the addresses on the domain that appear in breaches,
  with the breach names.
- `hibp-stealer` lists the addresses on the domain that appear in infostealer
  logs, with the websites their credentials were captured for.

Both run only on a domain marked authorized in the case scope, and HIBP
itself answers only for a domain verified in the key owner's HIBP dashboard.
HIBP returns no passwords, and nos-eye stores only the part of each address
before the @ and the breach or website names. No leaked data is downloaded.
"""

from __future__ import annotations

from collections import Counter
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
from nos_eye.net.gateway import Response
from nos_eye.net.limiter import Rate

MAX_ACCOUNTS = 2000
MAX_NAMES = 200
TERMS_URL = "https://haveibeenpwned.com/API/v3#AcceptableUse"


def _aliases(body: object, *, what: str) -> dict[str, list[str]]:
    """The `{alias: [names]}` object both domain searches return, checked."""
    if not isinstance(body, dict):
        raise MalformedResponseError("HIBP returned JSON in an unexpected shape.", host=HOST)
    out: dict[str, list[str]] = {}
    for alias, names in body.items():
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            raise MalformedResponseError(f"HIBP returned {what} in an unexpected shape.", host=HOST)
        out[str(alias)[:200]] = [str(n)[:200] for n in names[:MAX_NAMES]]
    return out


def _refused(response: Response, hint: str) -> None:
    if response.status == 401:
        raise BlockedError(f"HIBP rejected the key in {KEY_ENV}.", host=HOST, status=401)
    if response.status == 403:
        raise BlockedError(f"HIBP refused the domain search (403). {hint}", host=HOST, status=403)


def _finding(
    entity: Entity,
    ctx: Context,
    *,
    kind: str,
    field: str,
    aliases: dict[str, list[str]],
    url: str,
    reason: str,
) -> NewFinding:
    totals: Counter[str] = Counter(name for names in aliases.values() for name in names)
    shown = sorted(aliases.items())[:MAX_ACCOUNTS]
    data: dict[str, JsonValue] = {
        "accounts": len(aliases),
        field: dict[str, JsonValue](totals.most_common(MAX_NAMES)),
        "aliases": [{"alias": alias, field: list[JsonValue](names)} for alias, names in shown],
        "truncated": len(aliases) > MAX_ACCOUNTS,
    }
    return NewFinding(
        subject=ref(entity),
        kind=kind,
        data=data,
        evidence_url=url,
        fetched_at=ctx.clock.now(),
        confidence=Confidence.CONFIRMED,
        confidence_reason=f"{reason} (data from haveibeenpwned.com, CC BY 4.0).",
    )


class HibpDomainConnector(Connector):
    meta = ConnectorMeta(
        name="hibp-domain",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset(),
        hosts=frozenset({HOST}),
        # No formal limit; HIBP asks for infrequent queries, so one every minute.
        rate=Rate(1, per_seconds=60),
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
        url = f"https://{HOST}/api/v3/breacheddomain/{quote(entity.normalized, safe='')}"
        response = await http.get(
            url,
            headers={"hibp-api-key": http.api_key or "", "accept": "application/json"},
        )
        if response.status == 404:
            yield Result(
                Outcome.NOT_FOUND,
                message="HIBP has no breached address on this domain.",
            )
            return
        _refused(
            response,
            "Verify the domain in your HIBP dashboard, and check that the subscription "
            "covers its size.",
        )
        check_status(response)
        aliases = _aliases(response.json(), what="a breached address")
        if not aliases:
            yield Result(Outcome.NOT_FOUND, message="HIBP returned no breached address.")
            return
        finding = _finding(
            entity,
            ctx,
            kind="breached_accounts",
            field="breaches",
            aliases=aliases,
            url=url,
            reason="Have I Been Pwned's search of this verified domain lists these addresses",
        )
        yield Result(Outcome.FOUND, (finding,))


class HibpStealerConnector(Connector):
    meta = ConnectorMeta(
        name="hibp-stealer",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset(),
        hosts=frozenset({HOST}),
        # A separate, lower limit than the plan's; HIBP does not publish the number.
        rate=Rate(1, per_seconds=60),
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
        url = f"https://{HOST}/api/v3/stealerlogsbyemaildomain/{quote(entity.normalized, safe='')}"
        response = await http.get(
            url,
            headers={"hibp-api-key": http.api_key or "", "accept": "application/json"},
        )
        if response.status == 404:
            yield Result(
                Outcome.NOT_FOUND,
                message="HIBP has no infostealer log entry for addresses on this domain.",
            )
            return
        _refused(
            response,
            "Stealer log searches need a Pro subscription and a domain verified in your "
            "HIBP dashboard.",
        )
        check_status(response)
        aliases = _aliases(response.json(), what="a stealer log entry")
        if not aliases:
            yield Result(Outcome.NOT_FOUND, message="HIBP returned no stealer log entry.")
            return
        finding = _finding(
            entity,
            ctx,
            kind="stealer_log_accounts",
            field="websites",
            aliases=aliases,
            url=url,
            reason=(
                "Have I Been Pwned's stealer logs list these addresses on this verified "
                "domain, with the websites their credentials were captured for"
            ),
        )
        yield Result(Outcome.FOUND, (finding,))
