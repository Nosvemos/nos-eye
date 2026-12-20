"""Have I Been Pwned domain search: which addresses on your own domain are exposed.

These are early-warning checks for an organization's own domain:

- `hibp-domain` lists the addresses on the domain that appear in breaches.
  Each breach is joined with HIBP's public breach catalog, so the findings
  say when it happened, what data it exposed, and which addresses had a
  password or other sign-in data exposed: those are the ones to reset first.
- `hibp-stealer` lists the addresses on the domain that appear in infostealer
  logs, with the websites their credentials were captured for.
- `hibp-stealer-customers` counts the accounts whose credentials infostealers
  captured on the domain's own website: customers at risk of account takeover.
  Only the count and the email domains are kept, not the addresses.

All three run only on a domain marked authorized in the case scope, and HIBP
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
from nos_eye.connectors.hibpmodel import catalog
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import BlockedError, GatewayError, MalformedResponseError
from nos_eye.net.gateway import Response
from nos_eye.net.limiter import Rate

MAX_ACCOUNTS = 2000
MAX_NAMES = 200
MAX_EMAIL_DOMAINS = 50
CATALOG_URL = f"https://{HOST}/api/v3/breaches"
# The catalog size is not documented; it holds every breach with its description.
CATALOG_MAX_BYTES = 16 * 1024 * 1024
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
    details: dict[str, dict[str, JsonValue]] | None = None,
) -> NewFinding:
    totals: Counter[str] = Counter(name for names in aliases.values() for name in names)
    shown = sorted(aliases.items())[:MAX_ACCOUNTS]
    rows: list[JsonValue] = []
    for alias, names in shown:
        row: dict[str, JsonValue] = {"alias": alias, field: list[JsonValue](names)}
        if details is not None:
            row["exposes_credentials"] = _exposes_credentials(names, details)
        rows.append(row)
    data: dict[str, JsonValue] = {"accounts": len(aliases)}
    if details is not None:
        data["credential_accounts"] = sum(
            1 for names in aliases.values() if _exposes_credentials(names, details)
        )
        dated = [
            (str(details[name]["breach_date"]), name)
            for name in totals
            if name in details and isinstance(details[name].get("breach_date"), str)
        ]
        latest = max(dated) if dated else None
        data["latest_breach"] = (
            {"name": latest[1], "breach_date": latest[0]} if latest is not None else None
        )
    data[field] = dict[str, JsonValue](totals.most_common(MAX_NAMES))
    data["aliases"] = rows
    data["truncated"] = len(aliases) > MAX_ACCOUNTS
    return NewFinding(
        subject=ref(entity),
        kind=kind,
        data=data,
        evidence_url=url,
        fetched_at=ctx.clock.now(),
        confidence=Confidence.CONFIRMED,
        confidence_reason=f"{reason} (data from haveibeenpwned.com, CC BY 4.0).",
    )


def _exposes_credentials(names: list[str], details: dict[str, dict[str, JsonValue]]) -> bool:
    return any(details.get(name, {}).get("exposes_credentials") is True for name in names)


def _breach_findings(
    entity: Entity,
    ctx: Context,
    *,
    aliases: dict[str, list[str]],
    details: dict[str, dict[str, JsonValue]],
    url: str,
) -> list[NewFinding]:
    """One finding per breach: what it exposed and which addresses on the domain were in it."""
    members: dict[str, list[str]] = {}
    for alias, names in sorted(aliases.items()):
        for name in names:
            members.setdefault(name, []).append(alias)
    ranked = sorted(members.items(), key=lambda item: (-len(item[1]), item[0]))
    findings = []
    now = ctx.clock.now()
    for name, in_breach in ranked[:MAX_NAMES]:
        record = details.get(name)
        # The first fields are what a one-line summary of the finding shows.
        data: dict[str, JsonValue] = {
            "title": name,
            "addresses": len(in_breach),
            "breach_date": None,
        }
        data.update(record if record is not None else {"name": name})
        data["aliases"] = list[JsonValue](in_breach[:MAX_NAMES])
        data["truncated"] = len(in_breach) > MAX_NAMES
        data["in_catalog"] = record is not None
        flags = data.get("flags")
        flags = flags if isinstance(flags, list) else []
        doubtful = record is not None and ("Verified" not in flags or "Fabricated" in flags)
        findings.append(
            NewFinding(
                subject=ref(entity),
                kind="domain_breach",
                data=data,
                evidence_url=url,
                fetched_at=now,
                confidence=Confidence.WEAK if doubtful else Confidence.CONFIRMED,
                confidence_reason=(
                    "Have I Been Pwned's search of this verified domain lists these addresses "
                    "in the breach"
                    + (
                        ", but HIBP marks the breach as unverified or fabricated"
                        if doubtful
                        else ""
                    )
                    + " (data from haveibeenpwned.com, CC BY 4.0)."
                ),
            )
        )
    return findings


class HibpDomainConnector(Connector):
    meta = ConnectorMeta(
        name="hibp-domain",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset(),
        hosts=frozenset({HOST}),
        # No formal limit; HIBP asks for infrequent queries. One domain search and one
        # read of the public breach catalog every two minutes.
        rate=Rate(2, per_seconds=120),
        max_bytes=CATALOG_MAX_BYTES,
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
        reason = "Have I Been Pwned's search of this verified domain lists these addresses"
        try:
            catalog_response = await http.get(CATALOG_URL, headers={"accept": "application/json"})
            check_status(catalog_response)
            details = catalog(catalog_response.json())
        except GatewayError:
            # Keep what the domain search found, then report the failed catalog read.
            summary = _finding(
                entity,
                ctx,
                kind="breached_accounts",
                field="breaches",
                aliases=aliases,
                url=url,
                reason=reason,
            )
            yield Result(Outcome.FOUND, (summary,))
            raise
        summary = _finding(
            entity,
            ctx,
            kind="breached_accounts",
            field="breaches",
            aliases=aliases,
            url=url,
            reason=reason,
            details=details,
        )
        breaches = _breach_findings(entity, ctx, aliases=aliases, details=details, url=url)
        yield Result(Outcome.FOUND, (summary, *breaches))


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


class HibpStealerCustomersConnector(Connector):
    meta = ConnectorMeta(
        name="hibp-stealer-customers",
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
        domain = quote(entity.normalized, safe="")
        url = f"https://{HOST}/api/v3/stealerlogsbywebsitedomain/{domain}"
        response = await http.get(
            url,
            headers={"hibp-api-key": http.api_key or "", "accept": "application/json"},
        )
        if response.status == 404:
            yield Result(
                Outcome.NOT_FOUND,
                message="HIBP has no infostealer log entry captured on this website.",
            )
            return
        _refused(
            response,
            "Stealer log searches need a Pro subscription and a domain verified in your "
            "HIBP dashboard.",
        )
        check_status(response)
        body = response.json()
        if not isinstance(body, list) or not all(isinstance(item, str) for item in body):
            raise MalformedResponseError("HIBP returned JSON in an unexpected shape.", host=HOST)
        if not body:
            yield Result(Outcome.NOT_FOUND, message="HIBP returned no stealer log entry.")
            return
        # The addresses belong to the site's customers: count them by email domain only.
        domains: Counter[str] = Counter(
            # A value that is not an address is counted, never kept as it is.
            (str(address).rpartition("@")[2].lower()[:200] if "@" in str(address) else "")
            or "unknown"
            for address in body
        )
        finding = NewFinding(
            subject=ref(entity),
            kind="stealer_log_customers",
            data={
                "accounts": len(body),
                "email_domains": dict[str, JsonValue](domains.most_common(MAX_EMAIL_DOMAINS)),
            },
            evidence_url=url,
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=(
                "Have I Been Pwned's stealer logs hold credentials captured while these "
                "accounts signed in to this verified website. nos-eye keeps only the count; "
                "the addresses are in your HIBP dashboard "
                "(data from haveibeenpwned.com, CC BY 4.0)."
            ),
        )
        yield Result(Outcome.FOUND, (finding,))
