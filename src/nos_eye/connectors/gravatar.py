"""Gravatar: whether an email address has a public Gravatar profile.

The address is never sent: Gravatar is asked by the SHA-256 hash of the
trimmed, lowercased address, as its documentation requires. Only the profile
URL, the avatar URL, and the accounts Gravatar has verified are kept. Names,
location, job, biography, and contact details are not stored.
"""

from __future__ import annotations

import hashlib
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

HOST = "api.gravatar.com"
KEY_ENV = "GRAVATAR_API_KEY"
MAX_ACCOUNTS = 50


def email_hash(address: str) -> str:
    return hashlib.sha256(address.strip().lower().encode("utf-8")).hexdigest()


def _web_url(value: object) -> str | None:
    if isinstance(value, str) and value.startswith(("https://", "http://")) and len(value) < 2048:
        return value
    return None


class GravatarConnector(Connector):
    meta = ConnectorMeta(
        name="gravatar",
        accepts=frozenset({EntityType.EMAIL}),
        produces=frozenset({EntityType.ACCOUNT}),
        hosts=frozenset({HOST}),
        # 1,000 profile requests per hour with a key; nos-eye stays below that.
        rate=Rate(1, per_seconds=4),
        api_key_env=KEY_ENV,
        key_required=False,
        storage="transient",
        commercial_use="allowed",
        terms_url="https://developer.wordpress.com/guidelines/",
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        digest = email_hash(entity.normalized)
        headers = {"accept": "application/json"}
        if http.api_key:
            headers["authorization"] = f"Bearer {http.api_key}"
        response = await http.get(f"https://{HOST}/v3/profiles/{digest}", headers=headers)
        if response.status == 404:
            yield Result(
                Outcome.NOT_FOUND,
                message="Gravatar has no public profile for this address.",
            )
            return
        check_status(response)
        body = response.json()
        if not isinstance(body, dict):
            raise MalformedResponseError(
                "Gravatar returned JSON in an unexpected shape.", host=HOST
            )
        profile_url = _web_url(body.get("profile_url"))
        profile = None if profile_url is None else EntityRef.maybe(EntityType.ACCOUNT, profile_url)
        if profile_url is None or profile is None:
            raise MalformedResponseError("Gravatar returned no profile URL.", host=HOST)
        accounts: list[JsonValue] = []
        links: list[Link] = [Link("has_account", profile)]
        raw_accounts = body.get("verified_accounts") or []
        if not isinstance(raw_accounts, list):
            raise MalformedResponseError(
                "Gravatar returned accounts in an unexpected shape.", host=HOST
            )
        for item in raw_accounts[:MAX_ACCOUNTS]:
            if not isinstance(item, dict) or item.get("is_hidden") is True:
                continue
            url = _web_url(item.get("url"))
            account = None if url is None else EntityRef.maybe(EntityType.ACCOUNT, url)
            if url is None or account is None:
                continue
            label = item.get("service_label") or item.get("service_type")
            accounts.append({"service": str(label)[:100] if label else None, "url": url})
            links.append(Link("verified_account", account))
        total = body.get("number_verified_accounts")
        total = total if isinstance(total, int) and not isinstance(total, bool) else None
        data: dict[str, JsonValue] = {
            "hash": digest,
            "profile_url": profile_url,
            "avatar_url": _web_url(body.get("avatar_url")),
            "verified_accounts": accounts,
            "number_verified_accounts": total,
        }
        message = None
        if total is not None and total > len(raw_accounts):
            # Without an API key Gravatar returns only part of the list.
            message = (
                f"Gravatar lists {total} verified accounts but returned {len(raw_accounts)}"
                + ("." if http.api_key else f"; set {KEY_ENV} to get the rest.")
            )
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=ref(entity),
                    kind="gravatar_profile",
                    data=data,
                    evidence_url=profile_url,
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.CONFIRMED,
                    confidence_reason=(
                        "Gravatar returned a profile for the hash of this exact address. "
                        "Linked accounts were verified by Gravatar, not by nos-eye."
                    ),
                    links=tuple(links),
                ),
            ),
            message,
        )
