"""keys.openpgp.org: whether an email address has a published OpenPGP key.

keys.openpgp.org lists an address only after its owner confirmed it, so a
match is strong evidence that the key belongs to the address. The
machine-readable HKP index is read. Only the fingerprint, algorithm, key size,
dates, and the email addresses on the key are kept; the names in the user IDs
are personal details and are dropped.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from datetime import UTC, date, datetime
from urllib.parse import quote, unquote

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
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.limiter import Rate

HOST = "keys.openpgp.org"
URL = f"https://{HOST}/pks/lookup"
_FINGERPRINT = re.compile(r"^[0-9A-Fa-f]{16,64}$")
_EMAIL = re.compile(r"<([^<>\s]+@[^<>\s]+)>")
# Some keys carry the bare address as the whole user ID, without a name or brackets.
_BARE_EMAIL = re.compile(r"^\s*([^<>\s]+@[^<>\s]+)\s*$")


class OpenPgpConnector(Connector):
    meta = ConnectorMeta(
        name="openpgp",
        accepts=frozenset({EntityType.EMAIL}),
        produces=frozenset(),
        hosts=frozenset({HOST}),
        # Email lookups are limited to 1 per minute, with bursts allowed.
        rate=Rate(1, per_seconds=60),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="not_stated",
        terms_url="https://keys.openpgp.org/about/privacy",
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        address = entity.normalized
        response = await http.get(URL, params={"op": "index", "options": "mr", "search": address})
        if response.status == 404:
            yield Result(Outcome.NOT_FOUND, message="No confirmed key lists this address.")
            return
        check_status(response)
        keys = parse_index(response.text())
        if not keys:
            yield Result(Outcome.NOT_FOUND, message="No confirmed key lists this address.")
            return
        now = ctx.clock.now()
        findings = []
        for key in keys:
            emails = key.get("emails")
            if not isinstance(emails, list) or address not in emails:
                continue
            findings.append(
                NewFinding(
                    subject=ref(entity),
                    kind="pgp_key",
                    data=key,
                    evidence_url=f"https://{HOST}/search?q={quote(address, safe='@')}",
                    fetched_at=now,
                    confidence=Confidence.CONFIRMED,
                    confidence_reason=(
                        "keys.openpgp.org lists an address only after its owner confirms it"
                    ),
                )
            )
        if not findings:
            yield Result(
                Outcome.UNKNOWN, message="The key server answered with keys for other addresses."
            )
            return
        yield Result(Outcome.FOUND, tuple(findings))


def parse_index(text: str) -> list[dict[str, JsonValue]]:
    """Parse the machine-readable HKP index: an info line, then pub and uid lines."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or not lines[0].startswith("info:"):
        raise _malformed()
    keys: list[dict[str, JsonValue]] = []
    current: dict[str, JsonValue] | None = None
    for line in lines[1:]:
        fields = line.split(":")
        if fields[0] == "pub":
            if len(fields) < 2 or not _FINGERPRINT.match(fields[1]):
                raise _malformed()
            current = {
                "fingerprint": fields[1].upper(),
                "algorithm": _int(fields, 2),
                "bits": _int(fields, 3),
                "created": _time(fields, 4),
                "expires": _time(fields, 5),
                "revoked": "r" in (fields[6] if len(fields) > 6 else ""),
                "emails": [],
            }
            keys.append(current)
        elif fields[0] == "uid":
            if current is None or len(fields) < 2:
                raise _malformed()
            emails = current["emails"]
            assert isinstance(emails, list)
            uid = unquote(fields[1])
            bare = _BARE_EMAIL.match(uid)
            found = [bare] if bare is not None else list(_EMAIL.finditer(uid))
            for match in found:
                email = match.group(1).lower()
                if email not in emails:
                    emails.append(email)
    return keys


def _int(fields: list[str], index: int) -> int | None:
    value = fields[index] if len(fields) > index else ""
    return int(value) if value.isdigit() else None


def _time(fields: list[str], index: int) -> str | None:
    seconds = _int(fields, index)
    if seconds is None:
        return None
    return datetime.fromtimestamp(seconds, UTC).isoformat()


def _malformed() -> MalformedResponseError:
    return MalformedResponseError("The key server returned an unexpected index.", host=HOST)
