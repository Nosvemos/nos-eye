"""crt.sh: certificates logged for a domain and the host names they cover.

The JSON output has no SHA-256 fingerprint, so certificates are kept as
findings with their crt.sh ID instead of as certificate entities.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from datetime import date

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
from nos_eye.connectors.certs import (
    MAX_CERTIFICATES,
    certificate_confidence,
    host_links,
    iso,
    parse_time,
)
from nos_eye.models import Entity, EntityType, Outcome
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.limiter import Rate

URL = "https://crt.sh/"


class CrtShConnector(Connector):
    meta = ConnectorMeta(
        name="crtsh",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset({EntityType.HOST}),
        hosts=frozenset({"crt.sh"}),
        rate=Rate(5, per_seconds=60),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="not_stated",
        terms_url="https://groups.google.com/g/crtsh/c/QXQFoy331pE",
        terms_checked_on=date(2026, 12, 18),
        timeout=60.0,
        max_bytes=20 * 1024 * 1024,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        response = await http.get(
            URL, params={"q": f"%.{entity.normalized}", "output": "json", "deduplicate": "Y"}
        )
        check_status(response)
        rows = _rows(response.json())
        if not rows:
            yield Result(Outcome.NOT_FOUND, message="crt.sh has no certificates for this domain.")
            return
        rows.sort(key=lambda row: row.id, reverse=True)
        message = None
        if len(rows) > MAX_CERTIFICATES:
            message = f"Only the newest {MAX_CERTIFICATES} of {len(rows)} certificates were kept."
            rows = rows[:MAX_CERTIFICATES]
        now = ctx.clock.now()
        subject = ref(entity)
        findings = []
        for row in rows:
            names, links = host_links(subject, row.names.splitlines())
            not_after = parse_time(row.fields.get("not_after"))
            confidence, reason = certificate_confidence(not_after, now)
            data: dict[str, JsonValue] = {
                "crtsh_id": row.id,
                "serial_number": _text(row.fields.get("serial_number")),
                "issuer": _text(row.fields.get("issuer_name")),
                "not_before": iso(parse_time(row.fields.get("not_before"))),
                "not_after": iso(not_after),
                "names": list[JsonValue](names),
            }
            findings.append(
                NewFinding(
                    subject=subject,
                    kind="certificate",
                    data=data,
                    evidence_url=f"https://crt.sh/?id={row.id}",
                    fetched_at=now,
                    confidence=confidence,
                    confidence_reason=reason,
                    links=links,
                )
            )
        yield Result(Outcome.FOUND, tuple(findings), message)


@dataclass(frozen=True)
class _Row:
    id: int
    names: str
    fields: Mapping[str, object]


def _rows(body: object) -> list[_Row]:
    """Check the shape of the response. Raises MalformedResponseError."""
    if not isinstance(body, list):
        raise _malformed()
    rows = []
    for item in body:
        if not isinstance(item, dict):
            raise _malformed()
        identifier = item.get("id")
        names = item.get("name_value")
        if type(identifier) is not int or not isinstance(names, str):
            raise _malformed()
        rows.append(_Row(identifier, names, item))
    return rows


def _malformed() -> MalformedResponseError:
    return MalformedResponseError("crt.sh returned JSON in an unexpected shape.", host="crt.sh")


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None
