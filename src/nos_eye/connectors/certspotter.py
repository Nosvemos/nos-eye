"""Cert Spotter (SSLMate): unexpired certificates for a domain and its sub-domains.

The engine calls it only when crt.sh fails. Without an account the API is for
personal or evaluation use and allows 10 full-domain queries an hour, so only
the first page is read.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from datetime import date
from urllib.parse import quote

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

HOST = "api.certspotter.com"


class CertSpotterConnector(Connector):
    meta = ConnectorMeta(
        name="certspotter",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset({EntityType.HOST, EntityType.CERTIFICATE}),
        hosts=frozenset({HOST}),
        rate=Rate(10, per_seconds=3600),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="forbidden",
        terms_url="https://sslmate.com/ct_search_api/",
        terms_checked_on=date(2026, 12, 17),
        timeout=30.0,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        # `expand` repeats, so the query string is written out instead of passed as params.
        url = (
            f"https://{HOST}/v1/issuances?domain={quote(entity.normalized, safe='')}"
            "&include_subdomains=true&expand=dns_names&expand=issuer"
        )
        response = await http.get(url)
        check_status(response)
        issuances = _issuances(response.json())
        if not issuances:
            yield Result(Outcome.NOT_FOUND, message="Cert Spotter has no unexpired certificates.")
            return
        message = None
        if len(issuances) > MAX_CERTIFICATES:
            # The API lists issuances oldest first; the newest say the most about today.
            message = (
                f"Only the newest {MAX_CERTIFICATES} of {len(issuances)} certificates were kept."
            )
            issuances = issuances[-MAX_CERTIFICATES:]
        now = ctx.clock.now()
        subject = ref(entity)
        findings = []
        for issuance in issuances:
            names, host_link_list = host_links(subject, issuance["dns_names"])  # type: ignore[arg-type]
            links: list[Link] = []
            # cert_sha256 is missing when only a precertificate was logged.
            sha256 = issuance.get("cert_sha256")
            certificate = (
                EntityRef.maybe(EntityType.CERTIFICATE, sha256) if isinstance(sha256, str) else None
            )
            if certificate is not None:
                links.append(Link("has_certificate", certificate))
            links.extend(host_link_list)
            not_after = parse_time(issuance.get("not_after"))
            confidence, reason = certificate_confidence(not_after, now)
            issuer = issuance.get("issuer")
            data: dict[str, JsonValue] = {
                "certspotter_id": _text(issuance.get("id")),
                "cert_sha256": certificate.value if certificate is not None else None,
                "issuer": _text(issuer.get("friendly_name")) if isinstance(issuer, dict) else None,
                "not_before": iso(parse_time(issuance.get("not_before"))),
                "not_after": iso(not_after),
                "revoked": _bool(issuance.get("revoked")),
                "names": list[JsonValue](names),
            }
            findings.append(
                NewFinding(
                    subject=subject,
                    kind="certificate",
                    data=data,
                    evidence_url=response.url,
                    fetched_at=now,
                    confidence=confidence,
                    confidence_reason=reason,
                    links=tuple(links),
                )
            )
        yield Result(Outcome.FOUND, tuple(findings), message)


def _issuances(body: object) -> list[Mapping[str, object]]:
    """Check the shape of the response. Raises MalformedResponseError."""
    if not isinstance(body, list):
        raise _malformed()
    for item in body:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("cert_sha256"), (str, type(None)))
            or not isinstance(item.get("dns_names"), list)
            or not all(isinstance(name, str) for name in item["dns_names"])
        ):
            raise _malformed()
    return body


def _malformed() -> MalformedResponseError:
    return MalformedResponseError("Cert Spotter returned JSON in an unexpected shape.", host=HOST)


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _bool(value: object) -> bool | None:
    return value if isinstance(value, bool) else None
