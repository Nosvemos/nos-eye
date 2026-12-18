"""RDAP through rdap.org: registration data for domains and IP networks.

rdap.org redirects to the authoritative registry. The gateway follows that
redirect only to a host listed in the IANA bootstrap file (RFC 9224), which
this connector reads once per scan.

Personal contact details are never kept: of all contact entities, only the
registrar of a domain and an organization holding an IP network are stored.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from datetime import date

import httpx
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
from nos_eye.net.gateway import SourceHttp
from nos_eye.net.limiter import Rate

RDAP_ORG = "rdap.org"
IANA = "data.iana.org"
BOOTSTRAP = {
    "domain": f"https://{IANA}/rdap/dns.json",
    "ipv4": f"https://{IANA}/rdap/ipv4.json",
    "ipv6": f"https://{IANA}/rdap/ipv6.json",
}
ACCEPT = {"accept": "application/rdap+json"}
REASON = "Registration record from the authoritative RDAP server"


class RdapConnector(Connector):
    meta = ConnectorMeta(
        name="rdap",
        accepts=frozenset({EntityType.DOMAIN, EntityType.IP}),
        produces=frozenset({EntityType.ORGANIZATION, EntityType.HOST}),
        hosts=frozenset({RDAP_ORG, IANA}),
        rate=Rate(1, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="not_stated",
        terms_url="https://about.rdap.org/",
        terms_checked_on=date(2026, 12, 18),
    )

    def __init__(self) -> None:
        self._servers: dict[str, frozenset[str]] = {}

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        if entity.type is EntityType.DOMAIN:
            path, bootstrap = "domain", "domain"
        else:
            path, bootstrap = "ip", "ipv6" if ":" in entity.normalized else "ipv4"
        servers = await self._registry_hosts(http, bootstrap)
        response = await http.get(
            f"https://{RDAP_ORG}/{path}/{entity.normalized}", headers=ACCEPT, extra_hosts=servers
        )
        if response.status == 404:
            if httpx.URL(response.url).host == RDAP_ORG:
                yield Result(Outcome.UNKNOWN, message="rdap.org knows no RDAP server for this.")
            else:
                yield Result(Outcome.NOT_FOUND, message="The registry has no record of this.")
            return
        check_status(response)
        body = response.json()
        if not isinstance(body, dict):
            raise _malformed(response)
        if entity.type is EntityType.DOMAIN:
            data, links = _domain(body, response)
            kind = "rdap_domain"
        else:
            data, links = _network(body, response)
            kind = "rdap_ip"
        subject = ref(entity)
        finding = NewFinding(
            subject=subject,
            kind=kind,
            data=data,
            evidence_url=response.url,
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=REASON,
            links=tuple(link for link in links if link.target.value != subject.value),
        )
        yield Result(Outcome.FOUND, (finding,))

    async def _registry_hosts(self, http: SourceHttp, bootstrap: str) -> frozenset[str]:
        hosts = self._servers.get(bootstrap)
        if hosts is None:
            response = await http.get(BOOTSTRAP[bootstrap])
            check_status(response)
            hosts = _bootstrap_hosts(response.json())
            if not hosts:
                raise _malformed(response)
            self._servers[bootstrap] = hosts
        return hosts


def _bootstrap_hosts(body: object) -> frozenset[str]:
    """Host names of every RDAP server in an IANA bootstrap file."""
    hosts: set[str] = set()
    services = body.get("services") if isinstance(body, dict) else None
    if not isinstance(services, list):
        return frozenset()
    for service in services:
        if not isinstance(service, list) or len(service) != 2 or not isinstance(service[1], list):
            continue
        for url in service[1]:
            if not isinstance(url, str):
                continue
            try:
                parsed = httpx.URL(url)
            except httpx.InvalidURL:
                continue
            if parsed.scheme == "https" and parsed.host:
                hosts.add(parsed.host)
    return frozenset(hosts)


def _domain(
    body: Mapping[str, object], response: object
) -> tuple[dict[str, JsonValue], list[Link]]:
    if body.get("objectClassName") != "domain":
        raise _malformed(response)
    links: list[Link] = []
    name_servers: list[JsonValue] = []
    for server in _list(body.get("nameservers")):
        name = server.get("ldhName") if isinstance(server, dict) else None
        host = EntityRef.maybe(EntityType.HOST, name)
        if host is not None:
            name_servers.append(host.value)
            links.append(Link("name_server", host))
    registrar, registrar_id = None, None
    for contact in _list(body.get("entities")):
        if isinstance(contact, dict) and "registrar" in _list(contact.get("roles")):
            registrar = _vcard(contact).get("fn")
            registrar_id = _iana_id(contact)
            break
    organization = EntityRef.maybe(EntityType.ORGANIZATION, registrar)
    if organization is not None:
        links.append(Link("registrar", organization))
    secure = body.get("secureDNS")
    events = _events(body)
    data: dict[str, JsonValue] = {
        "handle": _text(body.get("handle")),
        "name": _text(body.get("ldhName")),
        "status": [item for item in _list(body.get("status")) if isinstance(item, str)],
        "registration": events.get("registration"),
        "expiration": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "registrar": registrar,
        "registrar_iana_id": registrar_id,
        "name_servers": name_servers,
        "dnssec": secure.get("delegationSigned") if isinstance(secure, dict) else None,
    }
    return data, links


def _network(
    body: Mapping[str, object], response: object
) -> tuple[dict[str, JsonValue], list[Link]]:
    if body.get("objectClassName") != "ip network":
        raise _malformed(response)
    links: list[Link] = []
    holder = None
    for contact in _list(body.get("entities")):
        if not isinstance(contact, dict) or "registrant" not in _list(contact.get("roles")):
            continue
        card = _vcard(contact)
        # A network can be assigned to a person; only organizations are kept.
        if card.get("kind") == "org":
            holder = card.get("fn")
            break
    organization = EntityRef.maybe(EntityType.ORGANIZATION, holder)
    if organization is not None:
        links.append(Link("allocated_to", organization))
    cidrs: list[JsonValue] = []
    for item in _list(body.get("cidr0_cidrs")):
        if isinstance(item, dict):
            prefix = item.get("v4prefix") or item.get("v6prefix")
            length = item.get("length")
            if isinstance(prefix, str) and isinstance(length, int):
                cidrs.append(f"{prefix}/{length}")
    events = _events(body)
    data: dict[str, JsonValue] = {
        "handle": _text(body.get("handle")),
        "name": _text(body.get("name")),
        "type": _text(body.get("type")),
        "country": _text(body.get("country")),
        "start_address": _text(body.get("startAddress")),
        "end_address": _text(body.get("endAddress")),
        "cidrs": cidrs,
        "organization": holder,
        "registration": events.get("registration"),
        "last_changed": events.get("last changed"),
    }
    return data, links


def _vcard(contact: Mapping[str, object]) -> dict[str, str]:
    """The `fn` and `kind` values of a jCard. Other properties are never read."""
    result: dict[str, str] = {}
    array = contact.get("vcardArray")
    if not isinstance(array, list) or len(array) != 2 or not isinstance(array[1], list):
        return result
    for prop in array[1]:
        if (
            isinstance(prop, list)
            and len(prop) == 4
            and prop[0] in ("fn", "kind")
            and isinstance(prop[3], str)
        ):
            result[prop[0]] = prop[3]
    return result


def _iana_id(contact: Mapping[str, object]) -> str | None:
    for item in _list(contact.get("publicIds")):
        if isinstance(item, dict) and item.get("type") == "IANA Registrar ID":
            return _text(item.get("identifier"))
    return None


def _events(body: Mapping[str, object]) -> dict[str, str]:
    events: dict[str, str] = {}
    for event in _list(body.get("events")):
        if isinstance(event, dict):
            action, when = event.get("eventAction"), event.get("eventDate")
            if isinstance(action, str) and isinstance(when, str):
                events.setdefault(action, when)
    return events


def _list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _malformed(response: object) -> MalformedResponseError:
    url = getattr(response, "url", "")
    host = httpx.URL(url).host if isinstance(url, str) and url else RDAP_ORG
    return MalformedResponseError(f"{host} returned JSON in an unexpected shape.", host=host)
