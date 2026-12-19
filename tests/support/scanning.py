"""Test doubles for connectors and scans. Nothing here touches the network.

Every source host resolves to its own invented public address, so respx can
tell the hosts apart: the gateway connects to the checked address, and respx
sees that address as the URL host.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from fakes import START, FakeClock, FakeResolver

from nos_eye.connectors.base import (
    AuditedDns,
    AuditedNuclei,
    AuditedTcp,
    AuditedTls,
    Connector,
    Context,
    Result,
)
from nos_eye.models import Entity, EntityType
from nos_eye.net.dns import IPAddress, NameNotFoundError
from nos_eye.net.gateway import Gateway, MemoryAuditSink
from nos_eye.net.nuclei import NucleiMissingError, NucleiRun
from nos_eye.net.tcp import PortState
from nos_eye.net.tls import TlsAnswer, TlsVersion
from nos_eye.normalize import normalize

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "sources"

HOST_IPS = {
    "crt.sh": "91.199.212.73",
    "rdap.org": "104.21.48.1",
    "data.iana.org": "192.0.46.8",
    "rdap.verisign.example": "72.13.38.1",
    "rdap.ripe.example": "193.0.6.1",
    "web.archive.org": "207.241.237.3",
    "api.certspotter.com": "104.18.20.1",
    "internetdb.shodan.io": "104.18.21.1",
    "api.github.com": "140.82.112.5",
    "social.example": "151.101.1.10",
    "api.social.example": "151.101.1.11",
    "sample.blog.example": "151.101.1.12",
    "blog.example": "151.101.1.13",
    "api.search.brave.com": "151.101.2.1",
    "api.mojeek.com": "151.101.2.2",
    "api.gravatar.com": "192.0.73.2",
    "haveibeenpwned.com": "104.17.40.1",
    "index.commoncrawl.org": "104.17.41.1",
    "keys.openpgp.org": "104.17.42.1",
    "gitlab.com": "104.17.43.1",
    "hacker-news.firebaseio.com": "104.17.44.1",
    "keybase.io": "104.17.45.1",
    "public.api.bsky.app": "104.17.45.2",
    "mastodon.social": "104.17.45.3",
    "dev.to": "104.17.45.5",
    "en.wikipedia.org": "104.17.45.6",
    "huggingface.co": "104.17.45.7",
    "api.chess.com": "104.17.45.8",
    "lichess.org": "104.17.45.9",
    "codeforces.com": "104.17.45.10",
    "anubisdb.com": "104.17.46.1",
    "ip.thc.org": "104.17.46.2",
    "freeapi.robtex.com": "104.17.46.3",
    "api.mnemonic.no": "104.17.46.4",
    "urlscan.io": "104.17.46.5",
    "login.microsoftonline.com": "104.17.46.6",
    "tranco-list.eu": "104.17.46.7",
    "stat.ripe.net": "104.17.46.8",
    "onionoo.torproject.org": "104.17.46.9",
    "isc.sans.edu": "104.17.46.10",
    "api.gleif.org": "104.17.46.11",
    "www.spamhaus.org": "104.17.46.12",
    "www.virustotal.com": "104.17.47.1",
    "otx.alienvault.com": "104.17.47.2",
    "api.abuseipdb.com": "104.17.47.3",
    "api.greynoise.io": "104.17.47.4",
    "urlhaus-api.abuse.ch": "104.17.47.5",
    "threatfox-api.abuse.ch": "104.17.47.6",
    "safebrowsing.googleapis.com": "104.17.47.7",
    "s3.amazonaws.com": "104.17.48.1",
    "storage.googleapis.com": "104.17.48.2",
    "registry.npmjs.org": "104.17.49.1",
    "rubygems.org": "151.101.1.227",
    "codeberg.org": "217.197.84.140",
    "leakix.net": "104.17.50.1",
    # The scan target itself, for the checks that fetch it on an authorized domain.
    "example.com": "93.184.216.34",
    "www.example.com": "93.184.216.34",
    "mail.example.com": "93.184.216.34",
}


def pinned(host: str) -> str:
    """The address respx sees for a source host."""
    return HOST_IPS[host]


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def make_entity(entity_type: EntityType, value: str, entity_id: int = 1) -> Entity:
    return Entity(
        id=entity_id,
        case_id=1,
        type=entity_type,
        value=value,
        normalized=normalize(entity_type, value),
        first_seen=START,
        last_seen=START,
    )


class FakeLookup:
    """DNS records from a table. Names in `missing` do not exist (NXDOMAIN)."""

    def __init__(
        self,
        records: dict[tuple[str, str], list[str]] | None = None,
        *,
        missing: set[str] | None = None,
        errors: dict[tuple[str, str], Exception] | None = None,
        servers: dict[str, FakeLookup] | None = None,
    ) -> None:
        self.records = records or {}
        self.missing = missing or set()
        self.errors = errors or {}
        # Answers of resolvers asked by address; a resolver not listed answers
        # like the default one.
        self.servers = servers or {}
        self.queries: list[tuple[str, str]] = []
        self.server_queries: list[tuple[str, str, str]] = []

    async def query(self, name: str, rdtype: str, *, nameserver: str | None = None) -> list[str]:
        if nameserver is not None:
            self.server_queries.append((nameserver, name, rdtype))
            server = self.servers.get(nameserver)
            if server is not None:
                return await server.query(name, rdtype)
        self.queries.append((name, rdtype))
        error = self.errors.get((name, rdtype))
        if error is not None:
            raise error
        if name in self.missing:
            raise NameNotFoundError(f"{name} does not exist.", host=name)
        return list(self.records.get((name, rdtype), []))


def source_resolver() -> FakeResolver:
    return FakeResolver({host: [ip] for host, ip in HOST_IPS.items()})


class FakeProber:
    """Port states from a table; every other port is closed. Records each probe."""

    def __init__(self, states: dict[tuple[str, int], PortState] | None = None) -> None:
        self.states = states or {}
        self.probes: list[tuple[str, int, float]] = []

    async def probe(self, address: IPAddress, port: int, *, timeout: float) -> PortState:
        self.probes.append((str(address), port, timeout))
        return self.states.get((str(address), port), "closed")


class FakeTls:
    """Handshake answers by (address, version, verify); anything else is refused.

    The key's version is None for a handshake with the default versions.
    """

    def __init__(
        self, answers: dict[tuple[str, TlsVersion | None, bool], TlsAnswer] | None = None
    ) -> None:
        self.answers = answers or {}
        self.handshakes: list[tuple[str, int, str, TlsVersion | None, bool]] = []

    async def handshake(
        self,
        address: IPAddress,
        port: int,
        *,
        server_name: str,
        version: TlsVersion | None,
        verify: bool,
        timeout: float,
    ) -> TlsAnswer:
        self.handshakes.append((str(address), port, server_name, version, verify))
        return self.answers.get((str(address), version, verify), TlsAnswer("refused"))


class FakeNuclei:
    """A nuclei run from a canned answer; by default nuclei is not installed."""

    def __init__(self, run: NucleiRun | BaseException | None = None) -> None:
        self.answer = run
        self.targets: list[tuple[str, float]] = []

    async def run(self, target: str, *, timeout: float) -> NucleiRun:
        self.targets.append((target, timeout))
        if self.answer is None:
            raise NucleiMissingError("nuclei is not installed.")
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


class ConnectorHarness:
    """Runs one connector on one entity, as the engine would, and keeps the audit."""

    def __init__(
        self,
        lookup: FakeLookup | None = None,
        *,
        api_key: str | None = None,
        prober: FakeProber | None = None,
        tls: FakeTls | None = None,
        nuclei: FakeNuclei | None = None,
        max_requests: int | None = None,
    ) -> None:
        self.api_key = api_key
        self.max_requests = max_requests
        self.prober = prober or FakeProber()
        self.tls = tls or FakeTls()
        self.nuclei = nuclei or FakeNuclei()
        self.clock = FakeClock()
        self.resolver = source_resolver()
        self.lookup = lookup or FakeLookup()
        self.audit = MemoryAuditSink()

    def run(
        self, connector: Connector, entity: Entity, *, into: list[Result] | None = None
    ) -> list[Result]:
        """The connector's results. With `into`, results already yielded survive an error."""
        results = into if into is not None else []

        async def main() -> list[Result]:
            async with Gateway(
                resolver=self.resolver, clock=self.clock, max_requests=self.max_requests
            ) as gateway:
                policy = connector.meta.policy()
                http = (
                    None
                    if policy is None
                    else gateway.for_source(policy, api_key=self.api_key, audit=self.audit)
                )
                # With a budget, lookups and probes count against it, as in a scan.
                counted = gateway if self.max_requests is not None else None
                dns = AuditedDns(
                    self.lookup,
                    source=connector.meta.name,
                    clock=self.clock,
                    audit=self.audit,
                    gateway=counted,
                )
                tcp = (
                    AuditedTcp(
                        self.prober,
                        source=connector.meta.name,
                        clock=self.clock,
                        audit=self.audit,
                        gateway=counted,
                    )
                    if connector.meta.probes_ports
                    else None
                )
                meta = connector.meta
                tls = (
                    AuditedTls(self.tls, source=meta.name, clock=self.clock, audit=self.audit)
                    if meta.checks_tls
                    else None
                )
                nuclei = (
                    AuditedNuclei(self.nuclei, source=meta.name, clock=self.clock, audit=self.audit)
                    if meta.runs_nuclei
                    else None
                )
                ctx = Context(http=http, dns=dns, clock=self.clock, tcp=tcp, tls=tls, nuclei=nuclei)
                async for result in connector.run(entity, ctx):
                    results.append(result)
                return results

        return asyncio.run(main())


# --- A whole example.com scan -----------------------------------------------------------

TARGET_IP = "93.184.216.34"

SCAN_RECORDS = {
    ("example.com", "A"): [TARGET_IP],
    ("example.com", "MX"): ["10 mail.example.com."],
    ("example.com", "NS"): ["ns1.example.net."],
    ("example.com", "TXT"): ["v=spf1 -all"],
    ("www.example.com", "A"): [TARGET_IP],
    ("mail.example.com", "A"): [TARGET_IP],
    ("34.216.184.93.origin.asn.cymru.com", "TXT"): [
        "15133 | 93.184.216.0/24 | EU | ripencc | 2008-06-02"
    ],
}


def scan_lookup() -> FakeLookup:
    return FakeLookup(SCAN_RECORDS)


def scan_routes(mock: Any, *, crtsh: dict[str, Any] | Exception | None = None) -> None:
    """Answer every request of an example.com scan.

    `crtsh` replaces the crt.sh answer: keyword arguments for `respond`, or an
    exception to raise instead of answering.
    """
    get = mock.get
    crtsh_route = get(scheme="https", host=pinned("crt.sh"), path="/")
    if isinstance(crtsh, Exception):
        crtsh_route.mock(side_effect=crtsh)
    else:
        crtsh_route.respond(**(crtsh or {"json": fixture("crtsh_example.json")}))
    get(scheme="https", host=pinned("api.certspotter.com"), path="/v1/issuances").respond(
        json=fixture("certspotter_example.json")
    )
    iana = pinned("data.iana.org")
    get(scheme="https", host=iana, path="/rdap/dns.json").respond(
        json=fixture("rdap_bootstrap_dns.json")
    )
    get(scheme="https", host=iana, path="/rdap/ipv4.json").respond(
        json=fixture("rdap_bootstrap_ipv4.json")
    )
    get(scheme="https", host=pinned("rdap.org"), path="/domain/example.com").respond(
        302, headers={"location": "https://rdap.verisign.example/com/v1/domain/example.com"}
    )
    get(scheme="https", host=pinned("rdap.org"), path=f"/ip/{TARGET_IP}").respond(
        302, headers={"location": f"https://rdap.ripe.example/ip/{TARGET_IP}"}
    )
    get(
        scheme="https", host=pinned("rdap.verisign.example"), path="/com/v1/domain/example.com"
    ).respond(json=fixture("rdap_domain_example.json"))
    get(scheme="https", host=pinned("rdap.ripe.example"), path=f"/ip/{TARGET_IP}").respond(
        json=fixture("rdap_ip_example.json")
    )
    get(scheme="https", host=pinned("web.archive.org"), path="/cdx/search/cdx").respond(
        json=fixture("wayback_example.json")
    )
    get(scheme="https", host=pinned("internetdb.shodan.io"), path=f"/{TARGET_IP}").respond(
        json=fixture("internetdb_example.json")
    )
    # The keyless infrastructure and reputation sources know nothing about example.com.
    get(
        scheme="https",
        host=pinned("login.microsoftonline.com"),
        path="/example.com/v2.0/.well-known/openid-configuration",
    ).respond(400, json={"error": "invalid_tenant", "error_description": "AADSTS90002: none"})
    get(
        scheme="https", host=pinned("tranco-list.eu"), path="/api/ranks/domain/example.com"
    ).respond(json={"domain": "example.com", "ranks": []})
    get(scheme="https", host=pinned("anubisdb.com"), path="/anubis/subdomains/example.com").respond(
        404
    )
    mock.post(scheme="https", host=pinned("ip.thc.org"), path="/api/v1/lookup/subdomains").respond(
        json={"domains": [], "matching_records": 0}
    )
    get(scheme="https", host=pinned("stat.ripe.net"), path="/data/network-info/data.json").respond(
        json={"status": "ok", "data": {"asns": [], "prefix": None}}
    )
    get(scheme="https", host=pinned("onionoo.torproject.org"), path="/details").respond(
        json={"version": "8.0", "relays": [], "bridges": []}
    )
    # The public HIBP breach catalog: no breach of a service on example.com.
    get(scheme="https", host=pinned("haveibeenpwned.com"), path="/api/v3/breaches").respond(json=[])
    # Deep scans only.
    get(scheme="https", host=pinned("freeapi.robtex.com"), path="/pdns_forward").respond(404)
    get(scheme="https", host=pinned("api.mnemonic.no"), path__startswith="/pdns/v3/").respond(
        json={"data": [], "count": 0, "responseCode": 200}
    )
    get(scheme="https", host=pinned("urlscan.io"), path="/api/v1/search/").respond(
        json={"results": [], "total": 0}
    )
    get(scheme="https", host=pinned("isc.sans.edu"), path=f"/api/ip/{TARGET_IP}").respond(
        json={"ip": {"number": TARGET_IP, "count": None, "attacks": None}}
    )
    get(scheme="https", host=pinned("www.spamhaus.org"), path="/drop/drop_v4.json").respond(
        text='{"cidr": "192.0.2.0/24", "sblid": "SBL000001", "rir": "arin"}\n'
        '{"type": "metadata", "timestamp": 1797552000, "size": 1, "records": 1}\n'
    )
    get(scheme="https", host=pinned("index.commoncrawl.org"), path="/collinfo.json").respond(
        json=[{"id": "CC-MAIN-2026-49", "cdx-api": "https://index.commoncrawl.org/cc-index"}]
    )
    get(scheme="https", host=pinned("index.commoncrawl.org"), path="/cc-index").respond(
        content=b'{"url": "https://www.example.com/start", "timestamp": "20261201000000"}'
    )
    # The home page, fetched by the WAF check only on an authorized domain.
    get(scheme="https", host=TARGET_IP, path="/").respond(
        200, headers={"server": "cloudflare", "cf-ray": "8f00000000000000-AMS"}
    )
