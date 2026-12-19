"""Keyless infrastructure connectors: the five cases of PLAN.md section 14 for each source.

Every response here is invented. Domains are example domains, the organization is
an invented name, and the address is the documentation address used across the tests.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye import __version__
from nos_eye.connectors.base import Connector, EntityRef, Link
from nos_eye.connectors.infra import (
    AnubisConnector,
    EntraConnector,
    GleifConnector,
    IscConnector,
    MnemonicConnector,
    RipeStatConnector,
    RobtexConnector,
    ThcConnector,
    TorConnector,
    TrancoConnector,
    UrlscanConnector,
)
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import (
    BlockedError,
    MalformedResponseError,
    RequestTimeoutError,
    UnexpectedStatusError,
)

IP = "93.184.216.34"
GUID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
FINGERPRINT = "A" * 40
LEI = "5493001KJTIIGC8Y1R12"


def host(name: str) -> EntityRef:
    return EntityRef(EntityType.HOST, name)


def ndjson(*records: dict[str, Any]) -> bytes:
    return "".join(json.dumps(record) + "\n" for record in records).encode()


@dataclass
class Case:
    connector: type[Connector]
    entity: tuple[EntityType, str]
    host: str
    path: str
    found: Any
    kind: str
    data: dict[str, Any]
    confidence: Confidence
    missing: tuple[int, Any]
    malformed: list[Any]
    links: list[Link] = field(default_factory=list)
    method: str = "GET"
    count: int = 1


CASES = [
    Case(
        AnubisConnector,
        (EntityType.DOMAIN, "example.com"),
        "anubisdb.com",
        "/anubis/subdomains/example.com",
        ["www.example.com", "MAIL.example.com", "www.example.com", "example.com", "x.example.org"],
        "passive_subdomains",
        {
            "hosts": ["mail.example.com", "www.example.com"],
            "count": 2,
            "total": 2,
            "source": "AnubisDB",
        },
        Confidence.WEAK,
        (404, None),
        [{"hosts": []}],
        [
            Link("listed_subdomain", host("mail.example.com")),
            Link("listed_subdomain", host("www.example.com")),
        ],
    ),
    Case(
        ThcConnector,
        (EntityType.DOMAIN, "example.com"),
        "ip.thc.org",
        "/api/v1/lookup/subdomains",
        {
            "domains": [
                {"domain": "www.example.com", "last_seen_on": "2026-11-30"},
                {"domain": "api.example.com"},
                {"domain": "elsewhere.example.org"},
            ],
            "matching_records": 57,
        },
        "passive_subdomains",
        {
            "hosts": ["api.example.com", "www.example.com"],
            "count": 2,
            "total": 57,
            "source": "ip.thc.org",
            "last_seen": {"api.example.com": None, "www.example.com": "2026-11-30"},
        },
        Confidence.WEAK,
        (200, {"domains": [], "matching_records": 0}),
        [{"domains": "www.example.com"}, {"domains": ["www.example.com"]}],
        [
            Link("listed_subdomain", host("api.example.com")),
            Link("listed_subdomain", host("www.example.com")),
        ],
        method="POST",
    ),
    Case(
        RobtexConnector,
        (EntityType.DOMAIN, "example.com"),
        "freeapi.robtex.com",
        "/pdns_forward",
        ndjson(
            {
                "rrname": "example.com",
                "rrdata": IP,
                "rrtype": "A",
                "time_first": 1700000000,
                "time_last": 1790000000,
                "count": 5,
            },
            {"rrname": "example.com", "rrdata": "ns1.example.net.", "rrtype": "NS"},
        ),
        "passive_dns",
        {
            "source": "Robtex",
            "count": 2,
            "total": 2,
            "records": [
                {
                    "name": "example.com",
                    "type": "A",
                    "answer": IP,
                    "first_seen": "2023-11-14T22:13:20+00:00",
                    "last_seen": "2026-09-21T14:13:20+00:00",
                    "count": 5,
                },
                {
                    "name": "example.com",
                    "type": "NS",
                    "answer": "ns1.example.net",
                    "first_seen": None,
                    "last_seen": None,
                    "count": None,
                },
            ],
        },
        Confidence.WEAK,
        (200, b""),
        [b'{"rrname": "example.com"}\n', b"[1]\n"],
        [Link("passive_dns", host("ns1.example.net"))],
    ),
    Case(
        MnemonicConnector,
        (EntityType.DOMAIN, "example.com"),
        "api.mnemonic.no",
        "/pdns/v3/example.com",
        {
            "data": [
                {
                    "query": "www.example.com",
                    "answer": IP,
                    "rrtype": "a",
                    "firstSeenTimestamp": 1700000000000,
                    "lastSeenTimestamp": 1790000000000,
                },
                {"query": "example.com", "answer": "mail.example.com.", "rrtype": "mx"},
            ],
            "count": 9,
        },
        "passive_dns",
        {
            "source": "mnemonic",
            "count": 2,
            "total": 9,
            "records": [
                {
                    "name": "www.example.com",
                    "type": "A",
                    "answer": IP,
                    "first_seen": "2023-11-14T22:13:20+00:00",
                    "last_seen": "2026-09-21T14:13:20+00:00",
                },
                {
                    "name": "example.com",
                    "type": "MX",
                    "answer": "mail.example.com",
                    "first_seen": None,
                    "last_seen": None,
                },
            ],
        },
        Confidence.WEAK,
        (200, {"data": [], "count": 0, "responseCode": 200}),
        [{"data": "none"}, {"data": [{"query": "example.com"}]}],
        [
            Link("passive_dns", host("www.example.com")),
            Link("passive_dns", host("mail.example.com")),
        ],
    ),
    Case(
        UrlscanConnector,
        (EntityType.DOMAIN, "example.com"),
        "urlscan.io",
        "/api/v1/search/",
        {
            "results": [
                {
                    "_id": "0190d1c2-1111-2222-3333-444455556666",
                    "page": {
                        "url": "https://www.example.com/",
                        "domain": "www.example.com",
                        "ip": IP,
                        "asn": "AS15133",
                        "country": "US",
                    },
                    "task": {"time": "2026-12-01T10:00:00.000Z"},
                }
            ],
            "total": 1,
        },
        "urlscan_scans",
        {
            "count": 1,
            "total": 1,
            "scans": [
                {
                    "url": "https://www.example.com/",
                    "domain": "www.example.com",
                    "ip": IP,
                    "asn": "AS15133",
                    "country": "US",
                    "scanned_at": "2026-12-01T10:00:00+00:00",
                    "result": "https://urlscan.io/result/0190d1c2-1111-2222-3333-444455556666/",
                }
            ],
        },
        Confidence.CONFIRMED,
        (200, {"results": [], "total": 0}),
        [{"total": 1}, {"results": ["https://www.example.com/"]}],
        [Link("scanned_host", host("www.example.com"))],
    ),
    Case(
        EntraConnector,
        (EntityType.DOMAIN, "example.com"),
        "login.microsoftonline.com",
        "/example.com/v2.0/.well-known/openid-configuration",
        {
            "issuer": f"https://login.microsoftonline.com/{GUID}/v2.0",
            "tenant_region_scope": "EU",
            "cloud_instance_name": "microsoftonline.com",
        },
        "entra_tenant",
        {
            "tenant_id": GUID,
            "tenant_region_scope": "EU",
            "cloud_instance_name": "microsoftonline.com",
        },
        Confidence.CONFIRMED,
        (400, {"error": "invalid_tenant", "error_description": "AADSTS90002: Tenant not found."}),
        [{"issuer": "https://login.example.net/tenant/"}, {"token_endpoint": "x"}],
    ),
    Case(
        TrancoConnector,
        (EntityType.DOMAIN, "example.com"),
        "tranco-list.eu",
        "/api/ranks/domain/example.com",
        {
            "domain": "example.com",
            "ranks": [{"date": "2026-12-02", "rank": 110}, {"date": "2026-12-01", "rank": 95}],
        },
        "tranco_rank",
        {"rank": 110, "date": "2026-12-02", "best_rank": 95, "days_listed": 2},
        Confidence.CONFIRMED,
        (200, {"domain": "example.com", "ranks": []}),
        [{"domain": "example.com"}, {"ranks": [{"date": "2026-12-01", "rank": "1"}]}],
    ),
    Case(
        TorConnector,
        (EntityType.IP, IP),
        "onionoo.torproject.org",
        "/details",
        {
            "relays": [
                {
                    "nickname": "SampleRelay",
                    "fingerprint": FINGERPRINT,
                    "or_addresses": [f"{IP}:9001", "[2001:db8::1]:9001"],
                    "exit_addresses": [IP],
                    "flags": ["Exit", "Running", "Valid"],
                    "running": True,
                    "first_seen": "2026-01-01 00:00:00",
                    "last_seen": "2026-12-17 23:00:00",
                    "as": "AS15133",
                    "as_name": "Example AS",
                },
                {"nickname": "Neighbour", "or_addresses": ["93.184.216.35:443"]},
            ]
        },
        "tor_relay",
        {
            "nickname": "SampleRelay",
            "fingerprint": FINGERPRINT,
            "exit": True,
            "running": True,
            "flags": ["Exit", "Running", "Valid"],
            "first_seen": "2026-01-01T00:00:00+00:00",
            "last_seen": "2026-12-17T23:00:00+00:00",
            "as": "AS15133",
            "as_name": "Example AS",
        },
        Confidence.CONFIRMED,
        (
            200,
            {
                "version": "8.0",
                "relays": [{"nickname": "Neighbour", "or_addresses": ["93.184.216.35:443"]}],
            },
        ),
        [{"version": "8.0"}, {"relays": ["SampleRelay"]}],
    ),
    Case(
        IscConnector,
        (EntityType.IP, IP),
        "isc.sans.edu",
        f"/api/ip/{IP}",
        {
            "ip": {
                "number": IP,
                "count": "12",
                "attacks": 4,
                "mindate": "2026-11-01",
                "maxdate": "2026-12-17",
                "threatfeeds": {"samplefeed": {"lastseen": "2026-12-17"}},
                "as": 15133,
                "asname": "EXAMPLE",
                "network": "93.184.216.0/24",
            }
        },
        "isc_reports",
        {
            "reports": 12,
            "targets": 4,
            "first_seen": "2026-11-01",
            "last_seen": "2026-12-17",
            "threat_feeds": ["samplefeed"],
            "comment": None,
            "as": 15133,
            "as_name": "EXAMPLE",
            "network": "93.184.216.0/24",
        },
        Confidence.WEAK,
        (200, {"ip": {"number": IP, "count": None, "attacks": None}}),
        [{"ip": {"count": 3}}, ["93.184.216.34"]],
    ),
    Case(
        GleifConnector,
        (EntityType.ORGANIZATION, "Example  Holdings Ltd"),
        "api.gleif.org",
        "/api/v1/lei-records",
        {
            "data": [
                {
                    "type": "lei-records",
                    "id": LEI,
                    "attributes": {
                        "lei": LEI,
                        "entity": {
                            "legalName": {"name": "Example Holdings Ltd"},
                            "jurisdiction": "GB",
                            "legalAddress": {
                                "addressLines": ["1 Sample Street"],
                                "postalCode": "AB1 2CD",
                                "city": "Sampleton",
                                "country": "GB",
                            },
                            "legalForm": {"id": "H0PO"},
                            "category": "GENERAL",
                            "status": "ACTIVE",
                        },
                        "registration": {
                            "status": "ISSUED",
                            "initialRegistrationDate": "2015-03-01T00:00:00Z",
                            "lastUpdateDate": "2026-03-01T00:00:00Z",
                            "nextRenewalDate": "2027-03-01T00:00:00Z",
                        },
                        "bic": None,
                    },
                }
            ]
        },
        "lei_record",
        {
            "lei": LEI,
            "legal_name": "Example Holdings Ltd",
            "jurisdiction": "GB",
            "country": "GB",
            "city": "Sampleton",
            "legal_form": "H0PO",
            "category": "GENERAL",
            "entity_status": "ACTIVE",
            "registration_status": "ISSUED",
            "registered_on": "2015-03-01T00:00:00+00:00",
            "last_update": "2026-03-01T00:00:00+00:00",
            "next_renewal": "2027-03-01T00:00:00+00:00",
            "bic": [],
        },
        Confidence.LIKELY,
        (200, {"data": [], "meta": {"pagination": {"total": 0}}}),
        [{"meta": {}}, {"data": [{"attributes": {"entity": {}}}]}],
    ),
]
IDS = [case.connector.meta.name for case in CASES]


def route(mock: respx.MockRouter, case: Case) -> respx.Route:
    method = mock.post if case.method == "POST" else mock.get
    return method(scheme="https", host=pinned(case.host), path=case.path)


def answer(target: respx.Route, status: int, body: Any) -> None:
    if body is None:
        target.respond(status)
    elif isinstance(body, bytes):
        target.respond(status, content=body)
    else:
        target.respond(status, json=body)


def run(case: Case) -> list[Any]:
    entity = make_entity(*case.entity)
    return ConnectorHarness().run(case.connector(), entity)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_normal_response(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, case)
        answer(sent, 200, case.found)
        [result] = run(case)
    assert result.outcome is Outcome.FOUND
    assert len(result.findings) == case.count
    finding = result.findings[0]
    assert finding.kind == case.kind
    assert dict(finding.data) == case.data
    assert finding.confidence is case.confidence
    assert finding.evidence_url
    assert sorted(finding.links, key=repr) == sorted(case.links, key=repr)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_nothing_known_is_not_found(case: Case) -> None:
    status, body = case.missing
    with respx.mock(assert_all_called=False) as mock:
        answer(route(mock, case), status, body)
        [result] = run(case)
    assert result.outcome is Outcome.NOT_FOUND
    assert result.message


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_rate_limited_is_blocked(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(429)
        with pytest.raises(BlockedError):
            run(case)


@pytest.mark.parametrize(
    ("case", "body"),
    [(case, body) for case in CASES for body in [b"<html></html>", *case.malformed]],
)
def test_malformed_response(case: Case, body: Any) -> None:
    with respx.mock(assert_all_called=False) as mock:
        answer(route(mock, case), 200, body)
        with pytest.raises(MalformedResponseError):
            run(case)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_timeout(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run(case)


# --- source details ----------------------------------------------------------------------


def test_thc_sends_the_domain_and_a_limit() -> None:
    case = CASES[1]
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, case)
        sent.respond(json=case.found)
        run(case)
    assert json.loads(sent.calls.last.request.content) == {"domain": "example.com", "limit": 200}


def test_robtex_rate_limit_line_is_blocked() -> None:
    case = CASES[2]
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(content=b'{"status": "ratelimited"}\n')
        with pytest.raises(BlockedError):
            run(case)


def test_robtex_reads_the_single_object_answer() -> None:
    """The live API has answered with one JSON object instead of NDJSON (2026-12-19)."""
    case = CASES[2]
    body = {
        "status": "ok",
        "records": [
            {"rrname": "example.com", "rrdata": IP, "rrtype": "A", "time_first": 1700000000},
            {"rrname": "example.com", "rrdata": "ns1.example.net", "rrtype": "NS"},
        ],
    }
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(json=body)
        [result] = run(case)
    assert result.outcome is Outcome.FOUND
    assert len(result.findings[0].data["records"]) == 2


@pytest.mark.parametrize(
    "body",
    [
        b'{"status": "ok", "records": "x"}',
        b'{"status": "error", "records": []}',
        b'{"status": "ok", "records": [1]}',
    ],
)
def test_robtex_malformed_single_object(body: bytes) -> None:
    case = CASES[2]
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(content=body)
        with pytest.raises(MalformedResponseError):
            run(case)


def test_robtex_rate_limited_single_object_is_blocked() -> None:
    case = CASES[2]
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(json={"status": "ratelimited", "records": []})
        with pytest.raises(BlockedError):
            run(case)


def test_mnemonic_daily_limit_is_blocked() -> None:
    case = CASES[3]
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(402, json={"responseCode": 402, "messages": []})
        with pytest.raises(BlockedError):
            run(case)


def test_mnemonic_on_an_address_links_no_names() -> None:
    entity = make_entity(EntityType.IP, IP)
    body = {
        "data": [{"query": "www.example.com", "answer": IP, "rrtype": "a"}],
        "count": 1,
    }
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("api.mnemonic.no"), path=f"/pdns/v3/{IP}").respond(
            json=body
        )
        [result] = ConnectorHarness().run(MnemonicConnector(), entity)
    [finding] = result.findings
    assert finding.data["records"][0]["name"] == "www.example.com"
    # A name that once pointed at a shared address says little about who uses it now.
    assert finding.links == ()


def test_entra_other_client_error_is_not_not_found() -> None:
    case = CASES[5]
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(400, json={"error": "invalid_request"})
        with pytest.raises(UnexpectedStatusError):
            run(case)


def test_entra_does_not_follow_redirects() -> None:
    case = CASES[5]
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(302, headers={"location": "https://login.example.net/"})
        with pytest.raises(UnexpectedStatusError):
            run(case)


def test_gleif_keeps_no_street_address() -> None:
    case = CASES[-1]
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, case)
        sent.respond(json=case.found)
        [result] = run(case)
    text = json.dumps(result.findings[0].data)
    assert "Sample Street" not in text
    assert "AB1 2CD" not in text
    params = sent.calls.last.request.url.params
    # Runs of spaces are folded before the exact-name filter.
    assert params["filter[entity.legalName]"] == "Example Holdings Ltd"


def test_tor_relay_without_exit_is_not_an_exit() -> None:
    case = CASES[7]
    relay = {**case.found["relays"][0], "flags": ["Running", "Guard"], "exit_addresses": []}
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(json={"relays": [relay]})
        [result] = run(case)
    assert result.findings[0].data["exit"] is False


@pytest.mark.parametrize(
    "connector", [RipeStatConnector, TorConnector, IscConnector], ids=lambda c: c.meta.name
)
def test_private_address_is_skipped_without_a_request(connector: type[Connector]) -> None:
    entity = make_entity(EntityType.IP, "10.0.0.1")
    with respx.mock(assert_all_called=False) as mock:
        sent = mock.route()
        [result] = ConnectorHarness().run(connector(), entity)
    assert result.outcome is Outcome.SKIPPED
    assert not sent.called


@pytest.mark.parametrize("status", [401, 403])
def test_isc_gets_no_contact_details_and_a_refusal_is_blocked(status: int) -> None:
    """ISC asks for contact details in the User-Agent; nos-eye sends none."""
    with respx.mock(assert_all_called=False) as mock:
        sent = mock.get(scheme="https", host=pinned("isc.sans.edu")).respond(status)
        with pytest.raises(BlockedError):
            ConnectorHarness().run(IscConnector(), make_entity(EntityType.IP, IP))
    request = sent.calls.last.request
    assert request.headers["user-agent"] == f"nos-eye/{__version__}"
    assert "from" not in request.headers
    assert "@" not in str(request.url)


# --- RIPEstat: three calls ----------------------------------------------------------------

RIPE = "stat.ripe.net"
PREFIX = "93.184.216.0/24"


def ok(data: dict[str, Any]) -> dict[str, Any]:
    return {"status": "ok", "status_code": 200, "data": data}


def ripe_routes(mock: respx.MockRouter, network: Any) -> respx.Route:
    sent = mock.get(scheme="https", host=pinned(RIPE), path="/data/network-info/data.json")
    if isinstance(network, Exception):
        sent.mock(side_effect=network)
    elif isinstance(network, int):
        sent.respond(network)
    elif isinstance(network, bytes):
        sent.respond(content=network)
    else:
        sent.respond(json=network)
    mock.get(scheme="https", host=pinned(RIPE), path="/data/prefix-overview/data.json").respond(
        json=ok(
            {
                "resource": PREFIX,
                "announced": True,
                "asns": [{"asn": 15133, "holder": "EXAMPLE-AS"}],
                "block": {"resource": "93.0.0.0/8", "name": "RIPE NCC", "desc": "Sample block"},
            }
        )
    )
    mock.get(
        scheme="https", host=pinned(RIPE), path="/data/abuse-contact-finder/data.json"
    ).respond(json=ok({"abuse_contacts": ["abuse@example.net"], "authoritative_rir": "ripe"}))
    return sent


def run_ripe() -> list[Any]:
    return ConnectorHarness().run(RipeStatConnector(), make_entity(EntityType.IP, IP))


def test_ripestat_normal_response() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = ripe_routes(mock, ok({"asns": ["15133"], "prefix": PREFIX}))
        [result] = run_ripe()
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "ripestat_prefix"
    assert dict(finding.data) == {
        "prefix": PREFIX,
        "announced": True,
        "origin_asns": ["AS15133"],
        "holders": {"AS15133": "EXAMPLE-AS"},
        "block": "RIPE NCC",
        "block_description": "Sample block",
        "abuse_contacts": ["abuse@example.net"],
        "authoritative_rir": "ripe",
    }
    assert finding.links == (Link("announced_by", EntityRef(EntityType.ASN, "AS15133")),)
    params = sent.calls.last.request.url.params
    assert params["sourceapp"] == "nos-eye"
    assert params["resource"] == IP


def test_ripestat_unannounced_address_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        ripe_routes(mock, ok({"asns": [], "prefix": None}))
        [result] = run_ripe()
    assert result.outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize(
    "network",
    [429, {"status": "maintenance", "data": {}}],
    ids=["429", "maintenance"],
)
def test_ripestat_rate_limit_or_maintenance_is_blocked(network: Any) -> None:
    with respx.mock(assert_all_called=False) as mock:
        ripe_routes(mock, network)
        with pytest.raises(BlockedError):
            run_ripe()


@pytest.mark.parametrize(
    "network",
    [b"<html></html>", {"status": "error"}, ok({"asns": "15133", "prefix": PREFIX})],
    ids=["html", "status", "asns"],
)
def test_ripestat_malformed_response(network: Any) -> None:
    with respx.mock(assert_all_called=False) as mock:
        ripe_routes(mock, network)
        with pytest.raises(MalformedResponseError):
            run_ripe()


def test_ripestat_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        ripe_routes(mock, httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run_ripe()
