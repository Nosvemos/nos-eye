"""Keyed threat-intelligence connectors: the five cases of PLAN.md section 14 for each source,
the key handling, and the opt-in rule.

Every response here is invented. The key is an invented value, never a real one.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye import engine
from nos_eye.connectors.base import Connector
from nos_eye.connectors.infra import UrlscanConnector
from nos_eye.connectors.threatintel import (
    THREAT_INTEL_CONNECTORS,
    AbuseIpDbConnector,
    GreyNoiseConnector,
    OtxConnector,
    SafeBrowsingConnector,
    ThreatFoxConnector,
    UrlhausConnector,
    VirusTotalConnector,
)
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import (
    BlockedError,
    MalformedResponseError,
    RequestTimeoutError,
)

KEY = "invented-test-key-0123456789"
IP = "93.184.216.34"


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
    bad_key: tuple[int, Any]
    method: str = "GET"


CASES = [
    Case(
        VirusTotalConnector,
        (EntityType.DOMAIN, "example.com"),
        "www.virustotal.com",
        "/api/v3/domains/example.com",
        {
            "data": {
                "id": "example.com",
                "type": "domain",
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 2,
                        "suspicious": 1,
                        "harmless": 60,
                        "undetected": 20,
                        "timeout": 0,
                    },
                    "reputation": -5,
                    "total_votes": {"harmless": 1, "malicious": 3},
                    "categories": {"Vendor A": "phishing", "Vendor B": "phishing", "C": "malware"},
                    "last_analysis_date": 1790000000,
                },
            }
        },
        "virustotal",
        {
            "verdict": "malicious",
            "stats": {
                "malicious": 2,
                "suspicious": 1,
                "harmless": 60,
                "undetected": 20,
                "timeout": 0,
            },
            "reputation": -5,
            "votes": {"harmless": 1, "malicious": 3},
            "categories": ["malware", "phishing"],
            "last_analysis": "2026-09-21T14:13:20+00:00",
        },
        Confidence.CONFIRMED,
        (404, {"error": {"code": "NotFoundError", "message": "not found"}}),
        [{"data": {}}, {"data": {"attributes": {"last_analysis_stats": 3}}}],
        (401, {"error": {"code": "WrongCredentialsError", "message": "wrong key"}}),
    ),
    Case(
        OtxConnector,
        (EntityType.IP, IP),
        "otx.alienvault.com",
        f"/api/v1/indicators/IPv4/{IP}/general",
        {
            "pulse_info": {
                "count": 2,
                "pulses": [
                    {
                        "id": "5f1a2b3c4d5e6f7a8b9c0d1e",
                        "name": "Invented campaign",
                        "created": "2026-10-01T08:00:00",
                        "modified": "2026-10-02T08:00:00",
                        "tags": ["phishing", "Phishing", "phishing"],
                    },
                    {"id": "../x", "name": "Second", "tags": "not a list"},
                ],
            },
            "validation": [{"source": "invented", "name": "Example allow list"}],
        },
        "otx_pulses",
        {
            "pulses": [
                {
                    "name": "Invented campaign",
                    "created": "2026-10-01T08:00:00+00:00",
                    "modified": "2026-10-02T08:00:00+00:00",
                    "tags": ["Phishing", "phishing"],
                    "url": "https://otx.alienvault.com/pulse/5f1a2b3c4d5e6f7a8b9c0d1e",
                },
                {"name": "Second", "created": None, "modified": None, "tags": [], "url": None},
            ],
            "count": 2,
            "total": 2,
            "allowlisted": ["Example allow list"],
        },
        Confidence.WEAK,
        (200, {"pulse_info": {"count": 0, "pulses": []}, "validation": []}),
        [{"pulse_info": {}}, {"pulse_info": {"pulses": ["x"]}}],
        (403, {"detail": "Authentication required"}),
    ),
    Case(
        AbuseIpDbConnector,
        (EntityType.IP, IP),
        "api.abuseipdb.com",
        "/api/v2/check",
        {
            "data": {
                "ipAddress": IP,
                "isPublic": True,
                "abuseConfidenceScore": 75,
                "totalReports": 12,
                "numDistinctUsers": 5,
                "lastReportedAt": "2026-12-17T10:00:00+00:00",
                "isWhitelisted": False,
                "usageType": "Data Center/Web Hosting/Transit",
                "isp": "Example Hosting",
                "domain": "example.net",
                "isTor": False,
                "countryCode": "US",
                "hostnames": [],
            }
        },
        "abuseipdb_report",
        {
            "score": 75,
            "reports": 12,
            "reporters": 5,
            "last_reported": "2026-12-17T10:00:00+00:00",
            "days": 90,
            "allowlisted": False,
            "usage_type": "Data Center/Web Hosting/Transit",
            "isp": "Example Hosting",
            "domain": "example.net",
            "tor": False,
            "country": "US",
        },
        Confidence.CONFIRMED,
        (200, {"data": {"totalReports": 0, "abuseConfidenceScore": 0}}),
        [{"data": []}, {"data": {"totalReports": "1", "abuseConfidenceScore": 0}}],
        (401, {"errors": [{"detail": "Authentication failed.", "status": 401}]}),
    ),
    Case(
        GreyNoiseConnector,
        (EntityType.IP, IP),
        "api.greynoise.io",
        f"/v3/community/{IP}",
        {
            "ip": IP,
            "noise": True,
            "riot": False,
            "classification": "malicious",
            "name": "unknown",
            "link": f"https://viz.greynoise.io/ip/{IP}",
            "last_seen": "2026-12-17",
            "message": "Success",
        },
        "greynoise",
        {
            "noise": True,
            "riot": False,
            "classification": "malicious",
            "name": "unknown",
            "last_seen": "2026-12-17T00:00:00+00:00",
        },
        Confidence.CONFIRMED,
        (404, {"ip": IP, "noise": False, "riot": False, "message": "IP not observed."}),
        [{"noise": "yes", "riot": False}],
        (401, {"message": "Authentication Error has Occurred, check your API Key"}),
    ),
    Case(
        UrlhausConnector,
        (EntityType.DOMAIN, "example.com"),
        "urlhaus-api.abuse.ch",
        "/v1/host/",
        {
            "query_status": "ok",
            "urlhaus_reference": "https://urlhaus.abuse.ch/host/example.com/",
            "host": "example.com",
            "firstseen": "2026-11-01 10:00:00 UTC",
            "url_count": "3",
            "blacklists": {"spamhaus_dbl": "not listed", "surbl": "not listed"},
            "urls": [
                {
                    "url": "http://example.com/a.exe",
                    "url_status": "online",
                    "date_added": "2026-11-01 10:00:00 UTC",
                    "threat": "malware_download",
                    "tags": ["exe", "Invented"],
                },
                {
                    "url": "http://example.com/b.zip",
                    "url_status": "offline",
                    "date_added": "2026-11-02 10:00:00 UTC",
                    "threat": "malware_download",
                    "tags": None,
                },
            ],
        },
        "urlhaus_host",
        {
            "urls": [
                {
                    "url": "http://example.com/a.exe",
                    "status": "online",
                    "added": "2026-11-01T10:00:00+00:00",
                    "threat": "malware_download",
                    "tags": ["Invented", "exe"],
                },
                {
                    "url": "http://example.com/b.zip",
                    "status": "offline",
                    "added": "2026-11-02T10:00:00+00:00",
                    "threat": "malware_download",
                    "tags": [],
                },
            ],
            "count": 2,
            "total": 3,
            "online": 1,
            "first_seen": "2026-11-01T10:00:00+00:00",
            "blacklists": {"spamhaus_dbl": "not listed", "surbl": "not listed"},
        },
        Confidence.CONFIRMED,
        (200, {"query_status": "no_results"}),
        [{"query_status": "ok", "urls": {}}, {"query_status": "ok", "urls": [1]}],
        (401, {"query_status": "unknown_auth_key"}),
        method="POST",
    ),
    Case(
        ThreatFoxConnector,
        (EntityType.DOMAIN, "example.com"),
        "threatfox-api.abuse.ch",
        "/api/v1/",
        {
            "query_status": "ok",
            "data": [
                {
                    "id": "41",
                    "ioc": "example.com",
                    "threat_type": "botnet_cc",
                    "ioc_type": "domain",
                    "malware_printable": "Invented Bot",
                    "confidence_level": 75,
                    "first_seen": "2026-11-03 08:00:00 UTC",
                    "last_seen": None,
                    "tags": ["Invented"],
                }
            ],
        },
        "threatfox_iocs",
        {
            "iocs": [
                {
                    "ioc": "example.com",
                    "type": "domain",
                    "threat": "botnet_cc",
                    "malware": "Invented Bot",
                    "confidence": 75,
                    "first_seen": "2026-11-03T08:00:00+00:00",
                    "last_seen": None,
                    "tags": ["Invented"],
                    "url": "https://threatfox.abuse.ch/ioc/41/",
                }
            ],
            "count": 1,
            "total": 1,
        },
        Confidence.LIKELY,
        (200, {"query_status": "no_result", "data": "Your search did not yield any results"}),
        [{"query_status": "ok", "data": "x"}, {"query_status": "ok", "data": [1]}],
        (401, {"query_status": "unknown_auth_key"}),
        method="POST",
    ),
    Case(
        SafeBrowsingConnector,
        (EntityType.DOMAIN, "example.com"),
        "safebrowsing.googleapis.com",
        "/v4/threatMatches:find",
        {
            "matches": [
                {
                    "threatType": "SOCIAL_ENGINEERING",
                    "platformType": "ANY_PLATFORM",
                    "threat": {"url": "http://example.com/"},
                    "cacheDuration": "300s",
                    "threatEntryType": "URL",
                }
            ]
        },
        "safe_browsing",
        {
            "threats": [
                {
                    "threat": "SOCIAL_ENGINEERING",
                    "platform": "ANY_PLATFORM",
                    "url": "http://example.com/",
                }
            ],
            "checked": ["http://example.com/", "https://example.com/"],
            "advisory": "https://developers.google.com/safe-browsing/v4/advisory",
        },
        Confidence.CONFIRMED,
        (200, {}),
        [{"matches": {}}, {"matches": [1]}],
        (400, {"error": {"code": 400, "status": "INVALID_ARGUMENT", "reason": "API_KEY_INVALID"}}),
        method="POST",
    ),
]
IDS = [case.connector.meta.name for case in CASES]


def route(mock: respx.MockRouter, case: Case) -> respx.Route:
    method = mock.post if case.method == "POST" else mock.get
    return method(scheme="https", host=pinned(case.host), path=case.path)


def answer(target: respx.Route, status: int, body: Any) -> None:
    if isinstance(body, bytes):
        target.respond(status, content=body)
    else:
        target.respond(status, json=body)


def run(case: Case, entity: tuple[EntityType, str] | None = None) -> list[Any]:
    return ConnectorHarness(api_key=KEY).run(
        case.connector(), make_entity(*(entity or case.entity))
    )


def case_of(connector: type[Connector]) -> Case:
    return next(case for case in CASES if case.connector is connector)


def test_every_source_has_a_case() -> None:
    assert {case.connector for case in CASES} == set(THREAT_INTEL_CONNECTORS)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_normal_response(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        answer(route(mock, case), 200, case.found)
        [result] = run(case)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == case.kind
    assert dict(finding.data) == case.data
    assert finding.confidence is case.confidence
    assert finding.evidence_url.startswith("https://")
    assert not finding.links


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_nothing_known_is_not_found(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        answer(route(mock, case), *case.missing)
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


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_a_rejected_key_is_blocked_and_named(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        answer(route(mock, case), *case.bad_key)
        with pytest.raises(BlockedError) as raised:
            run(case)
    assert case.connector.meta.api_key_env in str(raised.value)
    assert KEY not in str(raised.value)


# --- keys and the opt-in rule ------------------------------------------------------------

HEADERS = {
    "virustotal": "x-apikey",
    "otx": "x-otx-api-key",
    "abuseipdb": "key",
    "greynoise": "key",
    "urlhaus": "auth-key",
    "threatfox": "auth-key",
}


@pytest.mark.parametrize("case", [c for c in CASES if c.connector.meta.name in HEADERS], ids=str)
def test_the_key_goes_in_its_header(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, case)
        answer(sent, 200, case.found)
        run(case)
    request = sent.calls.last.request
    assert request.headers[HEADERS[case.connector.meta.name]] == KEY
    assert KEY not in str(request.url)


def test_safe_browsing_key_is_kept_out_of_logs(caplog: pytest.LogCaptureFixture) -> None:
    case = case_of(SafeBrowsingConnector)
    caplog.set_level(logging.DEBUG)
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, case)
        answer(sent, 200, {})
        run(case)
    request = sent.calls.last.request
    assert request.url.params["key"] == KEY
    body = json.loads(request.content)
    assert body["threatInfo"]["threatEntries"] == [
        {"url": "http://example.com/"},
        {"url": "https://example.com/"},
    ]
    assert KEY not in caplog.text


@pytest.mark.parametrize("connector", THREAT_INTEL_CONNECTORS, ids=str)
def test_every_source_is_opt_in_and_named_in_the_plan(connector: type[Connector]) -> None:
    meta = connector.meta
    assert meta.opt_in and meta.key_required and meta.api_key_env
    assert meta.commercial_use == "forbidden"
    planned = (
        engine.DOMAIN_SOURCES
        + engine.IP_SOURCES
        + engine.DEEP_HOST_SOURCES
        + engine.DEEP_IP_SOURCES
    )
    assert meta.name in planned


# --- source details ----------------------------------------------------------------------


def test_virustotal_address_keeps_its_network() -> None:
    case = case_of(VirusTotalConnector)
    found = json.loads(json.dumps(case.found))
    found["data"]["attributes"].update(
        {"asn": 64500, "as_owner": "Example Net", "network": "93.184.216.0/24", "country": "US"}
    )
    found["data"]["attributes"]["last_analysis_stats"] = {"malicious": 0, "harmless": 70}
    with respx.mock(assert_all_called=False) as mock:
        sent = mock.get(scheme="https", host=pinned(case.host), path=f"/api/v3/ip_addresses/{IP}")
        sent.respond(200, json=found)
        [result] = run(case, (EntityType.IP, IP))
    data = result.findings[0].data
    assert data["verdict"] == "no_detections"
    assert (data["asn"], data["as_owner"], data["network"], data["country"]) == (
        64500,
        "Example Net",
        "93.184.216.0/24",
        "US",
    )
    assert result.findings[0].evidence_url == f"https://www.virustotal.com/gui/ip-address/{IP}"


def test_otx_asks_the_hostname_section_for_a_host() -> None:
    case = case_of(OtxConnector)
    with respx.mock(assert_all_called=False) as mock:
        sent = mock.get(
            scheme="https",
            host=pinned(case.host),
            path="/api/v1/indicators/hostname/www.example.com/general",
        )
        sent.respond(200, json=case.missing[1])
        [result] = run(case, (EntityType.HOST, "www.example.com"))
    assert result.outcome is Outcome.NOT_FOUND


def test_otx_names_an_allow_list_when_no_pulse_does() -> None:
    case = case_of(OtxConnector)
    body = {"pulse_info": {"count": 0, "pulses": []}, "validation": [{"name": "Invented list"}]}
    with respx.mock(assert_all_called=False) as mock:
        answer(route(mock, case), 200, body)
        [result] = run(case)
    assert result.outcome is Outcome.NOT_FOUND
    assert "Invented list" in result.message


def test_abuseipdb_low_score_is_weak() -> None:
    case = case_of(AbuseIpDbConnector)
    found = json.loads(json.dumps(case.found))
    found["data"]["abuseConfidenceScore"] = 10
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, case)
        answer(sent, 200, found)
        [result] = run(case)
    assert result.findings[0].confidence is Confidence.WEAK
    params = sent.calls.last.request.url.params
    assert (params["ipAddress"], params["maxAgeInDays"]) == (IP, "90")


def test_greynoise_skips_ipv6_without_a_request() -> None:
    case = case_of(GreyNoiseConnector)
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, case)
        [result] = run(case, (EntityType.IP, "2001:db8::1"))
    assert result.outcome is Outcome.SKIPPED
    assert not sent.called


@pytest.mark.parametrize(
    "connector",
    [VirusTotalConnector, OtxConnector, AbuseIpDbConnector, GreyNoiseConnector, UrlhausConnector],
    ids=str,
)
def test_private_address_is_skipped_without_a_request(connector: type[Connector]) -> None:
    with respx.mock(assert_all_called=False) as mock:
        any_request = mock.route()
        [result] = ConnectorHarness(api_key=KEY).run(
            connector(), make_entity(EntityType.IP, "10.0.0.1")
        )
    assert result.outcome is Outcome.SKIPPED
    assert not any_request.called


def test_urlhaus_sends_the_host_as_a_form_field() -> None:
    case = case_of(UrlhausConnector)
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, case)
        answer(sent, 200, case.missing[1])
        run(case)
    request = sent.calls.last.request
    assert request.headers["content-type"] == "application/x-www-form-urlencoded"
    assert request.content == b"host=example.com"


def test_urlhaus_reads_the_misspelled_status_field() -> None:
    case = case_of(UrlhausConnector)
    with respx.mock(assert_all_called=False) as mock:
        answer(route(mock, case), 200, {"query_staus": "no_results"})
        [result] = run(case)
    assert result.outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize(
    ("connector", "body"),
    [
        (UrlhausConnector, {"query_status": "invalid_host"}),
        (ThreatFoxConnector, {"query_status": "illegal_search_term"}),
        (UrlhausConnector, {}),
    ],
    ids=str,
)
def test_an_unknown_status_is_unknown_not_not_found(
    connector: type[Connector], body: dict[str, Any]
) -> None:
    case = case_of(connector)
    with respx.mock(assert_all_called=False) as mock:
        answer(route(mock, case), 200, body)
        [result] = run(case)
    assert result.outcome is Outcome.UNKNOWN


def test_threatfox_asks_for_an_exact_match() -> None:
    case = case_of(ThreatFoxConnector)
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, case)
        answer(sent, 200, case.missing[1])
        run(case)
    assert json.loads(sent.calls.last.request.content) == {
        "query": "search_ioc",
        "search_term": "example.com",
        "exact_match": True,
    }


# --- urlscan.io with an optional key -----------------------------------------------------


def urlscan_route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("urlscan.io"), path="/api/v1/search/")


def test_urlscan_sends_its_key_when_one_is_set() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = urlscan_route(mock)
        sent.respond(200, json={"results": [], "total": 0})
        ConnectorHarness(api_key=KEY).run(
            UrlscanConnector(), make_entity(EntityType.DOMAIN, "example.com")
        )
    assert sent.calls.last.request.headers["api-key"] == KEY


def test_urlscan_works_without_a_key() -> None:
    assert not UrlscanConnector.meta.key_required
    assert not UrlscanConnector.meta.opt_in
    with respx.mock(assert_all_called=False) as mock:
        sent = urlscan_route(mock)
        sent.respond(200, json={"results": [], "total": 0})
        ConnectorHarness().run(UrlscanConnector(), make_entity(EntityType.DOMAIN, "example.com"))
    assert "api-key" not in sent.calls.last.request.headers


def test_urlscan_rejected_key_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        urlscan_route(mock).respond(401, json={"message": "bad key"})
        with pytest.raises(BlockedError, match="URLSCAN_API_KEY"):
            ConnectorHarness(api_key=KEY).run(
                UrlscanConnector(), make_entity(EntityType.DOMAIN, "example.com")
            )
