"""Cert Spotter connector: the five cases of PLAN.md section 14."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, fixture, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.certspotter import CertSpotterConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")
SHA = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("api.certspotter.com"), path="/v1/issuances")


def test_normal_response() -> None:
    with respx.mock(assert_all_called=False) as mock:
        call = route(mock).respond(json=fixture("certspotter_example.json"))
        [result] = ConnectorHarness().run(CertSpotterConnector(), DOMAIN)
    params = call.calls.last.request.url.params
    assert params["domain"] == "example.com"
    assert params["include_subdomains"] == "true"
    assert params.get_list("expand") == ["dns_names", "issuer"]

    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "certificate"
    assert finding.data["cert_sha256"] == SHA
    assert finding.data["issuer"] == "Example Trust"
    assert finding.data["revoked"] is False
    assert finding.confidence is Confidence.LIKELY
    assert finding.evidence_url is not None
    assert finding.evidence_url.startswith("https://api.certspotter.com/v1/issuances?")
    assert finding.links == (
        Link("has_certificate", EntityRef(EntityType.CERTIFICATE, SHA)),
        Link("named_in_certificate", EntityRef(EntityType.HOST, "www.example.com")),
        Link("named_in_certificate", EntityRef(EntityType.HOST, "api.example.com")),
    )


def test_empty_response_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=[])
        [result] = ConnectorHarness().run(CertSpotterConnector(), DOMAIN)
    assert result.outcome is Outcome.NOT_FOUND


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429, headers={"retry-after": "60"})
        with pytest.raises(BlockedError):
            ConnectorHarness().run(CertSpotterConnector(), DOMAIN)


@pytest.mark.parametrize(
    "body",
    [b"not json", b"{}", b'[{"cert_sha256": "ab"}]', b'[{"cert_sha256": "ab", "dns_names": [1]}]'],
)
def test_malformed_response(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(200, content=body)
        with pytest.raises(MalformedResponseError):
            ConnectorHarness().run(CertSpotterConnector(), DOMAIN)


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).mock(side_effect=httpx.ConnectTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            ConnectorHarness().run(CertSpotterConnector(), DOMAIN)


def test_unauthorized_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(401, json={"code": "unauthorized"})
        with pytest.raises(BlockedError):
            ConnectorHarness().run(CertSpotterConnector(), DOMAIN)


def test_precertificate_without_hash_is_kept() -> None:
    issuance = {"id": "1", "cert_sha256": None, "dns_names": ["www.example.com"]}
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=[issuance])
        [result] = ConnectorHarness().run(CertSpotterConnector(), DOMAIN)
    [finding] = result.findings
    assert finding.data["cert_sha256"] is None
    assert finding.links == (
        Link("named_in_certificate", EntityRef(EntityType.HOST, "www.example.com")),
    )


def test_the_newest_certificates_are_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("nos_eye.connectors.certspotter.MAX_CERTIFICATES", 2)
    body = [{"id": str(n), "cert_sha256": None, "dns_names": []} for n in range(5)]
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=body)
        [result] = ConnectorHarness().run(CertSpotterConnector(), DOMAIN)
    assert [f.data["certspotter_id"] for f in result.findings] == ["3", "4"]
    assert result.message is not None and "newest 2 of 5" in result.message
