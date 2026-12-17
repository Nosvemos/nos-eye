"""Shodan InternetDB connector: the five cases of PLAN.md section 14."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, fixture, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.internetdb import InternetDbConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

IP = make_entity(EntityType.IP, "93.184.216.34")


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("internetdb.shodan.io"), path="/93.184.216.34")


def test_normal_response() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=fixture("internetdb_example.json"))
        [result] = ConnectorHarness().run(InternetDbConnector(), IP)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "internetdb"
    assert finding.data["ports"] == [80, 443]
    assert finding.data["cpes"] == ["cpe:/a:example:web_server"]
    assert finding.confidence is Confidence.WEAK
    assert finding.evidence_url == "https://internetdb.shodan.io/93.184.216.34"
    assert finding.links == (
        Link("reverse_hostname", EntityRef(EntityType.HOST, "www.example.com")),
        Link("reverse_hostname", EntityRef(EntityType.HOST, "example.com")),
    )


def test_no_data_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(404, json={"detail": "No information available"})
        [result] = ConnectorHarness().run(InternetDbConnector(), IP)
    assert result.outcome is Outcome.NOT_FOUND


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429)
        with pytest.raises(BlockedError):
            ConnectorHarness().run(InternetDbConnector(), IP)


@pytest.mark.parametrize("body", [b"<html></html>", b"[]", b'{"ports": "80"}'])
def test_malformed_response(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(200, content=body)
        with pytest.raises(MalformedResponseError):
            ConnectorHarness().run(InternetDbConnector(), IP)


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            ConnectorHarness().run(InternetDbConnector(), IP)
