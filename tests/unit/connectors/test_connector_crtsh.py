"""crt.sh connector: the five cases of PLAN.md section 14, plus name handling."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, fixture, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.crtsh import CrtShConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

DOMAIN = make_entity(EntityType.DOMAIN, "example.com")


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("crt.sh"), path="/")


def host(value: str) -> Link:
    return Link("named_in_certificate", EntityRef(EntityType.HOST, value))


def test_normal_response() -> None:
    harness = ConnectorHarness()
    with respx.mock(assert_all_called=False) as mock:
        call = route(mock).respond(json=fixture("crtsh_example.json"))
        [result] = harness.run(CrtShConnector(), DOMAIN)
    request = call.calls.last.request
    assert request.url.params["q"] == "%.example.com"
    assert request.url.params["output"] == "json"
    assert request.headers["host"] == "crt.sh"

    assert result.outcome is Outcome.FOUND
    newest, older, smime = result.findings
    assert newest.kind == "certificate"
    assert newest.evidence_url == "https://crt.sh/?id=11000000001"
    assert newest.data["crtsh_id"] == 11000000001
    assert newest.data["names"] == ["example.com", "www.example.com"]
    assert newest.links == (host("www.example.com"),)
    assert newest.confidence is Confidence.LIKELY
    assert newest.fetched_at == harness.clock.now()
    # The wildcard is kept as a name, and its base is the target, so it is not linked.
    assert older.data["names"] == [
        "*.example.com",
        "example.com",
        "mail.example.com",
        "example.org",
    ]
    assert older.links == (host("mail.example.com"), host("example.org"))
    assert older.confidence is Confidence.WEAK
    # S/MIME certificates name email addresses, which are not hosts.
    assert smime.data["names"] == []
    assert smime.links == ()


def test_empty_response_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=[])
        [result] = ConnectorHarness().run(CrtShConnector(), DOMAIN)
    assert result.outcome is Outcome.NOT_FOUND
    assert result.findings == ()


def test_rate_limited_is_blocked() -> None:
    harness = ConnectorHarness()
    with respx.mock(assert_all_called=False) as mock:
        call = route(mock).respond(429, headers={"retry-after": "5"})
        with pytest.raises(BlockedError) as caught:
            harness.run(CrtShConnector(), DOMAIN)
    assert caught.value.outcome is Outcome.BLOCKED
    assert call.call_count == 3
    assert [entry.outcome for entry in harness.audit.entries][-1] is Outcome.BLOCKED


@pytest.mark.parametrize(
    "body",
    [
        b"<html>Service unavailable</html>",
        b'{"id": 1}',
        b'[{"id": "1", "name_value": "example.com"}]',
        b'[{"name_value": "example.com"}]',
    ],
)
def test_malformed_response(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(200, content=body)
        with pytest.raises(MalformedResponseError) as caught:
            ConnectorHarness().run(CrtShConnector(), DOMAIN)
    assert caught.value.outcome is Outcome.ERROR


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError) as caught:
            ConnectorHarness().run(CrtShConnector(), DOMAIN)
    assert caught.value.outcome is Outcome.ERROR


def test_server_error_is_error() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(502)
        with pytest.raises(Exception) as caught:
            ConnectorHarness().run(CrtShConnector(), DOMAIN)
    assert getattr(caught.value, "outcome", None) is Outcome.ERROR


def test_many_certificates_are_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("nos_eye.connectors.crtsh.MAX_CERTIFICATES", 2)
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json=fixture("crtsh_example.json"))
        [result] = ConnectorHarness().run(CrtShConnector(), DOMAIN)
    assert [finding.data["crtsh_id"] for finding in result.findings] == [
        11000000001,
        10000000002,
    ]
    assert result.message == "Only the newest 2 of 3 certificates were kept."
