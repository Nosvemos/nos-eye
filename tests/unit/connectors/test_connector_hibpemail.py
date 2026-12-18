"""HIBP pastes and stealer logs for one address: PLAN.md section 14, the key, and scope."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import Connector
from nos_eye.connectors.hibpemail import HibpPastesConnector, HibpStealerEmailConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

ADDRESS = make_entity(EntityType.EMAIL, "someone@example.com")
# HIBP's documented test key format: 32 hexadecimal characters. Not a real key.
KEY = "0" * 32
PASTES_PATH = "/api/v3/pasteaccount/someone@example.com"
STEALER_PATH = "/api/v3/stealerlogsbyemail/someone@example.com"
CASES: list[tuple[type[Connector], str]] = [
    (HibpPastesConnector, PASTES_PATH),
    (HibpStealerEmailConnector, STEALER_PATH),
]
PASTES = [
    {
        "Source": "Pastebin",
        "Id": "abc123",
        "Title": "dump",
        "Date": "2014-03-04T19:14:54Z",
        "EmailCount": 139,
    },
    {"Source": "Pastie", "Id": "7152479", "Date": None, "EmailCount": 30},
]


def route(mock: respx.MockRouter, path: str) -> respx.Route:
    return mock.get(scheme="https", host=pinned("haveibeenpwned.com"), path=path)


def run(connector: type[Connector]) -> list[Any]:
    return ConnectorHarness(api_key=KEY).run(connector(), ADDRESS)


def test_meta() -> None:
    assert HibpPastesConnector.meta.key_required
    assert not HibpPastesConnector.meta.needs_authorization
    assert HibpStealerEmailConnector.meta.key_required
    assert HibpStealerEmailConnector.meta.needs_authorization
    for connector, _ in CASES:
        assert EntityType.EMAIL in connector.meta.accepts


def test_pastes_keep_no_id_or_link() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock, PASTES_PATH).respond(json=PASTES)
        [result] = run(HibpPastesConnector)
    assert result.outcome is Outcome.FOUND
    first, second = result.findings
    assert first.kind == "paste"
    assert first.data == {
        "site": "Pastebin",
        "title": "dump",
        "date": "2014-03-04T19:14:54Z",
        "addresses_in_paste": 139,
    }
    assert second.data["date"] is None
    assert "abc123" not in str(first.data) and "abc123" not in (first.evidence_url or "")
    assert first.confidence is Confidence.CONFIRMED
    assert "haveibeenpwned.com" in first.confidence_reason
    request = sent.calls.last.request
    assert request.headers["hibp-api-key"] == KEY
    assert b"/pasteaccount/someone%40example.com" in request.url.raw_path


def test_stealer_websites() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, STEALER_PATH).respond(json=["shop.example", "mail.example", "shop.example"])
        [result] = run(HibpStealerEmailConnector)
    [finding] = result.findings
    assert finding.kind == "stealer_log_websites"
    assert finding.data == {
        "count": 2,
        "websites": ["mail.example", "shop.example"],
        "truncated": False,
    }


@pytest.mark.parametrize(("connector", "path"), CASES)
@pytest.mark.parametrize("answer", [{"status_code": 404}, {"json": []}])
def test_none_is_not_found(connector: type[Connector], path: str, answer: dict[str, Any]) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).respond(**answer)
        [result] = run(connector)
    assert result.outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize(("connector", "path"), CASES)
def test_rate_limited_is_blocked(connector: type[Connector], path: str) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).respond(429, headers={"retry-after": "2"})
        with pytest.raises(BlockedError):
            run(connector)


@pytest.mark.parametrize(("connector", "path"), CASES)
def test_rejected_key_is_blocked(connector: type[Connector], path: str) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).respond(401)
        with pytest.raises(BlockedError, match="HIBP_API_KEY"):
            run(connector)


def test_unverified_domain_is_blocked_with_a_hint() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, STEALER_PATH).respond(403, text="Forbidden")
        with pytest.raises(BlockedError, match=r"(?i)verified"):
            run(HibpStealerEmailConnector)


@pytest.mark.parametrize(("connector", "path"), CASES)
@pytest.mark.parametrize("body", [b"<html></html>", b"{}", b"[1]"])
def test_malformed_response(connector: type[Connector], path: str, body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).respond(200, content=body)
        with pytest.raises(MalformedResponseError):
            run(connector)


@pytest.mark.parametrize(("connector", "path"), CASES)
def test_timeout(connector: type[Connector], path: str) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, path).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run(connector)
