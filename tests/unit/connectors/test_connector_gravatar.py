"""Gravatar connector: the five cases of PLAN.md section 14, and privacy."""

from __future__ import annotations

import hashlib

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.gravatar import GravatarConnector, email_hash
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

ADDRESS = make_entity(EntityType.EMAIL, "Someone@Example.com")
HASH = hashlib.sha256(b"someone@example.com").hexdigest()
PROFILE = {
    "hash": HASH,
    "display_name": "Invented Person",
    "profile_url": "https://gravatar.com/inventedperson",
    "avatar_url": f"https://0.gravatar.com/avatar/{HASH}",
    "location": "Example City",
    "description": "Invented biography",
    "job_title": "Tester",
    "company": "Example Widgets",
    "verified_accounts": [
        {"service_type": "github", "service_label": "GitHub", "url": "https://github.com/invented"},
        {
            "service_type": "x",
            "service_label": "X",
            "url": "https://x.example/hidden",
            "is_hidden": True,
        },
        {"service_type": "bad", "service_label": "Bad", "url": "javascript:alert(1)"},
    ],
}
KEY = "test-gravatar-key"


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("api.gravatar.com"), path=f"/v3/profiles/{HASH}")


def test_hash_follows_gravatar_rules() -> None:
    assert email_hash("  Someone@Example.com ") == HASH


def test_normal_response_keeps_no_personal_details() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock).respond(json=PROFILE)
        [result] = ConnectorHarness(api_key=KEY).run(GravatarConnector(), ADDRESS)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.data == {
        "hash": HASH,
        "profile_url": "https://gravatar.com/inventedperson",
        "avatar_url": f"https://0.gravatar.com/avatar/{HASH}",
        "verified_accounts": [{"service": "GitHub", "url": "https://github.com/invented"}],
        "number_verified_accounts": None,
    }
    assert finding.confidence is Confidence.CONFIRMED
    assert (
        Link("verified_account", EntityRef.of(EntityType.ACCOUNT, "https://github.com/invented"))
        in finding.links
    )
    request = sent.calls.last.request
    assert "someone" not in str(request.url).lower()
    assert request.headers["authorization"] == f"Bearer {KEY}"


def test_no_profile_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = route(mock).respond(404, json={"error": "Profile not found", "code": "not_found"})
        [result] = ConnectorHarness().run(GravatarConnector(), ADDRESS)
    assert result.outcome is Outcome.NOT_FOUND
    assert "authorization" not in sent.calls.last.request.headers


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429, json={"error": "Too many", "code": "rate_limit_exceeded"})
        with pytest.raises(BlockedError):
            ConnectorHarness().run(GravatarConnector(), ADDRESS)


@pytest.mark.parametrize(
    "body",
    [
        b"<html></html>",
        b"[]",
        b'{"hash": "x"}',
        b'{"profile_url": "ftp://gravatar.com/x"}',
        b'{"profile_url": "https://gravatar.com/x", "verified_accounts": "many"}',
    ],
)
def test_malformed_response(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(200, content=body)
        with pytest.raises(MalformedResponseError):
            ConnectorHarness().run(GravatarConnector(), ADDRESS)


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            ConnectorHarness().run(GravatarConnector(), ADDRESS)


def test_a_cut_account_list_is_reported() -> None:
    # Without a key Gravatar returns only some verified accounts, plus the total.
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(json={**PROFILE, "number_verified_accounts": 9})
        [result] = ConnectorHarness().run(GravatarConnector(), ADDRESS)
    assert result.findings[0].data["number_verified_accounts"] == 9
    assert result.message is not None
    assert "9 verified accounts but returned 3" in result.message
    assert "GRAVATAR_API_KEY" in result.message
