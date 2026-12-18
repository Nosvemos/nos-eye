"""keys.openpgp.org connector: the five cases of PLAN.md section 14."""

from __future__ import annotations

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.openpgp import OpenPgpConnector
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError

EMAIL = make_entity(EntityType.EMAIL, "sample@example.com")
FPR = "0123456789ABCDEF0123456789ABCDEF01234567"
INDEX = (
    "info:1:1\n"
    f"pub:{FPR.lower()}:22:256:1700000000::\n"
    "uid:Sample%20Person%20%3Csample@example.com%3E:1700000000::\n"
    "uid:Sample%20Person%20%3Cother@example.org%3E:1700000000::\n"
)


def route(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("keys.openpgp.org"), path="/pks/lookup")


def run() -> list:  # type: ignore[type-arg]
    return ConnectorHarness().run(OpenPgpConnector(), EMAIL)


def test_normal_response_drops_names() -> None:
    with respx.mock(assert_all_called=False) as mock:
        r = route(mock)
        r.respond(text=INDEX)
        [result] = run()
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "pgp_key"
    assert finding.data == {
        "fingerprint": FPR,
        "algorithm": 22,
        "bits": 256,
        "created": "2023-11-14T22:13:20+00:00",
        "expires": None,
        "revoked": False,
        "emails": ["sample@example.com", "other@example.org"],
    }
    assert "Sample Person" not in str(finding.data)
    assert finding.confidence is Confidence.CONFIRMED
    params = r.calls.last.request.url.params
    assert (params["op"], params["options"], params["search"]) == (
        "index",
        "mr",
        "sample@example.com",
    )


def test_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(404, text="No results found")
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND


def test_empty_index_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(text="info:1:0\n")
        [result] = run()
    assert result.outcome is Outcome.NOT_FOUND


def test_key_for_another_address_is_unknown() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(text=f"info:1:1\npub:{FPR}:1:4096:1::\nuid:%3Cx@example.org%3E::\n")
        [result] = run()
    assert result.outcome is Outcome.UNKNOWN


def test_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(429)
        with pytest.raises(BlockedError):
            run()


@pytest.mark.parametrize("body", ["<html></html>", "info:1:1\npub:nothex:1\n", "info:1:1\nuid:x\n"])
def test_malformed_response(body: str) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(text=body)
        with pytest.raises(MalformedResponseError):
            run()


def test_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run()


def test_bare_address_as_user_id_is_found() -> None:
    index = (
        f"info:1:1\npub:{FPR.lower()}:22:256:1700000000::\nuid:sample@example.com:1700000000::\n"
    )
    with respx.mock(assert_all_called=False) as mock:
        route(mock).respond(text=index)
        [result] = run()
    assert result.outcome is Outcome.FOUND
    assert result.findings[0].data["emails"] == ["sample@example.com"]
