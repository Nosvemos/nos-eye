"""Edge cases of the network gateway: bad settings, bad URLs, and odd headers.

No test here opens a real connection: respx answers every request, and the
fake resolver answers every DNS lookup.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from email.utils import format_datetime
from typing import Any

import httpx
import pytest
import respx
from fakes import PUBLIC_IP, START, FakeClock, FakeResolver

from nos_eye.models import Outcome
from nos_eye.net.errors import GatewayError, RateLimitedError, TargetRejectedError
from nos_eye.net.gateway import Gateway, MemoryAuditSink, Response, SourcePolicy
from nos_eye.net.limiter import Rate

HOST = "api.example.com"
URL = f"https://{HOST}/v1/item"
PINNED = f"https://{PUBLIC_IP}/v1/item"


def make_policy(**overrides: Any) -> SourcePolicy:
    values: dict[str, Any] = {
        "name": "demo",
        "hosts": frozenset({HOST}),
        "storage": "allowed",
        "rate": Rate(100, per_seconds=1),
    }
    values.update(overrides)
    return SourcePolicy(**values)


class Harness:
    def __init__(self) -> None:
        self.clock = FakeClock()
        self.resolver = FakeResolver({HOST: [PUBLIC_IP]})
        self.audit = MemoryAuditSink()
        self.gateway = Gateway(resolver=self.resolver, clock=self.clock, audit=self.audit)

    def get(
        self, url: str = URL, *, policy: SourcePolicy | None = None, repeat: int = 1
    ) -> list[Response]:
        async def main() -> list[Response]:
            async with self.gateway:
                http = self.gateway.for_source(policy or make_policy())
                return [await http.get(url) for _ in range(repeat)]

        return asyncio.run(main())

    def post(self, url: str, **kwargs: Any) -> Response:
        async def main() -> Response:
            async with self.gateway:
                return await self.gateway.for_source(make_policy()).post(url, **kwargs)

        return asyncio.run(main())

    def audited(self) -> list[tuple[str, int | None, Outcome | None]]:
        return [(entry.host, entry.status, entry.outcome) for entry in self.audit.entries]


# --- Settings that make no sense are refused --------------------------------


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"name": ""}, "A source needs a name."),
        ({"storage": "forever"}, "Unknown storage rule: 'forever'"),
        ({"hosts": frozenset()}, "A source needs at least one allowed host."),
        ({"timeout": 0}, "The timeout must be positive."),
        ({"timeout": float("nan")}, "The timeout must be positive."),
        ({"max_bytes": 0}, "The size limit must be positive."),
    ],
    ids=["no-name", "storage", "no-hosts", "zero-timeout", "nan-timeout", "zero-size"],
)
def test_source_policy_refuses_invalid_settings(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError) as info:
        make_policy(**overrides)

    assert str(info.value) == message


def test_source_that_names_its_hosts_per_call_needs_no_fixed_hosts() -> None:
    policy = make_policy(hosts=frozenset(), per_call_hosts=True)

    assert policy.hosts == frozenset()


@pytest.mark.parametrize(
    ("settings", "message"),
    [
        ({"max_connections_per_host": 0}, "At least one connection per host is needed."),
        ({"max_requests": -1}, "The request budget must not be negative."),
    ],
    ids=["no-connections", "negative-budget"],
)
def test_gateway_refuses_invalid_limits(settings: dict[str, int], message: str) -> None:
    with pytest.raises(ValueError) as info:
        Gateway(resolver=FakeResolver(), **settings)

    assert str(info.value) == message


# --- Response text ----------------------------------------------------------


def test_text_with_an_unknown_charset_is_read_as_utf8() -> None:
    response = Response(
        status=200,
        headers={"content-type": "text/plain; charset=no-such-charset"},
        body="caf\u00e9".encode(),
        url=URL,
    )

    assert response.text() == "caf\u00e9"


# --- URLs that cannot be parsed or are not allowed ---------------------------


def test_get_of_an_unparsable_url_is_rejected_and_audited() -> None:
    harness = Harness()

    with respx.mock(assert_all_called=False) as mock:
        route = mock.route()
        with pytest.raises(TargetRejectedError) as info:
            harness.get(f"https://{HOST}:port/v1/item")

    assert str(info.value) == "The URL is not valid."
    assert info.value.outcome is Outcome.ERROR
    assert not route.called
    assert harness.resolver.queries == []
    assert harness.audited() == [("unknown", None, Outcome.ERROR)]


def test_post_to_an_unlisted_host_is_rejected_and_audited() -> None:
    harness = Harness()

    with respx.mock(assert_all_called=False) as mock:
        route = mock.route()
        with pytest.raises(TargetRejectedError) as info:
            harness.post("https://other.example.com/v1/item", json_body={"a": 1})

    assert info.value.host == "other.example.com"
    assert not route.called
    assert harness.resolver.queries == []
    assert harness.audited() == [("other.example.com", None, Outcome.ERROR)]


def test_post_of_an_unparsable_url_is_audited_without_a_host() -> None:
    harness = Harness()

    with respx.mock(assert_all_called=False) as mock:
        route = mock.route()
        with pytest.raises(TargetRejectedError):
            harness.post(f"https://{HOST}:port/v1/item", form={"a": "b"})

    assert not route.called
    assert harness.audited() == [("unknown", None, Outcome.ERROR)]


# --- A rate with no room ----------------------------------------------------


def test_request_with_no_room_in_the_rate_is_skipped_not_sent() -> None:
    harness = Harness()
    policy = make_policy(rate=Rate(1, per_seconds=3600))

    with respx.mock() as mock:
        route = mock.get(PINNED).respond(200)
        with pytest.raises(GatewayError) as info:
            harness.get(policy=policy, repeat=2)

    # The source never refused anything, so this is a skipped request, not a block.
    assert isinstance(info.value, RateLimitedError)
    assert info.value.outcome is Outcome.SKIPPED
    assert route.call_count == 1
    assert harness.clock.sleeps == []
    assert harness.audited() == [(HOST, 200, None), (HOST, None, Outcome.SKIPPED)]


# --- IP literals ------------------------------------------------------------


def test_ip_literal_url_is_contacted_without_dns_or_sni() -> None:
    harness = Harness()
    policy = make_policy(hosts=frozenset({PUBLIC_IP}))

    with respx.mock() as mock:
        route = mock.get(PINNED).respond(200, text="ok")
        [response] = harness.get(PINNED, policy=policy)

    sent = route.calls.last.request
    assert response.text() == "ok"
    assert harness.resolver.queries == []
    assert sent.headers["host"] == PUBLIC_IP
    # There is no host name to put in the TLS handshake.
    assert "sni_hostname" not in sent.extensions


# --- Retry-After values -----------------------------------------------------


@pytest.mark.parametrize("value", ["soon", "-5", "1.5", ""])
def test_unreadable_retry_after_falls_back_to_backoff(value: str) -> None:
    harness = Harness()

    with respx.mock() as mock:
        mock.get(PINNED).mock(
            side_effect=[
                httpx.Response(429, headers={"Retry-After": value}),
                httpx.Response(200, text="ok"),
            ]
        )
        [response] = harness.get()

    assert response.status == 200
    assert harness.clock.sleeps == [2.0]


def test_retry_after_date_without_a_time_zone_is_read_as_utc() -> None:
    harness = Harness()
    # A naive datetime is formatted with the zone "-0000", which says "no zone given".
    later = format_datetime((START + timedelta(seconds=30)).replace(tzinfo=None))
    assert later.endswith("-0000")

    with respx.mock() as mock:
        mock.get(PINNED).mock(
            side_effect=[
                httpx.Response(503, headers={"Retry-After": later}),
                httpx.Response(200),
            ]
        )
        [response] = harness.get()

    assert response.status == 200
    assert harness.clock.sleeps == [30.0]
