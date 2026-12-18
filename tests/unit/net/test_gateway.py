"""Acceptance tests for the network gateway (PLAN.md, Phase 2).

No test here opens a real connection: respx answers every request, and the
fake resolver answers every DNS lookup.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fakes import OTHER_PUBLIC_IP, PUBLIC_IP, PUBLIC_IPV6, START, FakeClock, FakeResolver

from nos_eye import __version__
from nos_eye.models import Outcome
from nos_eye.net.dns import DnsError
from nos_eye.net.errors import (
    BlockedError,
    ConnectionFailedError,
    GatewayError,
    MalformedResponseError,
    RequestTimeoutError,
    ResponseTooLargeError,
    TargetRejectedError,
    TooManyRedirectsError,
)
from nos_eye.net.gateway import Gateway, MemoryAuditSink, Response, SourcePolicy, Storage
from nos_eye.net.limiter import Rate

HOST = "api.example.com"
URL = f"https://{HOST}/v1/item"
PINNED = f"https://{PUBLIC_IP}/v1/item"
# An invented value shaped like an API key. It is not a real key.
API_KEY = "nk_test_4f1d2c9a7b3e8d6f0a1b2c3d"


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
    def __init__(self, tmp_path: Path, table: dict[str, list[str]] | None = None) -> None:
        self.tmp_path = tmp_path
        self.clock = FakeClock()
        self.resolver = FakeResolver({HOST: [PUBLIC_IP]} if table is None else table)
        self.audit = MemoryAuditSink()
        self.gateway = Gateway(
            resolver=self.resolver,
            clock=self.clock,
            audit=self.audit,
        )

    def get(
        self,
        url: str = URL,
        *,
        policy: SourcePolicy | None = None,
        api_key: str | None = None,
        repeat: int = 1,
        **kwargs: Any,
    ) -> list[Response]:
        async def main() -> list[Response]:
            async with self.gateway:
                http = self.gateway.for_source(policy or make_policy(), api_key=api_key)
                return [await http.get(url, **kwargs) for _ in range(repeat)]

        return asyncio.run(main())

    def fail(self, url: str = URL, **kwargs: Any) -> GatewayError:
        with pytest.raises(GatewayError) as info:
            self.get(url, **kwargs)
        return info.value

    def files_on_disk(self) -> list[Path]:
        return [path for path in self.tmp_path.rglob("*") if path.is_file()]


# --- SSRF: private, local, and cloud-metadata addresses ---------------------


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://[::1]/"],
)
def test_private_address_in_url_is_rejected_without_a_request(tmp_path: Path, url: str) -> None:
    harness = Harness(tmp_path)
    # Even a source that lists these addresses must not reach them.
    policy = make_policy(hosts=frozenset({"127.0.0.1", "169.254.169.254", "::1"}))

    with respx.mock(assert_all_called=False) as mock:
        route = mock.route()
        error = harness.fail(url, policy=policy)

    assert isinstance(error, TargetRejectedError)
    assert error.outcome is Outcome.ERROR
    assert not route.called


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "::1"])
def test_host_resolving_to_private_address_is_rejected(tmp_path: Path, address: str) -> None:
    harness = Harness(tmp_path, {HOST: [address]})

    with respx.mock(assert_all_called=False) as mock:
        route = mock.route()
        error = harness.fail()

    assert isinstance(error, TargetRejectedError)
    assert not route.called
    assert harness.resolver.queries == [HOST]


def test_host_with_one_private_answer_among_public_ones_is_rejected(tmp_path: Path) -> None:
    harness = Harness(tmp_path, {HOST: [PUBLIC_IP, "10.0.0.5"]})

    with respx.mock(assert_all_called=False) as mock:
        route = mock.route()
        error = harness.fail()

    assert isinstance(error, TargetRejectedError)
    assert not route.called


def test_request_goes_to_the_checked_address(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        route = mock.get(PINNED).respond(200, json={"ok": True})
        [response] = harness.get()

    sent = route.calls.last.request
    assert sent.headers["host"] == HOST
    assert sent.extensions["sni_hostname"] == HOST
    assert response.status == 200
    assert response.json() == {"ok": True}
    assert response.url == URL


def test_ipv6_answer_is_used(tmp_path: Path) -> None:
    harness = Harness(tmp_path, {HOST: [PUBLIC_IPV6]})

    with respx.mock() as mock:
        route = mock.get(f"https://[{PUBLIC_IPV6}]/v1/item").respond(200)
        harness.get()

    assert route.calls.last.request.headers["host"] == HOST


def test_unlisted_host_is_rejected_before_dns(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock(assert_all_called=False) as mock:
        route = mock.route()
        error = harness.fail("https://other.example.com/")

    assert isinstance(error, TargetRejectedError)
    assert not route.called
    assert harness.resolver.queries == []


# --- Redirects --------------------------------------------------------------


@pytest.mark.parametrize(
    "location",
    [
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[::ffff:169.254.169.254]/",
    ],
)
def test_redirect_to_private_address_is_rejected(tmp_path: Path, location: str) -> None:
    harness = Harness(tmp_path)
    policy = make_policy(hosts=frozenset({HOST, "127.0.0.1", "169.254.169.254", "::1"}))

    with respx.mock() as mock:
        mock.get(PINNED).respond(302, headers={"Location": location})
        error = harness.fail(policy=policy)

    assert isinstance(error, TargetRejectedError)


def test_redirect_to_host_resolving_to_private_address_is_rejected(tmp_path: Path) -> None:
    harness = Harness(tmp_path, {HOST: [PUBLIC_IP], "internal.example.com": ["10.1.2.3"]})
    policy = make_policy(hosts=frozenset({HOST, "internal.example.com"}))

    with respx.mock(assert_all_called=False) as mock:
        mock.get(PINNED).respond(302, headers={"Location": "https://internal.example.com/x"})
        private = mock.route(host="10.1.2.3")
        error = harness.fail(policy=policy)

    assert isinstance(error, TargetRejectedError)
    assert not private.called
    assert harness.resolver.queries == [HOST, "internal.example.com"]


def test_redirect_to_unlisted_host_is_rejected(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).respond(302, headers={"Location": "https://elsewhere.example.net/"})
        error = harness.fail()

    assert isinstance(error, TargetRejectedError)
    assert harness.resolver.queries == [HOST]


def test_relative_redirect_on_the_same_host_is_followed(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).respond(301, headers={"Location": "/v2/item?page=1"})
        mock.get(f"https://{PUBLIC_IP}/v2/item?page=1").respond(200, text="moved")
        [response] = harness.get()

    assert response.status == 200
    assert response.text() == "moved"
    assert response.url == f"https://{HOST}/v2/item?page=1"


def test_redirect_to_another_allowed_host_drops_caller_headers(tmp_path: Path) -> None:
    harness = Harness(tmp_path, {HOST: [PUBLIC_IP], "cdn.example.com": [OTHER_PUBLIC_IP]})
    policy = make_policy(hosts=frozenset({HOST, "cdn.example.com"}))

    with respx.mock() as mock:
        mock.get(PINNED).respond(302, headers={"Location": "https://cdn.example.com/file"})
        cdn = mock.get(f"https://{OTHER_PUBLIC_IP}/file").respond(200)
        harness.get(policy=policy, headers={"X-Api-Key": "abc"})

    sent = cdn.calls.last.request
    assert sent.headers["host"] == "cdn.example.com"
    assert "x-api-key" not in sent.headers


def test_redirect_is_returned_when_not_followed(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).respond(302, headers={"Location": "https://elsewhere.example.net/"})
        [response] = harness.get(follow_redirects=False)

    assert response.status == 302
    assert response.headers["location"] == "https://elsewhere.example.net/"


def test_followed_and_unfollowed_requests_are_separate(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).respond(301, headers={"Location": "/v2/item"})
        mock.get(f"https://{PUBLIC_IP}/v2/item").respond(200, text="moved")
        [followed] = harness.get()
        [unfollowed] = harness.get(follow_redirects=False)

    assert followed.status == 200
    assert unfollowed.status == 301


def test_redirect_loop_is_stopped(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        route = mock.get(PINNED).respond(302, headers={"Location": "/v1/item"})
        error = harness.fail()

    assert isinstance(error, TooManyRedirectsError)
    assert route.call_count == 6


# --- Retry-After ------------------------------------------------------------


def test_retry_after_seconds_is_honored(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        route = mock.get(PINNED).mock(
            side_effect=[
                httpx.Response(429, headers={"Retry-After": "7"}),
                httpx.Response(200, text="ok"),
            ]
        )
        [response] = harness.get()

    assert response.status == 200
    assert route.call_count == 2
    assert harness.clock.sleeps == [7.0]


def test_retry_after_http_date_is_honored(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    later = format_datetime(START + timedelta(seconds=30), usegmt=True)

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


def test_blocked_after_two_retries(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        route = mock.get(PINNED).respond(429, headers={"Retry-After": "1"})
        error = harness.fail()

    assert isinstance(error, BlockedError)
    assert error.outcome is Outcome.BLOCKED
    assert error.status == 429
    assert route.call_count == 3
    assert harness.clock.sleeps == [1.0, 1.0]


def test_retry_after_that_is_too_long_is_not_waited_for(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        route = mock.get(PINNED).respond(429, headers={"Retry-After": "86400"})
        error = harness.fail()

    assert isinstance(error, BlockedError)
    assert route.call_count == 1
    assert harness.clock.sleeps == []


def test_missing_retry_after_uses_backoff(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).mock(
            side_effect=[httpx.Response(503), httpx.Response(503), httpx.Response(200)]
        )
        [response] = harness.get()

    assert response.status == 200
    assert harness.clock.sleeps == [2.0, 4.0]


def test_other_error_statuses_are_returned_without_retry(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        route = mock.get(PINNED).respond(500)
        [response] = harness.get()

    assert response.status == 500
    assert route.call_count == 1


# --- API keys never reach logs ----------------------------------------------


def test_api_key_never_appears_in_logs(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    harness = Harness(tmp_path)
    errors: list[GatewayError] = []
    responses: list[Response] = []

    async def main() -> None:
        async with harness.gateway:
            http = harness.gateway.for_source(make_policy(), api_key=API_KEY)
            assert http.api_key == API_KEY
            responses.append(
                await http.get(URL, params={"key": API_KEY}, headers={"X-Api-Key": API_KEY})
            )
            # A careless connector that logs a URL with the key in it.
            logging.getLogger("nos_eye.source.demo").info("fetched %s?key=%s", URL, API_KEY)
            for path in ("/slow", "/away", "/huge"):
                try:
                    await http.get(f"https://{HOST}{path}", params={"key": API_KEY})
                except GatewayError as error:
                    errors.append(error)

    with respx.mock() as mock:
        mock.get(host=PUBLIC_IP, path="/v1/item").mock(
            side_effect=[
                httpx.Response(429, headers={"Retry-After": "1"}),
                httpx.Response(200, json={"ok": True}),
            ]
        )
        mock.get(host=PUBLIC_IP, path="/slow").mock(side_effect=httpx.ReadTimeout("slow"))
        mock.get(host=PUBLIC_IP, path="/away").respond(
            302, headers={"Location": f"http://169.254.169.254/?key={API_KEY}"}
        )
        mock.get(host=PUBLIC_IP, path="/huge").respond(200, content=b"x" * (6 * 1024 * 1024))
        asyncio.run(main())

    assert len(errors) == 3
    messages = [record.getMessage() for record in caplog.records]
    # The test only means something if httpx itself logged the request URL.
    assert any(record.name == "httpx" for record in caplog.records)
    assert any("[REDACTED]" in message for message in messages)
    assert all(API_KEY not in message for message in messages)
    assert API_KEY not in caplog.text
    assert all(API_KEY not in str(error) for error in errors)
    assert API_KEY not in repr(harness.audit.entries)
    assert API_KEY not in responses[0].url
    for path in harness.files_on_disk():
        assert API_KEY.encode() not in path.read_bytes()


# --- Responses never reach the disk ----------------------------------------


@pytest.mark.parametrize("storage", ["allowed", "transient"])
def test_responses_are_never_written_to_disk(tmp_path: Path, storage: Storage) -> None:
    harness = Harness(tmp_path)
    body = b"RESPONSE-BODY-7f3a"

    with respx.mock() as mock:
        route = mock.get(PINNED).respond(200, content=body)
        responses = harness.get(policy=make_policy(storage=storage), repeat=2)

    assert [response.body for response in responses] == [body, body]
    assert route.call_count == 2
    for path in harness.files_on_disk():
        assert body not in path.read_bytes()


# --- Timeouts, size limits, and failures ------------------------------------


def test_timeout_is_reported_as_error(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).mock(side_effect=httpx.ConnectTimeout("timed out"))
        error = harness.fail()

    assert isinstance(error, RequestTimeoutError)
    assert error.outcome is Outcome.ERROR


def test_total_timeout_covers_a_slow_response(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200)

    # respx marks a route as called only when its side effect returns, and the
    # timeout cancels it first.
    with respx.mock(assert_all_called=False) as mock:
        mock.get(PINNED).mock(side_effect=slow)
        error = harness.fail(policy=make_policy(timeout=0.05))

    assert isinstance(error, RequestTimeoutError)


def test_response_over_the_size_limit_is_rejected(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).respond(200, content=b"x" * 1001)
        error = harness.fail(policy=make_policy(max_bytes=1000))

    assert isinstance(error, ResponseTooLargeError)
    assert error.outcome is Outcome.ERROR


def test_streamed_response_over_the_size_limit_is_rejected(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    async def chunks() -> Any:
        for _ in range(4):
            yield b"x" * 400

    with respx.mock() as mock:
        mock.get(PINNED).mock(return_value=httpx.Response(200, content=chunks()))
        error = harness.fail(policy=make_policy(max_bytes=1000))

    assert isinstance(error, ResponseTooLargeError)


def test_default_limits_match_the_plan() -> None:
    policy = SourcePolicy(name="demo", hosts=frozenset({HOST}), storage="allowed")

    assert policy.timeout == 20.0
    assert policy.max_bytes == 5 * 1024 * 1024
    assert policy.rate == Rate(1, per_seconds=1)


def test_dns_failure_is_reported_as_error(tmp_path: Path) -> None:
    harness = Harness(tmp_path, {})

    with respx.mock(assert_all_called=False):
        error = harness.fail()

    assert isinstance(error, DnsError)
    assert error.outcome is Outcome.ERROR


def test_connection_failure_is_reported_as_error(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).mock(side_effect=httpx.ConnectError("refused"))
        error = harness.fail()

    assert isinstance(error, ConnectionFailedError)
    assert error.outcome is Outcome.ERROR


def test_malformed_json_is_reported_as_error(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).respond(200, content=b"{not json")
        [response] = harness.get()

    with pytest.raises(MalformedResponseError) as info:
        response.json()
    assert info.value.outcome is Outcome.ERROR


# --- Rate, concurrency, identity, and audit ---------------------------------


def test_rate_limit_applies_per_host(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    policy = make_policy(rate=Rate(1, per_seconds=1))

    with respx.mock() as mock:
        mock.get(PINNED).respond(200)
        harness.get(policy=policy, repeat=3)

    assert harness.clock.sleeps == [1.0, 1.0]


def test_at_most_two_connections_per_host(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    in_flight = 0
    peak = 0

    async def slow(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return httpx.Response(200)

    async def main() -> None:
        async with harness.gateway:
            http = harness.gateway.for_source(make_policy())
            await asyncio.gather(*(http.get(URL) for _ in range(5)))

    with respx.mock() as mock:
        mock.get(PINNED).mock(side_effect=slow)
        asyncio.run(main())

    assert peak == 2


def test_user_agent_is_honest(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        route = mock.get(PINNED).respond(200)
        harness.get()

    assert route.calls.last.request.headers["user-agent"] == f"nos-eye/{__version__}"


@pytest.mark.parametrize("name", ["User-Agent", "user-agent", "Host"])
def test_caller_cannot_replace_identity_headers(tmp_path: Path, name: str) -> None:
    harness = Harness(tmp_path)

    with respx.mock(assert_all_called=False), pytest.raises(ValueError):
        harness.get(headers={name: "Mozilla/5.0"})


def test_audit_records_each_exchange_by_host(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).mock(
            side_effect=[
                httpx.Response(429, headers={"Retry-After": "1"}),
                httpx.Response(200),
            ]
        )
        harness.get()

    entries = harness.audit.entries
    assert [(entry.host, entry.status, entry.outcome) for entry in entries] == [
        (HOST, 429, None),
        (HOST, 200, None),
    ]
    assert all(entry.source == "demo" for entry in entries)


def test_audit_records_failures_with_their_outcome(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    with respx.mock() as mock:
        mock.get(PINNED).respond(429, headers={"Retry-After": "1"})
        harness.fail()

    assert [entry.outcome for entry in harness.audit.entries] == [None, None, Outcome.BLOCKED]


def test_rejected_target_is_audited(tmp_path: Path) -> None:
    harness = Harness(tmp_path, {HOST: ["127.0.0.1"]})

    with respx.mock(assert_all_called=False):
        harness.fail()

    [entry] = harness.audit.entries
    assert (entry.host, entry.status, entry.outcome) == (HOST, None, Outcome.ERROR)


# --- POST -------------------------------------------------------------------


def post(harness: Harness, **kwargs: Any) -> Response:
    async def main() -> Response:
        async with harness.gateway:
            http = harness.gateway.for_source(make_policy())
            return await http.post(URL, **kwargs)

    return asyncio.run(main())


def test_post_sends_a_json_body_to_the_checked_address(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    with respx.mock() as mock:
        route = mock.post(PINNED).respond(200, json={"ok": True})
        response = post(harness, json_body={"query": "search", "term": "example.com"})
    sent = route.calls.last.request
    assert sent.method == "POST"
    assert sent.headers["host"] == HOST
    assert sent.headers["content-type"] == "application/json"
    assert json.loads(sent.content) == {"query": "search", "term": "example.com"}
    assert response.json() == {"ok": True}


def test_post_sends_a_form_body(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    with respx.mock() as mock:
        route = mock.post(PINNED).respond(200, json={})
        post(harness, form={"host": "example.com"})
    sent = route.calls.last.request
    assert sent.headers["content-type"] == "application/x-www-form-urlencoded"
    assert sent.content == b"host=example.com"


@pytest.mark.parametrize("bodies", [{}, {"json_body": {}, "form": {"a": "b"}}])
def test_post_needs_exactly_one_body(tmp_path: Path, bodies: dict[str, Any]) -> None:
    harness = Harness(tmp_path)
    with respx.mock(assert_all_called=False), pytest.raises(ValueError):
        post(harness, **bodies)


def test_post_is_retried_and_blocked_like_get(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    with respx.mock() as mock:
        route = mock.post(PINNED).respond(429, headers={"retry-after": "1"})
        with pytest.raises(BlockedError):
            post(harness, json_body={"a": 1})
    assert route.call_count == 3


def test_post_to_private_address_is_rejected(tmp_path: Path) -> None:
    harness = Harness(tmp_path, {HOST: ["10.0.0.5"]})
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(url__regex=".*")
        with pytest.raises(GatewayError):
            post(harness, json_body={"a": 1})
    assert not route.called
