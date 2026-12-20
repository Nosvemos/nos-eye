"""The only HTTP exit. Every request a source makes goes through here.

For each request the gateway:

- checks the URL against the source's host list and refuses non-public addresses;
- resolves the host itself, checks every address, and connects to the checked one;
- checks every redirect again;
- limits the rate per source and host, and the connections per host;
- honors Retry-After on 429 and 503, retries at most twice, then reports `blocked`;
- enforces a total time limit and a response size limit;
- keeps no responses on disk, so nothing outlives the case that asked for it;
- records every exchange in the audit log by host, never by URL;
- stops sending once the scan's request budget is used up.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.message import Message
from email.utils import parsedate_to_datetime
from types import TracebackType
from typing import Literal, Protocol

import httpx

from nos_eye import __version__
from nos_eye.models import Outcome
from nos_eye.net.clock import Clock, SystemClock
from nos_eye.net.dns import IPAddress, Resolver
from nos_eye.net.errors import (
    BlockedError,
    BudgetExhaustedError,
    ConnectionFailedError,
    GatewayError,
    MalformedResponseError,
    RateLimitedError,
    RequestTimeoutError,
    ResponseTooLargeError,
    TargetRejectedError,
    TooManyRedirectsError,
)
from nos_eye.net.guard import Target, normalize_host, parse_target, require_public
from nos_eye.net.limiter import MAX_WAIT, Rate, RateLimiter
from nos_eye.net.redact import redact, register_secret

logger = logging.getLogger(__name__)

USER_AGENT = f"nos-eye/{__version__}"
DEFAULT_RATE = Rate(1, per_seconds=1)
DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
MAX_CONNECTIONS_PER_HOST = 2
MAX_RETRIES = 2
DEFAULT_RETRY_WAIT = 2.0
MAX_RETRY_WAIT = 60.0
MAX_REDIRECTS = 5

RETRY_STATUSES = frozenset({429, 503})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_RESERVED_HEADERS = frozenset({"host", "user-agent"})
_DIGITS = re.compile(r"[0-9]+")

Storage = Literal["allowed", "transient"]


@dataclass(frozen=True)
class SourcePolicy:
    """What the gateway allows one source to do."""

    name: str
    hosts: frozenset[str]
    storage: Storage
    rate: Rate = DEFAULT_RATE
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = DEFAULT_MAX_BYTES
    # For a source that fetches the scan target itself: it has no fixed hosts
    # and names the allowed host on each call with `extra_hosts`.
    per_call_hosts: bool = False

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("A source needs a name.")
        if self.storage not in ("allowed", "transient"):
            raise ValueError(f"Unknown storage rule: {self.storage!r}")
        if not self.hosts and not self.per_call_hosts:
            raise ValueError("A source needs at least one allowed host.")
        object.__setattr__(self, "hosts", frozenset(normalize_host(host)[0] for host in self.hosts))
        if not self.timeout > 0:
            raise ValueError("The timeout must be positive.")
        if self.max_bytes < 1:
            raise ValueError("The size limit must be positive.")


@dataclass(frozen=True)
class Response:
    """A complete response. `url` is the final URL, with secrets redacted."""

    status: int
    headers: Mapping[str, str]
    body: bytes
    url: str

    def text(self) -> str:
        message = Message()
        message["content-type"] = self.headers.get("content-type", "")
        charset = message.get_content_charset() or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def json(self) -> object:
        try:
            return json.loads(self.body)
        except (ValueError, UnicodeDecodeError):
            host = httpx.URL(self.url).host
            raise MalformedResponseError(
                f"The response from {host} is not valid JSON.", host=host, status=self.status
            ) from None


@dataclass(frozen=True)
class AuditEntry:
    """One exchange with a source, or one refused attempt.

    `outcome` is set when the gateway ended the call (error or blocked). When a
    response was delivered it is None: only the connector can tell whether the
    response means found, not_found, or unknown.
    """

    source: str
    host: str
    status: int | None
    outcome: Outcome | None
    duration_ms: int
    at: datetime


class AuditSink(Protocol):
    def record(self, entry: AuditEntry) -> None: ...


@dataclass
class MemoryAuditSink:
    """Keeps audit entries in memory, for the engine to store with the run."""

    entries: list[AuditEntry] = field(default_factory=list)

    def record(self, entry: AuditEntry) -> None:
        self.entries.append(entry)


@dataclass(frozen=True)
class _Exchange:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class _Body:
    method: str
    content: bytes


class Gateway:
    """Shared network state: clients, limits, and audit log.

    Use it as an async context manager, or call `aclose()`; it can be used
    again after closing.
    """

    def __init__(
        self,
        *,
        resolver: Resolver,
        clock: Clock | None = None,
        audit: AuditSink | None = None,
        max_connections_per_host: int = MAX_CONNECTIONS_PER_HOST,
        max_requests: int | None = None,
    ) -> None:
        if max_connections_per_host < 1:
            raise ValueError("At least one connection per host is needed.")
        if max_requests is not None and max_requests < 0:
            raise ValueError("The request budget must not be negative.")
        self.resolver = resolver
        self.clock: Clock = clock or SystemClock()
        self.audit = audit
        self._max_connections = max_connections_per_host
        self._clients: dict[str, httpx.AsyncClient] = {}
        self._slots: dict[str, asyncio.Semaphore] = {}
        self._limiters: dict[tuple[str, str], RateLimiter] = {}
        self.max_requests = max_requests
        self.requests_used = 0
        self.request_limit_reached = False

    def for_source(
        self,
        policy: SourcePolicy,
        *,
        api_key: str | None = None,
        audit: AuditSink | None = None,
    ) -> SourceHttp:
        """The HTTP client a connector receives as `ctx.http`.

        `audit` receives this client's entries in addition to the gateway's sink,
        so the engine can tell which exchanges belong to which connector run.
        """
        if api_key:
            register_secret(api_key)
        return SourceHttp(self, policy, api_key, audit)

    def take_request(self, host: str) -> None:
        """Count one request against the budget, or refuse it when none is left."""
        if self.max_requests is not None and self.requests_used >= self.max_requests:
            self.request_limit_reached = True
            raise BudgetExhaustedError(
                f"The request budget ({self.max_requests}) is used up; {host} was not contacted.",
                host=host,
            )
        self.requests_used += 1

    async def aclose(self) -> None:
        clients = list(self._clients.values())
        self._clients.clear()
        self._slots.clear()
        self._limiters.clear()
        for client in clients:
            await client.aclose()

    async def __aenter__(self) -> Gateway:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    def client(self, host: str) -> httpx.AsyncClient:
        # One client per host name, so a pooled connection is never reused for
        # another name that happens to share the address.
        client = self._clients.get(host)
        if client is None:
            client = httpx.AsyncClient(
                follow_redirects=False,
                trust_env=False,
                headers={"User-Agent": USER_AGENT},
                limits=httpx.Limits(
                    max_connections=self._max_connections,
                    max_keepalive_connections=self._max_connections,
                ),
            )
            self._clients[host] = client
        return client

    def slots(self, host: str) -> asyncio.Semaphore:
        slots = self._slots.get(host)
        if slots is None:
            slots = asyncio.Semaphore(self._max_connections)
            self._slots[host] = slots
        return slots

    def limiter(self, source: str, host: str, rate: Rate) -> RateLimiter:
        key = (source, host)
        limiter = self._limiters.get(key)
        if limiter is None:
            limiter = RateLimiter(rate, self.clock, max_wait=MAX_WAIT)
            self._limiters[key] = limiter
        return limiter

    def record(self, entry: AuditEntry, extra: AuditSink | None = None) -> None:
        logger.info(
            "source=%s host=%s status=%s outcome=%s duration_ms=%d",
            entry.source,
            entry.host,
            entry.status if entry.status is not None else "-",
            entry.outcome.value if entry.outcome is not None else "-",
            entry.duration_ms,
        )
        if self.audit is not None:
            self.audit.record(entry)
        if extra is not None:
            extra.record(entry)


class SourceHttp:
    """HTTP access for one source, limited to that source's policy."""

    def __init__(
        self,
        gateway: Gateway,
        policy: SourcePolicy,
        api_key: str | None,
        audit: AuditSink | None = None,
    ) -> None:
        self._gateway = gateway
        self.policy = policy
        self.api_key = api_key
        self._audit = audit

    async def get(
        self,
        url: str,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        extra_hosts: Collection[str] = (),
        follow_redirects: bool = True,
    ) -> Response:
        """Fetch a URL. Raises a GatewayError whose `outcome` says how the call ended.

        `extra_hosts` widens the source's host list for this call only, for
        sources that redirect to a server named in a trusted registry. With
        `follow_redirects=False` a redirect is returned as it is, for sources
        whose redirect itself is the answer.
        """
        request_headers = _request_headers(headers)
        hosts = self.policy.hosts
        if extra_hosts:
            hosts = hosts | frozenset(normalize_host(host)[0] for host in extra_hosts)
        try:
            full_url = httpx.URL(url)
            if params:
                full_url = full_url.copy_merge_params(dict(params))
            target = parse_target(str(full_url), hosts)
        except httpx.InvalidURL:
            error = TargetRejectedError("The URL is not valid.")
            self._record_failure(error, "unknown")
            raise error from None
        except TargetRejectedError as error:
            self._record_failure(error, error.host or "unknown")
            raise

        return await self._follow(target, request_headers, hosts, follow_redirects)

    async def post(
        self,
        url: str,
        *,
        json_body: object = None,
        form: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> Response:
        """Send a POST with a JSON or form body. Redirects are returned, not followed.

        Only for APIs whose lookup is a POST, such as abuse.ch and Safe Browsing.
        """
        if (json_body is None) == (form is None):
            raise ValueError("A POST needs exactly one of a JSON body or a form.")
        request_headers = _request_headers(headers)
        if form is not None:
            content = _form(form)
            request_headers["content-type"] = "application/x-www-form-urlencoded"
        else:
            content = json.dumps(json_body, separators=(",", ":")).encode()
            request_headers["content-type"] = "application/json"
        try:
            target = parse_target(url, self.policy.hosts)
        except TargetRejectedError as error:
            self._record_failure(error, error.host or "unknown")
            raise
        return await self._follow(
            target, request_headers, self.policy.hosts, False, _Body("POST", content)
        )

    async def _follow(
        self,
        target: Target,
        headers: dict[str, str],
        hosts: frozenset[str],
        follow_redirects: bool = True,
        body: _Body | None = None,
    ) -> Response:
        for _ in range(MAX_REDIRECTS + 1):
            exchange = await self._exchange(target, headers, body)
            location = exchange.headers.get("location")
            if exchange.status not in REDIRECT_STATUSES or not location or not follow_redirects:
                return Response(
                    status=exchange.status,
                    headers=exchange.headers,
                    body=exchange.body,
                    url=redact(target.url),
                )
            try:
                next_url = httpx.URL(target.url).join(location)
                next_target = parse_target(str(next_url), hosts)
            except httpx.InvalidURL:
                error = TargetRejectedError(f"{target.host} redirected to an invalid URL.")
                self._record_failure(error, target.host)
                raise error from None
            except TargetRejectedError as error:
                self._record_failure(error, error.host or target.host)
                raise
            if next_target.origin != target.origin:
                # Headers the connector set, such as an API key, stay with the
                # origin they were meant for.
                headers = {}
            target = next_target
        too_many = TooManyRedirectsError(
            f"{target.host} redirected more than {MAX_REDIRECTS} times.", host=target.host
        )
        self._record_failure(too_many, target.host)
        raise too_many

    async def _exchange(
        self, target: Target, headers: dict[str, str], body: _Body | None = None
    ) -> _Exchange:
        refused: int | None = None
        for attempt in range(MAX_RETRIES + 1):
            try:
                exchange, duration_ms = await self._attempt(target, headers, body)
            except RateLimitedError:
                if refused is None:
                    raise
                # The source refused the request and its rate leaves no room for
                # another try: that is the source blocking, not a skipped request.
                raise BlockedError(
                    f"{target.host} answered {refused} and its rate limit leaves no room"
                    " for another try.",
                    host=target.host,
                    status=refused,
                ) from None
            refused = exchange.status
            if exchange.status not in RETRY_STATUSES:
                self._record(target.host, exchange.status, None, duration_ms)
                return exchange
            wait = self._retry_wait(exchange.headers.get("retry-after"), attempt)
            if attempt == MAX_RETRIES or wait is None:
                self._record(target.host, exchange.status, Outcome.BLOCKED, duration_ms)
                raise BlockedError(
                    f"{target.host} answered {exchange.status} after {attempt} retries.",
                    host=target.host,
                    status=exchange.status,
                )
            # The attempt keeps its 429 or 503 status, but no outcome of its own: the
            # call ends with whatever the retry gives, so a source whose retry worked
            # is not listed as unchecked.
            self._record(target.host, exchange.status, None, duration_ms)
            await self._gateway.clock.sleep(wait)
        raise AssertionError("unreachable")

    async def _attempt(
        self, target: Target, headers: dict[str, str], body: _Body | None = None
    ) -> tuple[_Exchange, int]:
        gateway = self._gateway
        clock = gateway.clock
        started = clock.monotonic()
        try:
            gateway.take_request(target.host)
            address = target.ip if target.ip is not None else await self._resolve(target.host)
            await gateway.limiter(self.policy.name, target.host, self.policy.rate).acquire()
            async with gateway.slots(target.host):
                started = clock.monotonic()
                try:
                    async with asyncio.timeout(self.policy.timeout):
                        exchange = await self._send(target, address, headers, body)
                except TimeoutError:
                    raise self._timeout(target.host) from None
        except GatewayError as error:
            self._record(target.host, error.status, error.outcome, _elapsed_ms(clock, started))
            raise
        return exchange, _elapsed_ms(clock, started)

    async def _resolve(self, host: str) -> IPAddress:
        addresses = await self._gateway.resolver.resolve_ips(host)
        return require_public(host, addresses)

    async def _send(
        self,
        target: Target,
        address: IPAddress,
        headers: dict[str, str],
        payload: _Body | None = None,
    ) -> _Exchange:
        client = self._gateway.client(target.host)
        extensions = {}
        if target.scheme == "https" and target.ip is None:
            # TLS still checks the certificate against the host name.
            extensions["sni_hostname"] = target.host
        request = client.build_request(
            "GET" if payload is None else payload.method,
            httpx.URL(target.url).copy_with(host=str(address)),
            content=None if payload is None else payload.content,
            headers={**headers, "Host": target.netloc, "User-Agent": USER_AGENT},
            extensions=extensions,
            timeout=self.policy.timeout,
        )
        try:
            response = await client.send(request, stream=True)
            try:
                body = await self._read_body(response, target.host)
            finally:
                await response.aclose()
        except httpx.TimeoutException:
            raise self._timeout(target.host) from None
        except httpx.HTTPError as exc:
            # The httpx message may contain the URL, so only its type is kept.
            raise ConnectionFailedError(
                f"The request to {target.host} failed ({type(exc).__name__}).", host=target.host
            ) from None
        return _Exchange(response.status_code, _flatten(response.headers), body)

    async def _read_body(self, response: httpx.Response, host: str) -> bytes:
        limit = self.policy.max_bytes
        declared = response.headers.get("content-length", "")
        if _DIGITS.fullmatch(declared) and int(declared) > limit:
            raise self._too_large(host, response.status_code)
        chunks: list[bytes] = []
        size = 0
        async for chunk in response.aiter_bytes():
            size += len(chunk)
            if size > limit:
                raise self._too_large(host, response.status_code)
            chunks.append(chunk)
        return b"".join(chunks)

    def _too_large(self, host: str, status: int) -> ResponseTooLargeError:
        return ResponseTooLargeError(
            f"The response from {host} is larger than {self.policy.max_bytes} bytes.",
            host=host,
            status=status,
        )

    def _timeout(self, host: str) -> RequestTimeoutError:
        return RequestTimeoutError(
            f"{host} did not answer within {self.policy.timeout:g} seconds.", host=host
        )

    def _retry_wait(self, header: str | None, attempt: int) -> float | None:
        wait = parse_retry_after(header, now=self._gateway.clock.now())
        if wait is None:
            wait = DEFAULT_RETRY_WAIT * 2**attempt
        return wait if wait <= MAX_RETRY_WAIT else None

    def _record(
        self,
        host: str,
        status: int | None,
        outcome: Outcome | None,
        duration_ms: int,
    ) -> None:
        self._gateway.record(
            AuditEntry(
                source=self.policy.name,
                host=host,
                status=status,
                outcome=outcome,
                duration_ms=duration_ms,
                at=self._gateway.clock.now(),
            ),
            self._audit,
        )

    def _record_failure(self, error: GatewayError, host: str) -> None:
        self._record(host, error.status, error.outcome, 0)


def parse_retry_after(value: str | None, *, now: datetime) -> float | None:
    """Seconds to wait from a Retry-After value (seconds or an HTTP date)."""
    if value is None:
        return None
    text = value.strip()
    if _DIGITS.fullmatch(text):
        return float(int(text))
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - now).total_seconds())


def _request_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in (headers or {}).items():
        key = name.lower()
        if key in _RESERVED_HEADERS:
            raise ValueError(f"The gateway sets the {name} header itself.")
        result[key] = value
    return result


def _form(fields: Mapping[str, str]) -> bytes:
    return str(httpx.QueryParams(dict(fields))).encode()


def _flatten(headers: httpx.Headers) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in headers.multi_items():
        key = name.lower()
        result[key] = f"{result[key]}, {value}" if key in result else value
    return result


def _elapsed_ms(clock: Clock, started: float) -> int:
    return max(0, round((clock.monotonic() - started) * 1000))
