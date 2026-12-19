"""The connector contract (PLAN.md, section 6).

A connector turns one entity into findings. It reaches the network only through
`ctx.http`, `ctx.dns`, and, for the active checks on authorized domains,
`ctx.tcp`, `ctx.tls`, and `ctx.nuclei`; it never writes to the database, and
reports how each call ended with a `Result`.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Literal, Protocol

import httpx
from pydantic import JsonValue

from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.clock import Clock
from nos_eye.net.dns import IPAddress, NameNotFoundError, RecordLookup
from nos_eye.net.errors import (
    BlockedError,
    GatewayError,
    TargetRejectedError,
    UnexpectedStatusError,
)
from nos_eye.net.gateway import (
    DEFAULT_MAX_BYTES,
    DEFAULT_TIMEOUT,
    AuditEntry,
    AuditSink,
    Gateway,
    Response,
    SourceHttp,
    SourcePolicy,
    Storage,
)
from nos_eye.net.guard import is_public_ip
from nos_eye.net.limiter import Rate
from nos_eye.net.nuclei import NucleiRun, NucleiRunner
from nos_eye.net.tcp import PortProber, PortState
from nos_eye.net.tls import TlsAnswer, TlsProber, TlsVersion
from nos_eye.normalize import NormalizationError, normalize

# "not_stated": the operator's own pages were checked and give no rule.
# "unverified": not checked yet.
CommercialUse = Literal["allowed", "forbidden", "not_stated", "unverified"]


@dataclass(frozen=True)
class ConnectorMeta:
    """What a source is, what it may contact, and the rules recorded in docs/sources.md."""

    name: str
    accepts: frozenset[EntityType]
    produces: frozenset[EntityType]
    hosts: frozenset[str]
    rate: Rate
    api_key_env: str | None
    key_required: bool
    storage: Storage
    commercial_use: CommercialUse
    terms_url: str | None
    terms_checked_on: date
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = DEFAULT_MAX_BYTES
    # Runs only on a domain marked authorized in the case scope.
    needs_authorization: bool = False
    # A keyed source that joins a scan only when its key is set. Without the key
    # it is left out of the plan, instead of adding a `skipped` result to every scan.
    opt_in: bool = False
    # Gets `ctx.tcp` for TCP connect probes. Such a source must need authorization.
    probes_ports: bool = False
    # Gets `ctx.tls` for TLS handshakes. Such a source must need authorization.
    checks_tls: bool = False
    # Gets `ctx.nuclei` to run the nuclei scanner. Such a source must need authorization.
    runs_nuclei: bool = False
    # Fetches the scan target itself over HTTP, naming it on each call with
    # `extra_hosts`. Such a source must need authorization.
    fetches_target: bool = False

    def __post_init__(self) -> None:
        if self.opt_in and not (self.key_required and self.api_key_env):
            raise ValueError("Only a source that needs a key can be opt-in.")
        active = self.probes_ports or self.checks_tls or self.runs_nuclei or self.fetches_target
        if active and not self.needs_authorization:
            raise ValueError("A source that contacts the target itself must need authorization.")

    def policy(self) -> SourcePolicy | None:
        """The gateway policy for this source, or None if it makes no HTTP requests."""
        if not self.hosts and not self.fetches_target:
            return None
        return SourcePolicy(
            name=self.name,
            hosts=self.hosts,
            storage=self.storage,
            rate=self.rate,
            timeout=self.timeout,
            max_bytes=self.max_bytes,
            per_call_hosts=self.fetches_target,
        )


@dataclass(frozen=True)
class EntityRef:
    """An entity by type and normalized value, before it has a database row."""

    type: EntityType
    value: str

    @classmethod
    def of(cls, entity_type: EntityType, value: str) -> EntityRef:
        """Normalize a value. Raises NormalizationError if it is not valid."""
        return cls(entity_type, normalize(entity_type, value))

    @classmethod
    def maybe(cls, entity_type: EntityType, value: object) -> EntityRef | None:
        """Like `of`, but returns None for values a source got wrong."""
        if not isinstance(value, str):
            return None
        try:
            return cls.of(entity_type, value)
        except NormalizationError:
            return None


@dataclass(frozen=True)
class Link:
    """A relation from a finding's subject to another entity, backed by that finding."""

    type: str
    target: EntityRef


@dataclass(frozen=True)
class NewFinding:
    """A finding as a connector reports it. The engine stores it."""

    subject: EntityRef
    kind: str
    data: Mapping[str, JsonValue]
    evidence_url: str | None
    fetched_at: datetime
    confidence: Confidence
    confidence_reason: str
    links: tuple[Link, ...] = ()


@dataclass(frozen=True)
class Result:
    """One outcome and the findings that support it.

    `message` explains outcomes other than found and not_found. Like gateway
    messages, it names hosts only.
    """

    outcome: Outcome
    findings: tuple[NewFinding, ...] = ()
    message: str | None = None

    def __post_init__(self) -> None:
        if self.findings and self.outcome is not Outcome.FOUND:
            raise ValueError("Only a found result carries findings.")


class AuditedDns:
    """`ctx.dns`: record lookups that leave an audit entry like HTTP calls do.

    With a gateway, each lookup counts against the scan's request budget and
    waits for the source's rate limit, as HTTP requests do.
    """

    def __init__(
        self,
        lookup: RecordLookup,
        *,
        source: str,
        clock: Clock,
        audit: AuditSink,
        gateway: Gateway | None = None,
        rate: Rate | None = None,
    ) -> None:
        self._lookup = lookup
        self._source = source
        self._clock = clock
        self._audit = audit
        self._gateway = gateway
        self._rate = rate

    async def query(
        self, name: str, rdtype: str, *, audit_host: str, nameserver: str | None = None
    ) -> list[str]:
        """Look up records. `audit_host` is the name recorded in the audit log.

        `nameserver` asks that public resolver instead of the configured ones.
        """
        started = self._clock.monotonic()
        outcome: Outcome | None = None
        try:
            if self._gateway is not None:
                self._gateway.take_request(audit_host)
                if self._rate is not None:
                    await self._gateway.limiter(self._source, "dns", self._rate).acquire()
                started = self._clock.monotonic()
            if nameserver is None:
                return await self._lookup.query(name, rdtype)
            return await self._lookup.query(name, rdtype, nameserver=nameserver)
        except NameNotFoundError:
            # NXDOMAIN is an answer, not a failure: the name does not exist.
            outcome = Outcome.NOT_FOUND
            raise
        except GatewayError as error:
            outcome = error.outcome
            raise
        finally:
            self._audit.record(
                AuditEntry(
                    source=self._source,
                    host=audit_host,
                    status=None,
                    outcome=outcome,
                    duration_ms=max(0, round((self._clock.monotonic() - started) * 1000)),
                    at=self._clock.now(),
                )
            )


class AuditedTcp:
    """`ctx.tcp`: TCP connect probes that leave an audit entry like HTTP calls do.

    Only public addresses are probed. With a gateway, each probe counts against
    the scan's request budget and waits for the source's rate limit.
    """

    def __init__(
        self,
        prober: PortProber,
        *,
        source: str,
        clock: Clock,
        audit: AuditSink,
        gateway: Gateway | None = None,
        rate: Rate | None = None,
    ) -> None:
        self._prober = prober
        self._source = source
        self._clock = clock
        self._audit = audit
        self._gateway = gateway
        self._rate = rate

    async def probe(self, address: IPAddress, port: int, *, timeout: float) -> PortState:
        """Try one TCP connection. Raises TargetRejectedError for a non-public address.

        The audit log keeps the address; the port is in the source's finding.
        """
        host = str(address)
        if not is_public_ip(address) or not 0 < port < 65536:
            error = TargetRejectedError(
                f"{host} port {port} is not a public address and port.", host=host
            )
            self._record(host, error.outcome, self._clock.monotonic())
            raise error
        started = self._clock.monotonic()
        outcome: Outcome | None = None
        try:
            if self._gateway is not None:
                self._gateway.take_request(str(address))
                if self._rate is not None:
                    await self._gateway.limiter(self._source, "tcp", self._rate).acquire()
                started = self._clock.monotonic()
            return await self._prober.probe(address, port, timeout=timeout)
        except GatewayError as error:
            outcome = error.outcome
            raise
        finally:
            self._record(host, outcome, started)

    def _record(self, host: str, outcome: Outcome | None, started: float) -> None:
        self._audit.record(
            AuditEntry(
                source=self._source,
                host=host,
                status=None,
                outcome=outcome,
                duration_ms=max(0, round((self._clock.monotonic() - started) * 1000)),
                at=self._clock.now(),
            )
        )


class AuditedTls:
    """`ctx.tls`: TLS handshakes that leave an audit entry like HTTP calls do.

    Only public addresses are contacted. With a gateway, each handshake counts
    against the scan's request budget and waits for the source's rate limit.
    """

    def __init__(
        self,
        prober: TlsProber,
        *,
        source: str,
        clock: Clock,
        audit: AuditSink,
        gateway: Gateway | None = None,
        rate: Rate | None = None,
    ) -> None:
        self._prober = prober
        self._source = source
        self._clock = clock
        self._audit = audit
        self._gateway = gateway
        self._rate = rate

    async def handshake(
        self,
        address: IPAddress,
        port: int,
        *,
        server_name: str,
        version: TlsVersion | None,
        verify: bool,
        timeout: float,
    ) -> TlsAnswer:
        """One handshake. Raises TargetRejectedError for a non-public address."""
        host = str(address)
        started = self._clock.monotonic()
        outcome: Outcome | None = None
        try:
            if not is_public_ip(address) or not 0 < port < 65536:
                raise TargetRejectedError(
                    f"{host} port {port} is not a public address and port.", host=host
                )
            if self._gateway is not None:
                self._gateway.take_request(host)
                if self._rate is not None:
                    await self._gateway.limiter(self._source, "tls", self._rate).acquire()
                started = self._clock.monotonic()
            return await self._prober.handshake(
                address,
                port,
                server_name=server_name,
                version=version,
                verify=verify,
                timeout=timeout,
            )
        except GatewayError as error:
            outcome = error.outcome
            raise
        finally:
            _record(self._audit, self._clock, self._source, host, outcome, started)


class AuditedNuclei:
    """`ctx.nuclei`: one nuclei run per target, with an audit entry for the target."""

    def __init__(
        self,
        runner: NucleiRunner,
        *,
        source: str,
        clock: Clock,
        audit: AuditSink,
        gateway: Gateway | None = None,
    ) -> None:
        self._runner = runner
        self._source = source
        self._clock = clock
        self._audit = audit
        self._gateway = gateway

    async def run(self, target: str, *, timeout: float) -> NucleiRun:
        """Scan a domain. Raises NucleiMissingError or TimeoutError from the runner."""
        started = self._clock.monotonic()
        outcome: Outcome | None = None
        try:
            if self._gateway is not None:
                self._gateway.take_request(target)
            return await self._runner.run(target, timeout=timeout)
        except GatewayError as error:
            outcome = error.outcome
            raise
        finally:
            _record(self._audit, self._clock, self._source, target, outcome, started)


def _record(
    audit: AuditSink,
    clock: Clock,
    source: str,
    host: str,
    outcome: Outcome | None,
    started: float,
) -> None:
    audit.record(
        AuditEntry(
            source=source,
            host=host,
            status=None,
            outcome=outcome,
            duration_ms=max(0, round((clock.monotonic() - started) * 1000)),
            at=clock.now(),
        )
    )


@dataclass
class Context:
    """What a connector receives. `http` is None for sources without HTTP hosts.

    `tcp`, `tls`, and `nuclei` are set only for the sources that use them.
    """

    http: SourceHttp | None
    dns: AuditedDns
    clock: Clock
    logger: logging.Logger = field(default_factory=lambda: logging.getLogger("nos_eye.connectors"))
    tcp: AuditedTcp | None = None
    tls: AuditedTls | None = None
    nuclei: AuditedNuclei | None = None

    def require_http(self) -> SourceHttp:
        if self.http is None:
            raise RuntimeError("This connector has no HTTP hosts.")
        return self.http

    def require_tcp(self) -> AuditedTcp:
        if self.tcp is None:
            raise RuntimeError("This connector has no port prober.")
        return self.tcp

    def require_tls(self) -> AuditedTls:
        if self.tls is None:
            raise RuntimeError("This connector has no TLS prober.")
        return self.tls

    def require_nuclei(self) -> AuditedNuclei:
        if self.nuclei is None:
            raise RuntimeError("This connector has no nuclei runner.")
        return self.nuclei


class Connector(Protocol):
    meta: ConnectorMeta

    def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]: ...


def ref(entity: Entity) -> EntityRef:
    return EntityRef(entity.type, entity.normalized)


def username_of(entity: Entity) -> str:
    """A username as the user typed it, without a leading @ or spaces.

    Sites differ in letter case rules, so the original spelling is kept.
    """
    return entity.value.strip().removeprefix("@")


def check_status(response: Response, *, allowed: frozenset[int] = frozenset({200})) -> None:
    """Raise the right GatewayError for a status the connector does not handle."""
    if response.status in allowed:
        return
    host = _host(response.url)
    if response.status in (401, 403):
        raise BlockedError(
            f"{host} refused the request ({response.status}).", host=host, status=response.status
        )
    raise UnexpectedStatusError(
        f"{host} answered with status {response.status}.", host=host, status=response.status
    )


def _host(url: str) -> str:
    return httpx.URL(url).host
