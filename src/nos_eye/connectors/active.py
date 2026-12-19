"""Active checks for domains marked authorized in the case scope.

These sources do more than read what others have published: they guess names
and knock on ports. Each one needs authorization, so the engine skips it with
the reason on any domain the case scope does not mark authorized.

| Source            | What it does                                                     |
|-------------------|------------------------------------------------------------------|
| `subdomain-guess` | Looks up about 150 common host names under the domain in DNS.    |
| `bucket-guess`    | Asks Amazon S3, Google Cloud Storage, and Azure Blob Storage     |
|                   | whether buckets or accounts named after the domain exist.        |
| `portscan`        | Opens a TCP connection to 27 common ports on the public          |
|                   | addresses of a domain or host, and closes it without sending     |
|                   | anything (deep scans only).                                      |

None of them logs in, sends a payload, reads a banner, or downloads an object.
"""

from __future__ import annotations

import asyncio
import html
import ipaddress
import re
import secrets
from collections.abc import AsyncIterator, Iterable
from datetime import date

from pydantic import JsonValue

from nos_eye.connectors.base import (
    Connector,
    ConnectorMeta,
    Context,
    EntityRef,
    Link,
    NewFinding,
    Result,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.dns import DnsError, IPAddress, NameNotFoundError
from nos_eye.net.errors import GatewayError, UnexpectedStatusError
from nos_eye.net.gateway import Response
from nos_eye.net.guard import is_public_ip
from nos_eye.net.limiter import Rate
from nos_eye.net.tcp import PortState

CHECKED_ON = date(2026, 12, 19)
DNS_CONCURRENCY = 10


def _addresses(records: Iterable[str]) -> list[IPAddress]:
    """The valid addresses among DNS answers, in their order, without repeats."""
    found: list[IPAddress] = []
    for record in records:
        try:
            address = ipaddress.ip_address(record.strip())
        except ValueError:
            continue
        if address not in found:
            found.append(address)
    return found


async def _resolve(ctx: Context, name: str) -> list[IPAddress] | None:
    """The addresses of a name: A records, or AAAA records if there are no A records.

    None means the name does not exist. An empty list means it exists without an address.
    """
    try:
        found = _addresses(await ctx.dns.query(name, "A", audit_host=name))
        if found:
            return found
        return _addresses(await ctx.dns.query(name, "AAAA", audit_host=name))
    except NameNotFoundError:
        return None


# --- subdomain-guess ---------------------------------------------------------------------

# Common host names, written for nos-eye from everyday naming habits.
WORDS = (
    "www",
    "www2",
    "web",
    "m",
    "mobile",
    "app",
    "apps",
    "api",
    "api2",
    "dev",
    "development",
    "test",
    "testing",
    "qa",
    "uat",
    "stage",
    "staging",
    "preprod",
    "prod",
    "production",
    "beta",
    "alpha",
    "demo",
    "sandbox",
    "preview",
    "old",
    "new",
    "legacy",
    "backup",
    "admin",
    "administrator",
    "portal",
    "dashboard",
    "panel",
    "console",
    "manage",
    "internal",
    "intranet",
    "extranet",
    "corp",
    "office",
    "remote",
    "vpn",
    "gateway",
    "proxy",
    "sso",
    "auth",
    "login",
    "id",
    "accounts",
    "account",
    "my",
    "secure",
    "mail",
    "mail2",
    "email",
    "webmail",
    "smtp",
    "imap",
    "pop",
    "mx",
    "mx1",
    "mx2",
    "autodiscover",
    "exchange",
    "owa",
    "ns",
    "ns1",
    "ns2",
    "ns3",
    "dns",
    "ftp",
    "sftp",
    "files",
    "file",
    "upload",
    "uploads",
    "download",
    "downloads",
    "cdn",
    "static",
    "assets",
    "media",
    "img",
    "images",
    "video",
    "docs",
    "doc",
    "wiki",
    "help",
    "support",
    "status",
    "blog",
    "news",
    "shop",
    "store",
    "pay",
    "payments",
    "billing",
    "crm",
    "erp",
    "hr",
    "jobs",
    "careers",
    "git",
    "gitlab",
    "github",
    "svn",
    "ci",
    "jenkins",
    "build",
    "jira",
    "confluence",
    "grafana",
    "kibana",
    "prometheus",
    "monitor",
    "monitoring",
    "metrics",
    "logs",
    "elastic",
    "search",
    "db",
    "database",
    "mysql",
    "postgres",
    "redis",
    "s3",
    "storage",
    "cloud",
    "k8s",
    "kubernetes",
    "docker",
    "registry",
    "vault",
    "chat",
    "meet",
    "video-conf",
    "calendar",
    "events",
    "forum",
    "community",
    "partners",
    "partner",
    "clients",
    "client",
    "customer",
    "customers",
    "edge",
    "origin",
    "lb",
    "host",
    "server",
    "srv",
    "web1",
    "web2",
    "app1",
    "app2",
)
WILDCARD_PREFIX = "nos-eye-check-"


def _random_label() -> str:
    """A label no one would name a host, to tell whether the zone answers every name."""
    return WILDCARD_PREFIX + secrets.token_hex(6)


class SubdomainGuessConnector:
    meta = ConnectorMeta(
        name="subdomain-guess",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset({EntityType.HOST}),
        hosts=frozenset(),
        rate=Rate(20, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="allowed",
        commercial_use="allowed",
        terms_url=None,
        terms_checked_on=CHECKED_ON,
        needs_authorization=True,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        domain = entity.normalized
        # A wildcard record answers every name, so a guessed name that resolves to
        # the same addresses proves nothing.
        wildcard = set(await _resolve(ctx, f"{_random_label()}.{domain}") or [])
        slots = asyncio.Semaphore(DNS_CONCURRENCY)

        async def check(word: str) -> list[IPAddress] | GatewayError | None:
            async with slots:
                try:
                    return await _resolve(ctx, f"{word}.{domain}")
                except GatewayError as error:
                    # A failed lookup, or the scan's request budget running out. Either
                    # way the names already answered are kept.
                    return error

        answers = await asyncio.gather(*(check(word) for word in WORDS))
        # A burst can make the domain's own name servers slow; the names that timed
        # out are asked once more, one at a time.
        for index, (word, answer) in enumerate(zip(WORDS, answers, strict=True)):
            if isinstance(answer, DnsError):
                answers[index] = await check(word)
        findings: list[NewFinding] = []
        failed = 0
        hidden = 0
        stopped: GatewayError | None = None
        subject = EntityRef(EntityType.DOMAIN, domain)
        for word, answer in zip(WORDS, answers, strict=True):
            if isinstance(answer, DnsError):
                failed += 1
                continue
            if isinstance(answer, GatewayError):
                stopped = stopped or answer
                continue
            if not answer:
                continue
            if wildcard and set(answer) <= wildcard:
                hidden += 1
                continue
            host = EntityRef.maybe(EntityType.HOST, f"{word}.{domain}")
            if host is None:
                continue
            findings.append(
                NewFinding(
                    subject=subject,
                    kind="guessed_subdomain",
                    data={
                        "host": host.value,
                        "addresses": list[JsonValue](str(address) for address in answer),
                        "wildcard": bool(wildcard),
                    },
                    evidence_url=None,
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.CONFIRMED,
                    confidence_reason="The name resolves in DNS.",
                    links=(Link("resolved_subdomain", host),),
                )
            )
        note = (
            f" The domain answers every name (wildcard), so {hidden} names that resolve"
            " only to the wildcard addresses are not reported."
            if wildcard
            else ""
        )
        if findings:
            yield Result(Outcome.FOUND, tuple(findings), message=note.strip() or None)
        if stopped is not None:
            yield Result(stopped.outcome, message=f"Not every name was tried. {stopped}")
        elif failed:
            yield Result(
                Outcome.UNKNOWN,
                message=f"{failed} of {len(WORDS)} names could not be looked up; they may exist.",
            )
        elif not findings:
            yield Result(
                Outcome.NOT_FOUND,
                message=f"None of {len(WORDS)} common names resolve under {domain}.{note}",
            )


# --- bucket-guess ------------------------------------------------------------------------

S3_HOST = "s3.amazonaws.com"
GCS_HOST = "storage.googleapis.com"
AZURE_SUFFIX = "blob.core.windows.net"
SUFFIXES = (
    "",
    "-backup",
    "-backups",
    "-assets",
    "-static",
    "-media",
    "-uploads",
    "-files",
    "-data",
    "-logs",
    "-dev",
    "-staging",
    "-prod",
    "-public",
    "-private",
    "-cdn",
    "-images",
    "-www",
)
AZURE_SUFFIXES = ("", "storage", "backup", "data", "files", "static", "assets", "media", "dev")
BUCKET_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
AZURE_NAME = re.compile(r"[a-z0-9]{3,24}")
KEY = re.compile(r"<Key>([^<]{1,1024})</Key>")
SAMPLE_KEYS = 10


def bucket_names(domain: str) -> list[str]:
    """Bucket names an organization with this domain might use, valid on S3 and GCS."""
    label = domain.split(".")[0]
    candidates = [label + suffix for suffix in SUFFIXES]
    candidates += [domain.replace(".", "-"), domain, f"www.{domain}"]
    names: list[str] = []
    for name in candidates:
        valid = (
            BUCKET_NAME.fullmatch(name)
            and not name.startswith("xn--")
            and ".." not in name
            and ".-" not in name
            and "-." not in name
        )
        if valid and name not in names:
            names.append(name)
    return names


def account_names(domain: str) -> list[str]:
    """Azure storage account names (3 to 24 lowercase letters and digits)."""
    label = domain.split(".")[0].replace("-", "")
    names: list[str] = []
    for suffix in AZURE_SUFFIXES:
        name = label + suffix
        if AZURE_NAME.fullmatch(name) and name not in names:
            names.append(name)
    return names


def _listing(response: Response) -> dict[str, JsonValue]:
    text = response.text()
    keys = [html.unescape(key) for key in KEY.findall(text)]
    return {
        "listed": len(keys),
        "sample": list[JsonValue](keys[:SAMPLE_KEYS]),
        "truncated": "<IsTruncated>true</IsTruncated>" in text,
    }


def _bucket_state(response: Response, provider: str, host: str) -> dict[str, JsonValue] | None:
    """What a provider's answer says about a bucket, or None if it does not exist."""
    status = response.status
    if status == 200:
        return {"access": "public_listing", **_listing(response)}
    if status in (401, 403):
        return {"access": "private"}
    if provider == "aws_s3" and status in (301, 307):
        # The bucket exists in another region.
        return {"access": "exists"}
    if status == 404 and "NoSuchBucket" in response.text():
        return None
    if status == 400 and "InvalidBucketName" in response.text():
        return None
    raise UnexpectedStatusError(f"{host} answered with status {status}.", host=host, status=status)


class BucketGuessConnector:
    meta = ConnectorMeta(
        name="bucket-guess",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset(),
        hosts=frozenset({S3_HOST, GCS_HOST}),
        rate=Rate(5, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="allowed",
        commercial_use="allowed",
        terms_url=None,
        terms_checked_on=CHECKED_ON,
        max_bytes=1_000_000,
        needs_authorization=True,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        domain = entity.normalized
        findings: list[NewFinding] = []
        names = bucket_names(domain)
        accounts = account_names(domain)
        try:
            for name in names:
                for provider, host in (("aws_s3", S3_HOST), ("gcs", GCS_HOST)):
                    url = f"https://{host}/{name}"
                    response = await http.get(url, follow_redirects=False)
                    state = _bucket_state(response, provider, host)
                    if state is None:
                        continue
                    if provider == "aws_s3":
                        state["region"] = response.headers.get("x-amz-bucket-region")
                    findings.append(_bucket(ctx, domain, provider, name, url, state))
            for account in accounts:
                name = f"{account}.{AZURE_SUFFIX}"
                if await _resolve(ctx, name):
                    state = {"access": "exists"}
                    url = f"https://{name}/"
                    findings.append(_bucket(ctx, domain, "azure_blob", account, url, state))
        except GatewayError:
            if findings:
                yield Result(Outcome.FOUND, tuple(findings))
            raise
        if findings:
            yield Result(Outcome.FOUND, tuple(findings))
        else:
            yield Result(
                Outcome.NOT_FOUND,
                message=(
                    f"None of {len(names)} bucket names exists on Amazon S3 or Google Cloud"
                    f" Storage, and none of {len(accounts)} Azure storage account names exists."
                ),
            )


def _bucket(
    ctx: Context,
    domain: str,
    provider: str,
    name: str,
    url: str,
    state: dict[str, JsonValue],
) -> NewFinding:
    # Google Cloud Storage creates a bucket named like a domain only for someone
    # who has verified that domain. Any other bucket name can belong to anyone.
    verified = provider == "gcs" and "." in name
    return NewFinding(
        subject=EntityRef(EntityType.DOMAIN, domain),
        kind="cloud_bucket",
        data={"provider": provider, "name": name, **state},
        evidence_url=url,
        fetched_at=ctx.clock.now(),
        confidence=Confidence.LIKELY if verified else Confidence.WEAK,
        confidence_reason=(
            "Google Cloud Storage allows a bucket named like a domain only after the"
            " domain is verified."
            if verified
            else "A bucket with this name exists; the name alone does not prove who owns it."
        ),
    )


# --- portscan ----------------------------------------------------------------------------

PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2375: "docker",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}
# Services that are rarely meant to be reachable from the whole internet.
EXPOSED = frozenset({23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017})
MAX_ADDRESSES = 4
PROBE_TIMEOUT = 3.0


class PortScanConnector:
    meta = ConnectorMeta(
        name="portscan",
        accepts=frozenset({EntityType.DOMAIN, EntityType.HOST}),
        produces=frozenset({EntityType.IP}),
        hosts=frozenset(),
        rate=Rate(10, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="allowed",
        commercial_use="allowed",
        terms_url=None,
        terms_checked_on=CHECKED_ON,
        needs_authorization=True,
        probes_ports=True,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        tcp = ctx.require_tcp()
        name = entity.normalized
        found: list[IPAddress] = []
        try:
            for rdtype in ("A", "AAAA"):
                for address in _addresses(await ctx.dns.query(name, rdtype, audit_host=name)):
                    if address not in found:
                        found.append(address)
        except NameNotFoundError:
            yield Result(Outcome.NOT_FOUND, message=f"{name} does not exist in DNS.")
            return
        public = [address for address in found if is_public_ip(address)][:MAX_ADDRESSES]
        if not public:
            yield Result(Outcome.NOT_FOUND, message=f"{name} has no public address to check.")
            return
        findings: list[NewFinding] = []
        unreachable: list[str] = []
        silent: list[str] = []
        quiet: list[str] = []
        stopped: GatewayError | None = None
        for address in public:
            answers = await asyncio.gather(
                *(tcp.probe(address, port, timeout=PROBE_TIMEOUT) for port in PORTS),
                return_exceptions=True,
            )
            states: dict[int, PortState] = {}
            for port, answer in zip(PORTS, answers, strict=True):
                if isinstance(answer, GatewayError):
                    stopped = stopped or answer
                elif isinstance(answer, BaseException):
                    raise answer
                else:
                    states[port] = answer
            if stopped is not None:
                # What the earlier addresses showed is kept; this one is incomplete.
                break
            if all(state == "unreachable" for state in states.values()):
                unreachable.append(str(address))
                continue
            open_ports = [port for port, state in states.items() if state == "open"]
            if open_ports:
                findings.append(_open_ports(ctx, entity, address, states, open_ports))
            elif any(state == "closed" for state in states.values()):
                quiet.append(str(address))
            else:
                # Nothing answered at all, so a firewall on either side may be
                # dropping the probes. That is not the same as "no open port".
                silent.append(str(address))
        if findings:
            yield Result(Outcome.FOUND, tuple(findings))
        if stopped is not None:
            yield Result(stopped.outcome, message=str(stopped))
        elif unreachable:
            yield Result(
                Outcome.ERROR,
                message=f"This machine could not reach {', '.join(unreachable)} at all.",
            )
        elif silent:
            yield Result(
                Outcome.UNKNOWN,
                message=(
                    f"No probe of {len(PORTS)} common ports was answered on"
                    f" {', '.join(silent)}: a firewall may be dropping them."
                ),
            )
        elif not findings:
            yield Result(
                Outcome.NOT_FOUND,
                message=(
                    f"None of {len(PORTS)} common ports accepted a connection on"
                    f" {', '.join(quiet)}."
                ),
            )


def _open_ports(
    ctx: Context,
    entity: Entity,
    address: IPAddress,
    states: dict[int, PortState],
    open_ports: list[int],
) -> NewFinding:
    counts = {state: 0 for state in ("closed", "filtered", "unreachable")}
    for state in states.values():
        if state in counts:
            counts[state] += 1
    return NewFinding(
        subject=EntityRef(entity.type, entity.normalized),
        kind="open_ports",
        data={
            "address": str(address),
            "open": list[JsonValue]({"port": port, "service": PORTS[port]} for port in open_ports),
            "exposed": list[JsonValue](PORTS[port] for port in open_ports if port in EXPOSED),
            "checked": len(states),
            **counts,
        },
        evidence_url=None,
        fetched_at=ctx.clock.now(),
        confidence=Confidence.CONFIRMED,
        confidence_reason="The port accepted a TCP connection at scan time.",
        links=(Link("resolves_to", EntityRef.of(EntityType.IP, str(address))),),
    )


ACTIVE_CONNECTORS: tuple[type[Connector], ...] = (
    SubdomainGuessConnector,
    BucketGuessConnector,
    PortScanConnector,
)
