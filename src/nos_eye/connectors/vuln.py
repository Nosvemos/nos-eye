"""Vulnerability checks for domains marked authorized in the case scope.

| Source      | What it does                                                          |
|-------------|-----------------------------------------------------------------------|
| `tls-check` | TLS handshakes on port 443: accepted versions, certificate trust and  |
|             | expiry. No HTTP request.                                              |
| `waf`       | One GET request for the home page; names the WAF or CDN in front of   |
|             | it from response headers and cookie names.                            |
| `nuclei`    | Runs the nuclei scanner, if installed, with detection templates only  |
|             | (deep scans).                                                         |
| `leakix`    | Asks LeakIX what it indexed for the domain: exposed services and leak |
|             | events (opt-in key).                                                  |

None of them sends an exploit payload, fuzzes, or tries to log in, and none
stores a response body, an extracted value, or a credential.
"""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, date, datetime
from urllib.parse import quote

from pydantic import JsonValue

from nos_eye.connectors.base import (
    Connector,
    ConnectorMeta,
    Context,
    EntityRef,
    NewFinding,
    Result,
    check_status,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.dns import IPAddress, NameNotFoundError
from nos_eye.net.errors import BlockedError, MalformedResponseError
from nos_eye.net.guard import is_public_ip
from nos_eye.net.limiter import Rate
from nos_eye.net.nuclei import NucleiMissingError
from nos_eye.net.tls import TLS_VERSIONS, TlsAnswer

CHECKED_ON = date(2026, 12, 19)


async def _public_address(ctx: Context, name: str) -> IPAddress | None:
    """The name's first public address. Raises NameNotFoundError or DnsError."""
    for rdtype in ("A", "AAAA"):
        for record in await ctx.dns.query(name, rdtype, audit_host=name):
            try:
                address = ipaddress.ip_address(record)
            except ValueError:
                continue
            if is_public_ip(address):
                return address
    return None


async def _target(ctx: Context, domain: str) -> IPAddress | Result:
    """The address to check, or the result that ends the run."""
    try:
        address = await _public_address(ctx, domain)
    except NameNotFoundError:
        return Result(Outcome.NOT_FOUND, message=f"{domain} does not exist in DNS.")
    if address is None:
        return Result(Outcome.NOT_FOUND, message=f"{domain} has no public address to check.")
    return address


# --- tls-check ---------------------------------------------------------------------------

TLS_PORT = 443
TLS_TIMEOUT = 8.0
EXPIRY_WARNING_DAYS = 30


class TlsCheckConnector:
    meta = ConnectorMeta(
        name="tls-check",
        accepts=frozenset({EntityType.DOMAIN, EntityType.HOST}),
        produces=frozenset(),
        hosts=frozenset(),
        rate=Rate(5, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="allowed",
        commercial_use="allowed",
        terms_url=None,
        terms_checked_on=CHECKED_ON,
        needs_authorization=True,
        checks_tls=True,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        tls = ctx.require_tls()
        domain = entity.normalized
        target = await _target(ctx, domain)
        if isinstance(target, Result):
            yield target
            return
        address = target
        first = await tls.handshake(
            address, TLS_PORT, server_name=domain, version=None, verify=True, timeout=TLS_TIMEOUT
        )
        ended = _ended(first, domain, address)
        # A server that refuses the default handshake may still speak only the old
        # versions, which is exactly what this check is for: ask for each version.
        if ended is not None and first.state != "refused":
            yield ended
            return
        protocols: dict[str, JsonValue] = {}
        for version in TLS_VERSIONS:
            answer = await tls.handshake(
                address,
                TLS_PORT,
                server_name=domain,
                version=version,
                verify=False,
                timeout=TLS_TIMEOUT,
            )
            protocols[version] = (
                True
                if answer.state in ("accepted", "untrusted")
                else False
                if answer.state == "refused"
                else None
            )
        if ended is not None and not any(value is True for value in protocols.values()):
            yield ended
            return
        now = ctx.clock.now()
        certificate = _certificate(first.certificate, now) if first.certificate else None
        issues: list[JsonValue] = [
            f"TLS {version[4:]} accepted"
            for version in ("TLSv1.0", "TLSv1.1")
            if protocols[version] is True
        ]
        if first.state == "refused":
            issues.insert(0, "handshake with default settings refused")
        if protocols["TLSv1.3"] is False:
            issues.append("TLS 1.3 not supported")
        if first.state == "untrusted":
            issues.append(f"certificate not trusted: {first.verify_error}")
        days = certificate.get("days_left") if certificate else None
        if isinstance(days, int) and days < EXPIRY_WARNING_DAYS:
            issues.append(
                "certificate expired" if days < 0 else f"certificate expires in {days} days"
            )
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=EntityRef(entity.type, domain),
                    kind="tls_check",
                    data={
                        "address": str(address),
                        "port": TLS_PORT,
                        "negotiated": first.version,
                        "protocols": protocols,
                        # Not known when no verified handshake could be made.
                        "trusted": None if first.state == "refused" else first.state == "accepted",
                        "verify_error": first.verify_error,
                        "certificate": certificate,
                        "issues": issues,
                    },
                    evidence_url=None,
                    fetched_at=now,
                    confidence=Confidence.CONFIRMED,
                    confidence_reason="Observed in TLS handshakes at scan time.",
                ),
            ),
        )


def _ended(answer: TlsAnswer, domain: str, address: IPAddress) -> Result | None:
    if answer.state in ("accepted", "untrusted"):
        return None
    if answer.state == "closed":
        return Result(
            Outcome.NOT_FOUND,
            message=f"{domain} ({address}) does not accept connections on port {TLS_PORT}.",
        )
    if answer.state == "no_answer":
        return Result(
            Outcome.UNKNOWN,
            message=f"{address} did not answer on port {TLS_PORT} within {TLS_TIMEOUT:g} seconds.",
        )
    if answer.state == "unreachable":
        return Result(Outcome.ERROR, message=f"This machine could not reach {address}.")
    return Result(
        Outcome.UNKNOWN,
        message=(
            f"{address} accepted a connection on port {TLS_PORT} but refused a TLS"
            " handshake with default settings."
        ),
    )


def _certificate(peer: Mapping[str, object], now: datetime) -> dict[str, JsonValue]:
    """The parts of a verified certificate worth keeping."""
    result: dict[str, JsonValue] = {
        "subject": _field(peer.get("subject"), "commonName"),
        "issuer": _field(peer.get("issuer"), "organizationName")
        or _field(peer.get("issuer"), "commonName"),
        "names": len(_alt_names(peer.get("subjectAltName"))),
    }
    not_after = peer.get("notAfter")
    if isinstance(not_after, str):
        try:
            expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), UTC)
        except ValueError:
            pass
        else:
            result["not_after"] = expires.isoformat()
            result["days_left"] = (expires - now).days
    return result


def _field(name: object, key: str) -> str | None:
    """A value from a certificate name, which `getpeercert()` gives as nested tuples."""
    if not isinstance(name, tuple):
        return None
    for part in name:
        if not isinstance(part, tuple):
            continue
        for pair in part:
            if isinstance(pair, tuple) and len(pair) == 2 and pair[0] == key:
                return str(pair[1])
    return None


def _alt_names(value: object) -> list[str]:
    if not isinstance(value, tuple):
        return []
    return [
        str(item[1])
        for item in value
        if isinstance(item, tuple) and len(item) == 2 and item[0] == "DNS"
    ]


# --- waf ---------------------------------------------------------------------------------

# Product, role, header rules (header name and a lower-case text its value must
# contain, or None for any value), and cookie name prefixes in lower case.
type HeaderRule = tuple[str, str | None]
SIGNATURES: tuple[tuple[str, str, tuple[HeaderRule, ...], tuple[str, ...]], ...] = (
    (
        "Cloudflare",
        "cdn_waf",
        (("cf-ray", None), ("server", "cloudflare")),
        ("__cf_bm", "__cfruid"),
    ),
    (
        "Akamai",
        "cdn_waf",
        (("akamai-grn", None), ("x-akamai-transformed", None), ("server", "akamaighost")),
        ("ak_bmsc", "bm_sz"),
    ),
    ("Amazon CloudFront", "cdn", (("x-amz-cf-id", None), ("via", "cloudfront")), ()),
    ("AWS Elastic Load Balancing", "load_balancer", (("server", "awselb"),), ("awsalb", "awselb")),
    ("Fastly", "cdn", (("x-fastly-request-id", None), ("fastly-debug-digest", None)), ()),
    (
        "Imperva",
        "waf",
        (("x-iinfo", None), ("x-cdn", "imperva"), ("x-cdn", "incapsula")),
        ("incap_ses_", "visid_incap_"),
    ),
    ("Sucuri", "waf", (("x-sucuri-id", None), ("server", "sucuri")), ()),
    ("F5 BIG-IP", "load_balancer", (("server", "big-ip"),), ("bigipserver",)),
    ("Azure Front Door", "cdn_waf", (("x-azure-ref", None),), ()),
    ("Google Cloud Load Balancing", "load_balancer", (("via", "google"),), ()),
    ("Barracuda", "waf", (), ("barra_counter_session",)),
    ("DDoS-Guard", "cdn_waf", (("server", "ddos-guard"),), ("__ddg",)),
    ("Vercel", "hosting", (("x-vercel-id", None), ("server", "vercel")), ()),
    ("Netlify", "hosting", (("x-nf-request-id", None), ("server", "netlify")), ()),
)
COOKIE_NAME = re.compile(r"(?:^|,\s*)([^=;,\s]+)=")


def detect(headers: Mapping[str, str]) -> list[dict[str, JsonValue]]:
    """Products named by response headers (lower-case names) and cookie names."""
    cookies = [name.lower() for name in COOKIE_NAME.findall(headers.get("set-cookie", ""))]
    products: list[dict[str, JsonValue]] = []
    for product, role, rules, prefixes in SIGNATURES:
        signals: list[JsonValue] = []
        for header, needle in rules:
            value = headers.get(header)
            if value is not None and (needle is None or needle in value.lower()):
                signal = f"{header} header"
                if signal not in signals:
                    signals.append(signal)
        for prefix in prefixes:
            if any(cookie.startswith(prefix) for cookie in cookies):
                signals.append(f"{prefix} cookie")
        if signals:
            products.append({"name": product, "role": role, "signals": signals})
    return products


class WafConnector:
    meta = ConnectorMeta(
        name="waf",
        accepts=frozenset({EntityType.DOMAIN, EntityType.HOST}),
        produces=frozenset(),
        hosts=frozenset(),
        rate=Rate(1, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="allowed",
        commercial_use="allowed",
        terms_url=None,
        terms_checked_on=CHECKED_ON,
        max_bytes=5_000_000,
        needs_authorization=True,
        fetches_target=True,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        domain = entity.normalized
        url = f"https://{domain}/"
        # Any status counts: a block page from a WAF is itself an answer.
        response = await http.get(url, extra_hosts=(domain,), follow_redirects=False)
        products = detect(response.headers)
        if not products:
            yield Result(
                Outcome.NOT_FOUND,
                message=f"No known WAF or CDN signature in the response headers of {url}.",
            )
            return
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=EntityRef(entity.type, domain),
                    kind="waf",
                    data={
                        "url": url,
                        "status": response.status,
                        "products": list[JsonValue](products),
                    },
                    evidence_url=url,
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.LIKELY,
                    confidence_reason=(
                        "Response headers or cookie names match the product; a server can"
                        " send such headers without it."
                    ),
                ),
            ),
        )


# --- nuclei ------------------------------------------------------------------------------

NUCLEI_TIMEOUT = 15 * 60.0
MAX_MATCHES = 200
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class NucleiConnector:
    meta = ConnectorMeta(
        name="nuclei",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset(),
        hosts=frozenset(),
        rate=Rate(1, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="allowed",
        commercial_use="allowed",
        terms_url="https://github.com/projectdiscovery/nuclei/blob/dev/LICENSE.md",
        terms_checked_on=CHECKED_ON,
        needs_authorization=True,
        runs_nuclei=True,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        nuclei = ctx.require_nuclei()
        domain = entity.normalized
        target = await _target(ctx, domain)
        if isinstance(target, Result):
            yield target
            return
        try:
            run = await nuclei.run(domain, timeout=NUCLEI_TIMEOUT)
        except NucleiMissingError as error:
            yield Result(Outcome.SKIPPED, message=str(error))
            return
        except TimeoutError:
            yield Result(
                Outcome.ERROR,
                message=f"nuclei did not finish within {NUCLEI_TIMEOUT / 60:g} minutes.",
            )
            return
        except OSError as error:
            yield Result(
                Outcome.ERROR, message=f"nuclei could not be started: {error.strerror or error}."
            )
            return
        if run.returncode != 0:
            yield Result(
                Outcome.ERROR,
                message=f"nuclei exited with status {run.returncode}: {_last_line(run.error)}",
            )
            return
        matches: dict[tuple[str, str, str], dict[str, JsonValue]] = {}
        unreadable = 0
        for line in run.lines:
            match = nuclei_match(line)
            if match is None:
                unreadable += 1
                continue
            key = (str(match["template_id"]), str(match["matcher"]), str(match["matched_at"]))
            matches.setdefault(key, match)
        ordered = sorted(matches.values(), key=lambda m: SEVERITIES.index(str(m["severity"])))
        if not ordered:
            if unreadable:
                yield Result(
                    Outcome.UNKNOWN,
                    message=f"nuclei printed {unreadable} lines that are not results.",
                )
            else:
                yield Result(
                    Outcome.NOT_FOUND,
                    message=f"No detection template matched {domain}.",
                )
            return
        notes = []
        if len(ordered) > MAX_MATCHES:
            notes.append(f"{len(ordered) - MAX_MATCHES} more matches are not kept.")
        if unreadable:
            notes.append(f"{unreadable} output lines could not be read.")
        now = ctx.clock.now()
        findings = tuple(
            NewFinding(
                subject=EntityRef(EntityType.DOMAIN, domain),
                kind="nuclei_match",
                data=match,
                evidence_url=_http_url(match["matched_at"]),
                fetched_at=now,
                confidence=Confidence.LIKELY,
                confidence_reason=(
                    "A nuclei detection template matched; templates can report false positives."
                ),
            )
            for match in ordered[:MAX_MATCHES]
        )
        yield Result(Outcome.FOUND, findings, message=" ".join(notes) or None)


def nuclei_match(line: str) -> dict[str, JsonValue] | None:
    """One nuclei JSON line, without the request, response, or extracted values."""
    try:
        item = json.loads(line)
    except ValueError:
        return None
    if not isinstance(item, dict):
        return None
    template = item.get("template-id")
    info = item.get("info")
    matched = item.get("matched-at") or item.get("host")
    if not isinstance(template, str) or not isinstance(info, dict) or not isinstance(matched, str):
        return None
    severity = info.get("severity")
    name = info.get("name")
    kind = item.get("type")
    matcher = item.get("matcher-name")
    return {
        "template_id": template[:200],
        "name": name[:200] if isinstance(name, str) and name else template[:200],
        "severity": severity if severity in SEVERITIES else "unknown",
        "matched_at": matched[:500],
        "type": kind if isinstance(kind, str) else None,
        "matcher": matcher[:200] if isinstance(matcher, str) else None,
        "tags": _tags(info.get("tags")),
        "references": _references(info.get("reference")),
    }


def _tags(value: object) -> list[JsonValue]:
    items = value.split(",") if isinstance(value, str) else value
    if not isinstance(items, list):
        return []
    return list[JsonValue](
        item.strip()[:50] for item in items if isinstance(item, str) and item.strip()
    )[:10]


def _references(value: object) -> list[JsonValue]:
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list):
        return []
    return list[JsonValue](
        item for item in items if isinstance(item, str) and _http_url(item) is not None
    )[:3]


def _http_url(value: object) -> str | None:
    if isinstance(value, str) and value.startswith(("https://", "http://")):
        return value
    return None


def _last_line(text: str) -> str:
    lines = [line.strip() for line in ANSI.sub("", text).splitlines() if line.strip()]
    return lines[-1][:200] if lines else "no error message."


# --- leakix ------------------------------------------------------------------------------

LEAKIX_HOST = "leakix.net"
MAX_EVENTS = 100
LEAK_SEVERITIES = ("critical", "high", "medium", "low", "info", "")


class LeakixConnector:
    KEY_ENV = "LEAKIX_API_KEY"
    meta = ConnectorMeta(
        name="leakix",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset(),
        hosts=frozenset({LEAKIX_HOST}),
        rate=Rate(1, per_seconds=1),
        api_key_env=KEY_ENV,
        key_required=True,
        storage="transient",
        commercial_use="forbidden",
        terms_url="https://leakix.net/terms-and-conditions",
        terms_checked_on=CHECKED_ON,
        needs_authorization=True,
        opt_in=True,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        http = ctx.require_http()
        key = http.api_key
        if not key:  # pragma: no cover - the engine skips a keyed source without its key
            raise BlockedError(f"Set {self.KEY_ENV} to use leakix.", host=None)
        domain = entity.normalized
        url = f"https://{LEAKIX_HOST}/domain/{quote(domain, safe='')}"
        response = await http.get(url, headers={"api-key": key, "accept": "application/json"})
        check_status(response, allowed=frozenset({200, 204}))
        if response.status == 204:
            yield Result(Outcome.NOT_FOUND, message=f"LeakIX has nothing indexed for {domain}.")
            return
        body = response.json()
        if not isinstance(body, dict):
            raise _malformed()
        services = _dedupe([_event(event, leak=False) for event in _events(body, "Services")])
        leaks = _dedupe([_event(event, leak=True) for event in _events(body, "Leaks")])
        leaks.sort(key=lambda event: _leak_rank(event.get("severity")))
        if not services and not leaks:
            yield Result(Outcome.NOT_FOUND, message=f"LeakIX has nothing indexed for {domain}.")
            return
        now = ctx.clock.now()
        evidence = f"https://{LEAKIX_HOST}/domain/{quote(domain, safe='')}"
        findings: list[NewFinding] = []
        for kind, events in (("leakix_leaks", leaks), ("leakix_services", services)):
            if not events:
                continue
            findings.append(
                NewFinding(
                    subject=EntityRef(EntityType.DOMAIN, domain),
                    kind=kind,
                    data={
                        "count": len(events),
                        "events": list[JsonValue](events[:MAX_EVENTS]),
                    },
                    evidence_url=evidence,
                    fetched_at=now,
                    confidence=Confidence.LIKELY,
                    confidence_reason=(
                        "Indexed by LeakIX at the listed time; it may have been fixed since."
                    ),
                )
            )
        capped = len(services) > MAX_EVENTS or len(leaks) > MAX_EVENTS
        yield Result(
            Outcome.FOUND,
            tuple(findings),
            message=f"Only the first {MAX_EVENTS} events of each kind are kept."
            if capped
            else None,
        )


def _events(body: dict[str, object], key: str) -> list[dict[str, object]]:
    value = body.get(key, body.get(key.lower()))
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(event, dict) for event in value):
        raise _malformed()
    return value


def _event(event: dict[str, object], *, leak: bool) -> dict[str, JsonValue]:
    """An l9event without its summary, headers, location, or credentials."""
    kept: dict[str, JsonValue] = {}
    for key in ("host", "ip", "protocol", "time"):
        value = event.get(key)
        if isinstance(value, str) and value:
            kept[key] = value[:200]
    port = event.get("port")
    if isinstance(port, str | int) and not isinstance(port, bool) and str(port).isdigit():
        kept["port"] = int(port)
    source = event.get("event_source")
    if isinstance(source, str) and source:
        kept["plugin"] = source[:100]
    service = event.get("service")
    software = service.get("software") if isinstance(service, dict) else None
    if isinstance(software, dict):
        name = software.get("name")
        version = software.get("version")
        if isinstance(name, str) and name:
            kept["software"] = (
                f"{name} {version}".strip()[:100] if isinstance(version, str) else name
            )
    if leak:
        details = event.get("leak")
        if isinstance(details, dict):
            for key in ("type", "severity", "stage"):
                value = details.get(key)
                if isinstance(value, str) and value:
                    kept[key] = value[:50]
            dataset = details.get("dataset")
            if isinstance(dataset, dict):
                for key in ("rows", "files", "size", "collections"):
                    value = dataset.get(key)
                    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                        kept[key] = value
    return kept


def _dedupe(events: list[dict[str, JsonValue]]) -> list[dict[str, JsonValue]]:
    seen: set[tuple[JsonValue, ...]] = set()
    kept: list[dict[str, JsonValue]] = []
    for event in events:
        key = tuple(
            event.get(name) for name in ("host", "ip", "port", "protocol", "plugin", "type")
        )
        if key not in seen:
            seen.add(key)
            kept.append(event)
    return kept


def _leak_rank(severity: JsonValue) -> int:
    return LEAK_SEVERITIES.index(severity) if severity in LEAK_SEVERITIES else len(LEAK_SEVERITIES)


def _malformed() -> MalformedResponseError:
    return MalformedResponseError("LeakIX returned JSON in an unexpected shape.", host=LEAKIX_HOST)


VULN_CONNECTORS: tuple[type[Connector], ...] = (
    TlsCheckConnector,
    WafConnector,
    NucleiConnector,
    LeakixConnector,
)
