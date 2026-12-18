"""Threat intelligence sources that need a key. Each one is opt-in.

A source here joins a scan only when its key is set in the environment. Without
the key it is left out of the plan, so scans without keys look exactly as before.
The rules of every source (rate, storage, commercial use) are in docs/sources.md.

Looking an indicator up in one of these services tells the service about it.
VirusTotal says outright that every queried indicator is added to its dataset.

| Connector    | Key                   | Input           | Output                                  |
|--------------|-----------------------|-----------------|-----------------------------------------|
| virustotal   | VT_API_KEY            | domain, host, ip| engine verdicts, votes, categories      |
| otx          | OTX_API_KEY           | domain, host, ip| AlienVault OTX pulses that name it      |
| abuseipdb    | ABUSEIPDB_API_KEY     | ip              | abuse reports and confidence score      |
| greynoise    | GREYNOISE_API_KEY     | ip (IPv4)       | internet scanner or known service       |
| urlhaus      | ABUSECH_AUTH_KEY      | domain, host, ip| malware URLs URLhaus lists on it        |
| threatfox    | ABUSECH_AUTH_KEY      | domain, host, ip| ThreatFox indicators of compromise      |
| safebrowsing | SAFE_BROWSING_API_KEY | domain, host    | Google Safe Browsing threat matches     |
"""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator
from datetime import date
from typing import Any
from urllib.parse import quote

from pydantic import JsonValue

from nos_eye.connectors.base import (
    CommercialUse,
    Connector,
    ConnectorMeta,
    Context,
    NewFinding,
    Result,
    check_status,
    ref,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError
from nos_eye.net.gateway import Response
from nos_eye.net.guard import is_public_ip
from nos_eye.net.limiter import Rate
from nos_eye.profile.model import iso_date

CHECKED = date(2026, 12, 18)
# The most records one call keeps. The finding says how many there were.
MAX_ITEMS = 100
NAMES = frozenset({EntityType.DOMAIN, EntityType.HOST})
INDICATORS = frozenset({EntityType.DOMAIN, EntityType.HOST, EntityType.IP})


def _meta(
    name: str,
    host: str,
    key_env: str,
    *,
    accepts: frozenset[EntityType],
    rate: Rate,
    terms_url: str,
    commercial: CommercialUse = "forbidden",
) -> ConnectorMeta:
    return ConnectorMeta(
        name=name,
        accepts=accepts,
        produces=frozenset(),
        hosts=frozenset({host}),
        rate=rate,
        api_key_env=key_env,
        key_required=True,
        storage="transient",
        commercial_use=commercial,
        terms_url=terms_url,
        terms_checked_on=CHECKED,
        opt_in=True,
    )


def _malformed(source: str, host: str) -> MalformedResponseError:
    return MalformedResponseError(f"{source} returned data in an unexpected shape.", host=host)


def _json_object(response: Response, source: str, host: str) -> dict[str, Any]:
    body = response.json()
    if not isinstance(body, dict):
        raise _malformed(source, host)
    return body


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _bool(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


def _texts(value: object) -> list[JsonValue]:
    if not isinstance(value, list):
        return []
    return list[JsonValue](sorted({item for item in value if isinstance(item, str) and item}))


def _key(ctx: Context, env: str, name: str) -> str:
    key = ctx.require_http().api_key
    if not key:  # pragma: no cover - the engine skips a keyed source without its key
        raise BlockedError(f"Set {env} to use {name}.", host=None)
    return key


def _private(entity: Entity) -> bool:
    return entity.type is EntityType.IP and not is_public_ip(
        ipaddress.ip_address(entity.normalized)
    )


def _skip_private(name: str) -> Result:
    return Result(Outcome.SKIPPED, message=f"Not a public address; {name} has nothing on it.")


def _rejected(source: str, env: str, host: str, status: int) -> BlockedError:
    return BlockedError(f"{source} rejected the key in {env}.", host=host, status=status)


# --- VirusTotal --------------------------------------------------------------------------


class VirusTotalConnector(Connector):
    """VirusTotal: what the antivirus and URL engines last said about a domain or address."""

    HOST = "www.virustotal.com"
    KEY_ENV = "VT_API_KEY"
    meta = _meta(
        "virustotal",
        HOST,
        KEY_ENV,
        accepts=INDICATORS,
        # Public API: 4 requests a minute and 500 a day.
        rate=Rate(1, per_seconds=15),
        terms_url="https://docs.virustotal.com/reference/public-vs-premium-api",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        if _private(entity):
            yield _skip_private("VirusTotal")
            return
        key = _key(ctx, self.KEY_ENV, "virustotal")
        is_ip = entity.type is EntityType.IP
        collection, page = ("ip_addresses", "ip-address") if is_ip else ("domains", "domain")
        value = entity.normalized
        response = await ctx.require_http().get(
            f"https://{self.HOST}/api/v3/{collection}/{quote(value, safe='')}",
            headers={"x-apikey": key, "accept": "application/json"},
        )
        if response.status == 404:
            yield Result(Outcome.NOT_FOUND, message="VirusTotal has no record of it.")
            return
        if response.status == 401:
            raise _rejected("VirusTotal", self.KEY_ENV, self.HOST, 401)
        check_status(response)
        body = _json_object(response, "VirusTotal", self.HOST)
        attributes = _dict(body.get("data")).get("attributes")
        if not isinstance(attributes, dict):
            raise _malformed("VirusTotal", self.HOST)
        raw_stats = attributes.get("last_analysis_stats")
        if not isinstance(raw_stats, dict):
            raise _malformed("VirusTotal", self.HOST)
        stats: dict[str, JsonValue] = {
            name: _int(raw_stats.get(name)) or 0
            for name in ("malicious", "suspicious", "harmless", "undetected", "timeout")
        }
        malicious = stats["malicious"]
        suspicious = stats["suspicious"]
        verdict = (
            "malicious"
            if isinstance(malicious, int) and malicious > 0
            else "suspicious"
            if isinstance(suspicious, int) and suspicious > 0
            else "no_detections"
        )
        votes = _dict(attributes.get("total_votes"))
        categories = _dict(attributes.get("categories"))
        data: dict[str, JsonValue] = {
            "verdict": verdict,
            "stats": stats,
            "reputation": _int(attributes.get("reputation")),
            "votes": {
                "harmless": _int(votes.get("harmless")) or 0,
                "malicious": _int(votes.get("malicious")) or 0,
            },
            "categories": list[JsonValue](
                sorted({value for value in categories.values() if isinstance(value, str)})
            ),
            "last_analysis": _epoch(attributes.get("last_analysis_date")),
        }
        if is_ip:
            data["asn"] = _int(attributes.get("asn"))
            data["as_owner"] = _text(attributes.get("as_owner"))
            data["network"] = _text(attributes.get("network"))
            data["country"] = _text(attributes.get("country"))
        finding = NewFinding(
            subject=ref(entity),
            kind="virustotal",
            data=data,
            evidence_url=f"https://{self.HOST}/gui/{page}/{quote(value, safe='')}",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=(
                "VirusTotal's record: how many engines flagged it in the last analysis. "
                "Engines can be wrong, and a domain can be flagged for one bad page."
            ),
        )
        yield Result(Outcome.FOUND, (finding,))


def _epoch(value: object) -> str | None:
    seconds = _int(value)
    if seconds is None:
        return None
    return iso_date(seconds)


# --- AlienVault OTX ----------------------------------------------------------------------


class OtxConnector(Connector):
    """AlienVault OTX: community pulses (threat reports) that name the indicator."""

    HOST = "otx.alienvault.com"
    KEY_ENV = "OTX_API_KEY"
    meta = _meta(
        "otx",
        HOST,
        KEY_ENV,
        accepts=INDICATORS,
        rate=Rate(2, per_seconds=1),
        terms_url="https://www.levelblue.com/terms/otx-eula",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        if _private(entity):
            yield _skip_private("OTX")
            return
        key = _key(ctx, self.KEY_ENV, "otx")
        value = entity.normalized
        if entity.type is EntityType.IP:
            section = "IPv6" if ":" in value else "IPv4"
        elif entity.type is EntityType.HOST:
            section = "hostname"
        else:
            section = "domain"
        response = await ctx.require_http().get(
            f"https://{self.HOST}/api/v1/indicators/{section}/{quote(value, safe='')}/general",
            headers={"x-otx-api-key": key, "accept": "application/json"},
        )
        if response.status == 404:
            yield Result(Outcome.NOT_FOUND, message="OTX has no record of it.")
            return
        if response.status in (401, 403):
            raise _rejected("OTX", self.KEY_ENV, self.HOST, response.status)
        check_status(response)
        body = _json_object(response, "OTX", self.HOST)
        info = body.get("pulse_info")
        if not isinstance(info, dict) or not isinstance(info.get("pulses"), list):
            raise _malformed("OTX", self.HOST)
        pulses: list[JsonValue] = []
        for pulse in info["pulses"][:MAX_ITEMS]:
            if not isinstance(pulse, dict):
                raise _malformed("OTX", self.HOST)
            pulse_id = _text(pulse.get("id"))
            pulses.append(
                {
                    "name": _text(pulse.get("name")),
                    "created": iso_date(pulse.get("created")),
                    "modified": iso_date(pulse.get("modified")),
                    "tags": _texts(pulse.get("tags"))[:20],
                    "url": f"https://{self.HOST}/pulse/{pulse_id}"
                    if pulse_id and pulse_id.isalnum()
                    else None,
                }
            )
        count = _int(info.get("count"))
        total = count if count is not None else len(pulses)
        allowlisted = [
            name
            for item in body.get("validation") or []
            if isinstance(item, dict) and (name := _text(item.get("name"))) is not None
        ]
        if not pulses:
            message = "No OTX pulse names it."
            if allowlisted:
                message += " OTX allow-lists it: " + ", ".join(allowlisted) + "."
            yield Result(Outcome.NOT_FOUND, message=message)
            return
        finding = NewFinding(
            subject=ref(entity),
            kind="otx_pulses",
            data={
                "pulses": pulses,
                "count": len(pulses),
                "total": total,
                "allowlisted": list[JsonValue](allowlisted),
            },
            evidence_url=f"https://{self.HOST}/indicator/{section.lower()}/{quote(value, safe='')}",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.WEAK,
            confidence_reason=(
                "OTX users name it in their pulses. Pulses are not reviewed, and many "
                "list shared hosting or popular services."
            ),
        )
        yield Result(Outcome.FOUND, (finding,))


# --- AbuseIPDB ---------------------------------------------------------------------------


class AbuseIpDbConnector(Connector):
    """AbuseIPDB: abuse reports that other users filed against an address."""

    HOST = "api.abuseipdb.com"
    KEY_ENV = "ABUSEIPDB_API_KEY"
    MAX_AGE_DAYS = 90
    meta = _meta(
        "abuseipdb",
        HOST,
        KEY_ENV,
        accepts=frozenset({EntityType.IP}),
        # The free plan allows 1,000 checks a day.
        rate=Rate(1, per_seconds=1),
        terms_url="https://www.abuseipdb.com/legal",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        if _private(entity):
            yield _skip_private("AbuseIPDB")
            return
        key = _key(ctx, self.KEY_ENV, "abuseipdb")
        address = entity.normalized
        response = await ctx.require_http().get(
            f"https://{self.HOST}/api/v2/check",
            params={"ipAddress": address, "maxAgeInDays": str(self.MAX_AGE_DAYS)},
            headers={"key": key, "accept": "application/json"},
        )
        if response.status == 401:
            raise _rejected("AbuseIPDB", self.KEY_ENV, self.HOST, 401)
        check_status(response)
        data = _json_object(response, "AbuseIPDB", self.HOST).get("data")
        if not isinstance(data, dict):
            raise _malformed("AbuseIPDB", self.HOST)
        reports = _int(data.get("totalReports"))
        score = _int(data.get("abuseConfidenceScore"))
        if reports is None or score is None:
            raise _malformed("AbuseIPDB", self.HOST)
        if reports == 0:
            yield Result(
                Outcome.NOT_FOUND,
                message=f"No AbuseIPDB reports in the last {self.MAX_AGE_DAYS} days.",
            )
            return
        finding = NewFinding(
            subject=ref(entity),
            kind="abuseipdb_report",
            data={
                "score": score,
                "reports": reports,
                "reporters": _int(data.get("numDistinctUsers")),
                "last_reported": iso_date(data.get("lastReportedAt")),
                "days": self.MAX_AGE_DAYS,
                "allowlisted": _bool(data.get("isWhitelisted")),
                "usage_type": _text(data.get("usageType")),
                "isp": _text(data.get("isp")),
                "domain": _text(data.get("domain")),
                "tor": _bool(data.get("isTor")),
                "country": _text(data.get("countryCode")),
            },
            evidence_url=f"https://www.abuseipdb.com/check/{address}",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED if score >= 50 else Confidence.WEAK,
            confidence_reason=(
                f"{reports} AbuseIPDB reports in {self.MAX_AGE_DAYS} days, confidence score "
                f"{score} of 100. Reports are filed by users and are not checked."
            ),
        )
        yield Result(Outcome.FOUND, (finding,))


# --- GreyNoise ---------------------------------------------------------------------------


class GreyNoiseConnector(Connector):
    """GreyNoise Community API: whether an address scans the internet, or is a known
    business service."""

    HOST = "api.greynoise.io"
    KEY_ENV = "GREYNOISE_API_KEY"
    meta = _meta(
        "greynoise",
        HOST,
        KEY_ENV,
        accepts=frozenset({EntityType.IP}),
        # A free account has 50 lookups a week, shared with the web UI.
        rate=Rate(1, per_seconds=2),
        terms_url="https://www.greynoise.io/terms",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        address = ipaddress.ip_address(entity.normalized)
        if address.version != 4:
            yield Result(Outcome.SKIPPED, message="GreyNoise looks up IPv4 addresses only.")
            return
        if _private(entity):
            yield _skip_private("GreyNoise")
            return
        key = _key(ctx, self.KEY_ENV, "greynoise")
        response = await ctx.require_http().get(
            f"https://{self.HOST}/v3/community/{address}",
            headers={"key": key, "accept": "application/json"},
        )
        if response.status == 404:
            yield Result(
                Outcome.NOT_FOUND,
                message="GreyNoise has not seen it scanning the internet, and it is not a "
                "known business service.",
            )
            return
        if response.status == 401:
            raise _rejected("GreyNoise", self.KEY_ENV, self.HOST, 401)
        check_status(response)
        body = _json_object(response, "GreyNoise", self.HOST)
        noise = _bool(body.get("noise"))
        riot = _bool(body.get("riot"))
        classification = _text(body.get("classification"))
        if noise is None or riot is None:
            raise _malformed("GreyNoise", self.HOST)
        link = _text(body.get("link"))
        finding = NewFinding(
            subject=ref(entity),
            kind="greynoise",
            data={
                "noise": noise,
                "riot": riot,
                "classification": classification,
                "name": _text(body.get("name")),
                "last_seen": iso_date(body.get("last_seen")),
            },
            evidence_url=link
            if link and link.startswith("https://viz.greynoise.io/")
            else f"https://viz.greynoise.io/ip/{address}",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=(
                "GreyNoise's classification from its sensors: noise means the address "
                "scans the internet; riot means a known business service."
            ),
        )
        yield Result(Outcome.FOUND, (finding,))


# --- abuse.ch ----------------------------------------------------------------------------

ABUSECH_KEY_ENV = "ABUSECH_AUTH_KEY"
ABUSECH_TERMS = "https://abuse.ch/terms-of-use/"


def _abusech_date(value: object) -> str | None:
    """abuse.ch writes times as `2026-11-01 10:00:00 UTC`."""
    if isinstance(value, str) and value.endswith(" UTC"):
        value = value.removesuffix(" UTC")
    return iso_date(value)


def _count(value: object) -> int | None:
    """URLhaus sends some counts as strings of digits."""
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return _int(value)


class UrlhausConnector(Connector):
    """URLhaus: malware download URLs that abuse.ch lists on a host or address."""

    HOST = "urlhaus-api.abuse.ch"
    meta = _meta(
        "urlhaus",
        HOST,
        ABUSECH_KEY_ENV,
        accepts=INDICATORS,
        rate=Rate(1, per_seconds=1),
        terms_url=ABUSECH_TERMS,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        if _private(entity):
            yield _skip_private("URLhaus")
            return
        key = _key(ctx, ABUSECH_KEY_ENV, "urlhaus")
        response = await ctx.require_http().post(
            f"https://{self.HOST}/v1/host/",
            form={"host": entity.normalized},
            headers={"auth-key": key, "accept": "application/json"},
        )
        if response.status in (401, 403):
            raise _rejected("URLhaus", ABUSECH_KEY_ENV, self.HOST, response.status)
        check_status(response)
        body = _json_object(response, "URLhaus", self.HOST)
        # The documented sample misspells the field, so both spellings are read.
        status = body.get("query_status", body.get("query_staus"))
        if status == "no_results":
            yield Result(Outcome.NOT_FOUND, message="URLhaus lists no URL on it.")
            return
        if status != "ok":
            yield Result(Outcome.UNKNOWN, message=f"URLhaus answered with status {status!r}.")
            return
        raw_urls = body.get("urls")
        if not isinstance(raw_urls, list):
            raise _malformed("URLhaus", self.HOST)
        urls: list[JsonValue] = []
        online = 0
        for item in raw_urls[:MAX_ITEMS]:
            if not isinstance(item, dict):
                raise _malformed("URLhaus", self.HOST)
            state = _text(item.get("url_status"))
            online += state == "online"
            urls.append(
                {
                    "url": _text(item.get("url")),
                    "status": state,
                    "added": _abusech_date(item.get("date_added")),
                    "threat": _text(item.get("threat")),
                    "tags": _texts(item.get("tags"))[:20],
                }
            )
        blacklists = {
            name: listing
            for name, listing in _dict(body.get("blacklists")).items()
            if isinstance(listing, str)
        }
        reference = _text(body.get("urlhaus_reference"))
        count = _count(body.get("url_count"))
        finding = NewFinding(
            subject=ref(entity),
            kind="urlhaus_host",
            data={
                "urls": urls,
                "count": len(urls),
                "total": count if count is not None else len(urls),
                "online": online,
                "first_seen": _abusech_date(body.get("firstseen")),
                "blacklists": dict[str, JsonValue](blacklists),
            },
            evidence_url=reference
            if reference and reference.startswith("https://urlhaus.abuse.ch/")
            else f"https://urlhaus.abuse.ch/browse.php?search={quote(entity.normalized)}",
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=(
                "URLhaus lists malware URLs on it. On shared or compromised hosting the "
                "owner may not know."
            ),
        )
        yield Result(Outcome.FOUND, (finding,))


class ThreatFoxConnector(Connector):
    """ThreatFox: indicators of compromise that abuse.ch users shared."""

    HOST = "threatfox-api.abuse.ch"
    NO_RESULT = frozenset({"no_result", "no_results"})
    meta = _meta(
        "threatfox",
        HOST,
        ABUSECH_KEY_ENV,
        accepts=INDICATORS,
        rate=Rate(1, per_seconds=1),
        terms_url=ABUSECH_TERMS,
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        if _private(entity):
            yield _skip_private("ThreatFox")
            return
        key = _key(ctx, ABUSECH_KEY_ENV, "threatfox")
        response = await ctx.require_http().post(
            f"https://{self.HOST}/api/v1/",
            json_body={
                "query": "search_ioc",
                "search_term": entity.normalized,
                "exact_match": True,
            },
            headers={"auth-key": key, "accept": "application/json"},
        )
        if response.status in (401, 403):
            raise _rejected("ThreatFox", ABUSECH_KEY_ENV, self.HOST, response.status)
        check_status(response)
        body = _json_object(response, "ThreatFox", self.HOST)
        status = body.get("query_status")
        if status in self.NO_RESULT:
            yield Result(Outcome.NOT_FOUND, message="ThreatFox has no indicator that matches.")
            return
        if status != "ok":
            yield Result(Outcome.UNKNOWN, message=f"ThreatFox answered with status {status!r}.")
            return
        raw = body.get("data")
        if not isinstance(raw, list):
            raise _malformed("ThreatFox", self.HOST)
        iocs: list[JsonValue] = []
        for item in raw[:MAX_ITEMS]:
            if not isinstance(item, dict):
                raise _malformed("ThreatFox", self.HOST)
            ioc_id = item.get("id")
            iocs.append(
                {
                    "ioc": _text(item.get("ioc")),
                    "type": _text(item.get("ioc_type")),
                    "threat": _text(item.get("threat_type")),
                    "malware": _text(item.get("malware_printable")),
                    "confidence": _int(item.get("confidence_level")),
                    "first_seen": _abusech_date(item.get("first_seen")),
                    "last_seen": _abusech_date(item.get("last_seen")),
                    "tags": _texts(item.get("tags"))[:20],
                    "url": f"https://threatfox.abuse.ch/ioc/{ioc_id}/"
                    if isinstance(ioc_id, (int, str)) and str(ioc_id).isdigit()
                    else None,
                }
            )
        if not iocs:
            yield Result(Outcome.NOT_FOUND, message="ThreatFox has no indicator that matches.")
            return
        finding = NewFinding(
            subject=ref(entity),
            kind="threatfox_iocs",
            data={"iocs": iocs, "count": len(iocs), "total": len(raw)},
            evidence_url=(
                "https://threatfox.abuse.ch/browse.php?search=ioc%3A"
                + quote(entity.normalized, safe="")
            ),
            fetched_at=ctx.clock.now(),
            confidence=Confidence.LIKELY,
            confidence_reason=(
                "ThreatFox users shared it as an indicator of compromise, each with their "
                "own confidence level."
            ),
        )
        yield Result(Outcome.FOUND, (finding,))


# --- Google Safe Browsing ----------------------------------------------------------------


class SafeBrowsingConnector(Connector):
    """Google Safe Browsing Lookup API v4: whether Google lists the site as unsafe."""

    HOST = "safebrowsing.googleapis.com"
    KEY_ENV = "SAFE_BROWSING_API_KEY"
    THREATS = (
        "MALWARE",
        "SOCIAL_ENGINEERING",
        "UNWANTED_SOFTWARE",
        "POTENTIALLY_HARMFUL_APPLICATION",
    )
    meta = _meta(
        "safebrowsing",
        HOST,
        KEY_ENV,
        accepts=NAMES,
        rate=Rate(1, per_seconds=1),
        terms_url="https://developers.google.com/safe-browsing/v4/usage-limits",
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        key = _key(ctx, self.KEY_ENV, "safebrowsing")
        name = entity.normalized
        urls = [f"http://{name}/", f"https://{name}/"]
        # The API takes the key only in the query string. The gateway redacts it from
        # the audit log and from every log record.
        response = await ctx.require_http().post(
            f"https://{self.HOST}/v4/threatMatches:find?key={quote(key, safe='')}",
            json_body={
                "client": {"clientId": "nos-eye", "clientVersion": "1"},
                "threatInfo": {
                    "threatTypes": list(self.THREATS),
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url} for url in urls],
                },
            },
            headers={"accept": "application/json"},
        )
        if response.status == 400 and "API_KEY_INVALID" in response.text():
            raise _rejected("Google Safe Browsing", self.KEY_ENV, self.HOST, 400)
        check_status(response)
        body = _json_object(response, "Google Safe Browsing", self.HOST)
        matches = body.get("matches", [])
        if not isinstance(matches, list):
            raise _malformed("Google Safe Browsing", self.HOST)
        threats: list[JsonValue] = []
        for match in matches:
            if not isinstance(match, dict):
                raise _malformed("Google Safe Browsing", self.HOST)
            threats.append(
                {
                    "threat": _text(match.get("threatType")),
                    "platform": _text(match.get("platformType")),
                    "url": _text(_dict(match.get("threat")).get("url")),
                }
            )
        if not threats:
            yield Result(
                Outcome.NOT_FOUND,
                message="Google Safe Browsing does not list the site's home page.",
            )
            return
        finding = NewFinding(
            subject=ref(entity),
            kind="safe_browsing",
            data={
                "threats": threats,
                "checked": list[JsonValue](urls),
                "advisory": "https://developers.google.com/safe-browsing/v4/advisory",
            },
            evidence_url=(
                "https://transparencyreport.google.com/safe-browsing/search?url="
                + quote(name, safe="")
            ),
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=(
                "Advisory provided by Google: Google Safe Browsing lists the site's home "
                "page as unsafe. The list changes often; check the date."
            ),
        )
        yield Result(Outcome.FOUND, (finding,))


THREAT_INTEL_CONNECTORS: tuple[type[Connector], ...] = (
    VirusTotalConnector,
    OtxConnector,
    AbuseIpDbConnector,
    GreyNoiseConnector,
    UrlhausConnector,
    ThreatFoxConnector,
    SafeBrowsingConnector,
)
