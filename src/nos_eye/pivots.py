"""Links that open an entity in public OSINT indexes.

nos-eye never opens these links itself. They are for the user to open in
their own browser, in the same way as the dork search links. Opening one
sends the value to that site, so the CLI and the web UI say so.

Every value is normalized first, so a link can only carry a valid domain,
IP address, AS number, fingerprint, email address, username, or URL, and
each value is percent-encoded for the part of the URL it goes into.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import quote, quote_plus

from nos_eye.models import EntityType
from nos_eye.normalize import normalize


@dataclass(frozen=True, slots=True)
class Pivot:
    name: str
    category: str
    url: str


def _path(value: str) -> str:
    return quote(value, safe="")


def _param(value: str) -> str:
    return quote_plus(value, safe="")


def _domain(value: str) -> list[Pivot]:
    path, param = _path(value), _param(value)
    return [
        Pivot("crt.sh", "certificates", f"https://crt.sh/?q={param}"),
        # Censys retired search.censys.io in September 2026; the Platform takes a free-text query.
        Pivot("Censys", "hosts", f"https://platform.censys.io/search?q={param}"),
        Pivot("SecurityTrails", "dns", f"https://securitytrails.com/domain/{path}/dns"),
        Pivot("Hurricane Electric BGP", "dns", f"https://bgp.he.net/dns/{path}"),
        Pivot("MXToolbox", "dns", f"https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{param}"),
        Pivot("ViewDNS IP history", "dns", f"https://viewdns.info/iphistory/?domain={param}"),
        Pivot("ICANN Lookup", "registration", f"https://lookup.icann.org/en/lookup?name={param}"),
        Pivot("Shodan", "hosts", f"https://www.shodan.io/search?query=hostname%3A{param}"),
        Pivot("BuiltWith", "technology", f"https://builtwith.com/{path}"),
        Pivot("VirusTotal", "reputation", f"https://www.virustotal.com/gui/domain/{path}"),
        Pivot("urlscan.io", "reputation", f"https://urlscan.io/search/#domain%3A{param}"),
        Pivot(
            "AlienVault OTX", "reputation", f"https://otx.alienvault.com/indicator/domain/{path}"
        ),
        Pivot(
            "Google Safe Browsing",
            "reputation",
            f"https://transparencyreport.google.com/safe-browsing/search?url={param}",
        ),
        Pivot("Wayback Machine", "archives", f"https://web.archive.org/web/*/{path}/*"),
        Pivot("archive.today", "archives", f"https://archive.ph/{path}"),
    ]


def _ip(value: str) -> list[Pivot]:
    path = _path(value)
    return [
        Pivot("Shodan", "hosts", f"https://www.shodan.io/host/{path}"),
        Pivot("Censys", "hosts", f"https://platform.censys.io/search?q={_param(value)}"),
        Pivot("Hurricane Electric BGP", "routing", f"https://bgp.he.net/ip/{path}"),
        Pivot("RIPEstat", "routing", f"https://stat.ripe.net/{path}"),
        Pivot("ipinfo.io", "routing", f"https://ipinfo.io/{path}"),
        Pivot("VirusTotal", "reputation", f"https://www.virustotal.com/gui/ip-address/{path}"),
        Pivot("AbuseIPDB", "reputation", f"https://www.abuseipdb.com/check/{path}"),
        Pivot("GreyNoise", "reputation", f"https://viz.greynoise.io/ip/{path}"),
        Pivot("AlienVault OTX", "reputation", f"https://otx.alienvault.com/indicator/ip/{path}"),
        Pivot("urlscan.io", "reputation", f"https://urlscan.io/search/#ip%3A%22{path}%22"),
    ]


def _asn(value: str) -> list[Pivot]:
    number = value.removeprefix("AS")
    return [
        Pivot("Hurricane Electric BGP", "routing", f"https://bgp.he.net/AS{number}"),
        Pivot("RIPEstat", "routing", f"https://stat.ripe.net/AS{number}"),
        Pivot("PeeringDB", "routing", f"https://www.peeringdb.com/asn/{number}"),
        Pivot("ipinfo.io", "routing", f"https://ipinfo.io/AS{number}"),
        Pivot("Cloudflare Radar", "routing", f"https://radar.cloudflare.com/as{number}"),
    ]


def _certificate(value: str) -> list[Pivot]:
    return [
        Pivot("crt.sh", "certificates", f"https://crt.sh/?sha256={value}"),
        # A SHA-256 in the Platform search opens that certificate.
        Pivot("Censys", "certificates", f"https://platform.censys.io/search?q={value}"),
    ]


def _email(value: str) -> list[Pivot]:
    domain = value.rsplit("@", 1)[1]
    return [
        Pivot("keys.openpgp.org", "keys", f"https://keys.openpgp.org/search?q={_param(value)}"),
        Pivot("MXToolbox", "dns", f"https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{domain}"),
    ]


def _username(value: str) -> list[Pivot]:
    path, param = _path(value), _param(value)
    return [
        Pivot("GitHub", "profiles", f"https://github.com/{path}"),
        Pivot("GitLab", "profiles", f"https://gitlab.com/{path}"),
        Pivot("Keybase", "profiles", f"https://keybase.io/{path}"),
        Pivot("Hacker News", "profiles", f"https://news.ycombinator.com/user?id={param}"),
        Pivot("Reddit", "profiles", f"https://www.reddit.com/user/{path}"),
        Pivot("GitHub user search", "search", f"https://github.com/search?q={param}&type=users"),
    ]


def _organization(value: str) -> list[Pivot]:
    param = _param(value)
    return [
        Pivot("OpenCorporates", "registration", f"https://opencorporates.com/companies?q={param}"),
        Pivot(
            "SEC EDGAR",
            "registration",
            f"https://www.sec.gov/cgi-bin/browse-edgar?company={param}&action=getcompany",
        ),
        Pivot("Wikipedia", "search", f"https://en.wikipedia.org/w/index.php?search={param}"),
        Pivot("GitHub", "search", f"https://github.com/search?q={param}&type=users"),
    ]


def _url(value: str) -> list[Pivot]:
    value = quote(value, safe=":/?&=%@+,;~!$'()*")
    return [
        Pivot("Wayback Machine", "archives", f"https://web.archive.org/web/*/{value}"),
        Pivot("archive.today", "archives", f"https://archive.ph/newest/{value}"),
    ]


_BUILDERS: dict[EntityType, Callable[[str], list[Pivot]]] = {
    EntityType.DOMAIN: _domain,
    EntityType.HOST: _domain,
    EntityType.IP: _ip,
    EntityType.ASN: _asn,
    EntityType.CERTIFICATE: _certificate,
    EntityType.EMAIL: _email,
    EntityType.USERNAME: _username,
    EntityType.ORGANIZATION: _organization,
    EntityType.URL: _url,
    EntityType.ACCOUNT: _url,
}

# The types a person can ask pivots for by hand. Accounts are URLs, so they share them.
PIVOT_KINDS: dict[str, EntityType] = {
    kind.value: kind for kind in _BUILDERS if kind is not EntityType.ACCOUNT
}

SHARING_NOTE = (
    "nos-eye does not open these links. Opening one sends the value to that site, "
    "and some sites keep or publish what is looked up."
)


def pivot_links(entity_type: EntityType, value: str) -> list[Pivot]:
    """Links for the value; NormalizationError if the value is not valid for its type."""
    normalized = normalize(entity_type, value)
    builder = _BUILDERS.get(entity_type)
    return [] if builder is None else builder(normalized)
