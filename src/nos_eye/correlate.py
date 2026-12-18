"""Correlation rules: relations nos-eye infers from what it stored.

Each rule is a plain function over a :class:`CaseData` snapshot. Rules never
touch the network or the database, so they can be tested with invented data.
A rule returns the relations it found and, separately, the candidates it
rejected with the reason, so a report can show why two hosts were *not*
linked.

Shared infrastructure is not evidence. Hosts behind the same CDN or on the same
shared-hosting address, and domains served by the same large DNS provider, are
usually unrelated, so those candidates are excluded rather than reported.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from nos_eye.models import (
    Confidence,
    Entity,
    EntityType,
    Finding,
    Outcome,
    Relation,
    SourceCall,
)

# --- What counts as shared infrastructure -------------------------------------------------

# Cloudflare publishes its address ranges at https://www.cloudflare.com/ips/ (checked
# 2026-12-18). Other CDNs are recognized by the network holder name from RDAP or by
# Shodan InternetDB's "cdn" tag, because their range lists are long and change often.
CDN_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)

# Holders of networks whose addresses are shared by many unrelated customers: CDNs,
# edge platforms, and large clouds whose front ends serve many sites from one address.
SHARED_NETWORK_HOLDERS = (
    "akamai",
    "alibaba",
    "amazon",
    "automattic",
    "bunny",
    "cdn77",
    "cloudflare",
    "datacamp",
    "edgecast",
    "edgio",
    "fastly",
    "github",
    "godaddy",
    "google",
    "heroku",
    "imperva",
    "incapsula",
    "limelight",
    "microsoft",
    "netlify",
    "oracle",
    "shopify",
    "squarespace",
    "stackpath",
    "sucuri",
    "vercel",
    "wix.com",
    "wp engine",
    "wpengine",
)

# An address that InternetDB knows by this many host names is treated as shared hosting.
SHARED_HOSTING_NAMES = 10

# DNS providers that host the zones of very many unrelated customers. Two domains with a
# name server here have the same provider, not the same owner. An entry with a dot is a
# domain and matches whole labels; one without is part of a label, as in awsdns-01.com.
SHARED_DNS_PROVIDERS = (
    "akam.net",
    "alidns.com",
    "awsdns",
    "azure-dns",
    "bluehost.com",
    "cloudflare.com",
    "cloudns.net",
    "digitalocean.com",
    "dnsimple.com",
    "dnsmadeeasy.com",
    "domaincontrol.com",
    "dnspod.net",
    "dreamhost.com",
    "dynect.net",
    "gandi.net",
    "godaddy.com",
    "googledomains.com",
    "he.net",
    "hetzner.com",
    "hichina.com",
    "hostgator.com",
    "hostinger.com",
    "linode.com",
    "name.com",
    "namecheaphosting.com",
    "nsone.net",
    "ovh.net",
    "porkbun.com",
    "registrar-servers.com",
    "squarespacedns.com",
    "ui-dns",
    "ultradns",
    "vercel-dns.com",
    "wixdns.net",
    "wordpress.com",
    "worldnic.com",
)

# Certificates of these domains are shared by many customers of one provider.
SHARED_CERTIFICATE_DOMAINS = ("cloudflaressl.com", "fastly.net", "azureedge.net", "herokuapp.com")
MAX_CERTIFICATE_NAMES = 100

# Second-level labels under which a registered domain has three labels, such as
# example.co.uk. An approximation: nos-eye does not ship the Public Suffix List.
_SECOND_LEVELS = frozenset({"ac", "co", "com", "edu", "gov", "net", "org", "ltd", "plc"})


# --- Input and output ----------------------------------------------------------------------


@dataclass(frozen=True)
class CaseData:
    """Everything stored for a case, as the rules see it."""

    entities: Sequence[Entity]
    findings: Sequence[Finding]
    relations: Sequence[Relation]
    now: datetime
    # Source calls, so a rule can tell "looked up and absent" from "never looked up".
    calls: Sequence[SourceCall] = ()

    def by_id(self) -> dict[int, Entity]:
        return {entity.id: entity for entity in self.entities}

    def findings_by_id(self) -> dict[int, Finding]:
        return {finding.id: finding for finding in self.findings}


@dataclass(frozen=True)
class Correlation:
    """A relation a rule inferred, with the findings that support it."""

    rule: str
    members: tuple[str, ...]
    via: str
    confidence: Confidence
    reason: str
    evidence: tuple[int, ...]


@dataclass(frozen=True)
class Exclusion:
    """A candidate a rule rejected, and why."""

    rule: str
    value: str
    members: tuple[str, ...]
    reason: str


@dataclass
class RuleOutput:
    correlations: list[Correlation] = field(default_factory=list)
    excluded: list[Exclusion] = field(default_factory=list)

    def extend(self, other: RuleOutput) -> None:
        self.correlations.extend(other.correlations)
        self.excluded.extend(other.excluded)


def label(entity: Entity) -> str:
    return f"{entity.type.value}:{entity.normalized}"


# --- Helpers ---------------------------------------------------------------------------------


def registered_domain(name: str, known: Iterable[str] = ()) -> str:
    """The domain a host name belongs to.

    A case domain that contains the name wins, so ``www.shop.example.com`` belongs to
    ``shop.example.com`` when that is a case entity. Otherwise the last two labels
    are used, or three under a common second level such as ``co.uk``.
    """
    name = name.lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    best = ""
    for domain in known:
        if (name == domain or name.endswith("." + domain)) and len(domain) > len(best):
            best = domain
    if best:
        return best
    labels = name.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVELS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _holder_names(ip: Entity, data: CaseData, by_id: Mapping[int, Entity]) -> list[str]:
    return [
        by_id[relation.dst_id].value
        for relation in data.relations
        if relation.src_id == ip.id and relation.type == "allocated_to" and relation.dst_id in by_id
    ]


def _holder_checked(ip: Entity, data: CaseData) -> bool:
    """Whether RDAP or InternetDB said anything about who uses this address."""
    return any(
        relation.src_id == ip.id and relation.type == "allocated_to" for relation in data.relations
    ) or any(
        finding.entity_id == ip.id and finding.kind == "internetdb" for finding in data.findings
    )


def ip_exclusion(ip: Entity, data: CaseData, by_id: Mapping[int, Entity]) -> str | None:
    """Why an address is not evidence of a relation, or None when it is."""
    try:
        address = ipaddress.ip_address(ip.normalized)
    except ValueError:
        return "Not an IP address."
    if not address.is_global:
        return "Private or reserved address; unrelated networks use the same one."
    if any(address in network for network in CDN_NETWORKS if network.version == address.version):
        return "Cloudflare address; many unrelated sites share it."
    for holder in _holder_names(ip, data, by_id):
        lowered = holder.lower()
        for name in SHARED_NETWORK_HOLDERS:
            if name in lowered:
                return f"Network held by {holder}, a CDN or cloud whose addresses are shared."
    for finding in data.findings:
        if finding.entity_id != ip.id or finding.kind != "internetdb":
            continue
        tags = finding.data.get("tags")
        if isinstance(tags, list) and "cdn" in tags:
            return "Shodan InternetDB tags this address as a CDN."
        names = finding.data.get("hostnames")
        if isinstance(names, list) and len(names) >= SHARED_HOSTING_NAMES:
            return (
                f"Shodan InternetDB knows {len(names)} host names on this address; "
                "it looks like shared hosting."
            )
    return None


def _ns_provider(server: str) -> str | None:
    server = server.lower().rstrip(".")
    for provider in SHARED_DNS_PROVIDERS:
        if "." in provider:
            if server == provider or server.endswith("." + provider):
                return provider
        elif any(provider in part for part in server.split(".")):
            return provider
    return None


# --- Rules -------------------------------------------------------------------------------


def shared_ip(data: CaseData) -> RuleOutput:
    """Hosts and domains that resolve to the same address."""
    out = RuleOutput()
    by_id = data.by_id()
    hosts: dict[int, dict[int, list[int]]] = defaultdict(lambda: defaultdict(list))
    for relation in data.relations:
        if relation.type != "resolves_to":
            continue
        source, target = by_id.get(relation.src_id), by_id.get(relation.dst_id)
        if source is None or target is None or target.type is not EntityType.IP:
            continue
        hosts[target.id][source.id].append(relation.finding_id)
    for ip_id in sorted(hosts):
        members = hosts[ip_id]
        if len(members) < 2:
            continue
        ip = by_id[ip_id]
        names = tuple(sorted(label(by_id[member]) for member in members))
        reason = ip_exclusion(ip, data, by_id)
        if reason is not None:
            out.excluded.append(Exclusion("shared_ip", label(ip), names, reason))
            continue
        evidence = tuple(sorted({finding for ids in members.values() for finding in ids}))
        if _holder_checked(ip, data):
            confidence = Confidence.LIKELY
            reason = (
                f"{len(names)} names resolve to {ip.normalized}, which is not a known "
                "CDN or shared-hosting address. Shared addresses still happen; "
                "check before concluding common ownership."
            )
        else:
            # Without RDAP or InternetDB data the address may still be a CDN or shared host.
            confidence = Confidence.WEAK
            reason = (
                f"{len(names)} names resolve to {ip.normalized}. Who holds the address "
                "was not checked, so it may be a CDN or shared host."
            )
        out.correlations.append(
            Correlation(
                rule="shared_ip",
                members=names,
                via=label(ip),
                confidence=confidence,
                reason=reason,
                evidence=evidence,
            )
        )
    return out


def same_certificate(data: CaseData) -> RuleOutput:
    """Domains named together on one certificate.

    Only names under different registered domains are reported: names under one
    domain are already related by the domain itself.
    """
    out = RuleOutput()
    known = [entity.normalized for entity in data.entities if entity.type is EntityType.DOMAIN]
    groups: dict[tuple[str, ...], list[Finding]] = defaultdict(list)
    for finding in data.findings:
        if finding.kind != "certificate":
            continue
        names = finding.data.get("names")
        if not isinstance(names, list):
            continue
        clean = sorted(
            {
                cleaned
                for name in names
                if (cleaned := str(name).lower().strip().removeprefix("*.").strip("."))
            }
        )
        domains = tuple(sorted({registered_domain(name, known) for name in clean}))
        if len(domains) < 2:
            continue
        shared = next(
            (
                name
                for name in clean
                for suffix in SHARED_CERTIFICATE_DOMAINS
                if name == suffix or name.endswith("." + suffix)
            ),
            None,
        )
        if shared is not None or len(clean) > MAX_CERTIFICATE_NAMES:
            value = finding.evidence_url or f"finding {finding.id}"
            why = (
                f"Shared provider certificate ({shared}); its names belong to many customers."
                if shared is not None
                else f"Certificate lists {len(clean)} names; likely a shared certificate."
            )
            members = tuple(f"domain:{domain}" for domain in domains[:20])
            out.excluded.append(Exclusion("same_certificate", value, members, why))
            continue
        groups[domains].append(finding)
    for domains, findings in sorted(groups.items()):
        valid = any(finding.confidence is not Confidence.WEAK for finding in findings)
        out.correlations.append(
            Correlation(
                rule="same_certificate",
                members=tuple(f"domain:{domain}" for domain in domains),
                via=f"{len(findings)} certificate(s)",
                confidence=Confidence.LIKELY if valid else Confidence.WEAK,
                reason=(
                    "Whoever requested the certificate showed control of every name on it."
                    if valid
                    else "Named together only on expired certificates; the link may be old."
                ),
                evidence=tuple(sorted(finding.id for finding in findings)),
            )
        )
    return out


def same_name_server(data: CaseData) -> RuleOutput:
    """Domains that use the same name server."""
    out = RuleOutput()
    by_id = data.by_id()
    servers: dict[int, dict[int, list[int]]] = defaultdict(lambda: defaultdict(list))
    for relation in data.relations:
        if relation.type != "name_server":
            continue
        domain, server = by_id.get(relation.src_id), by_id.get(relation.dst_id)
        if domain is None or server is None or domain.type is not EntityType.DOMAIN:
            continue
        servers[server.id][domain.id].append(relation.finding_id)
    for server_id in sorted(servers):
        members = servers[server_id]
        if len(members) < 2:
            continue
        server = by_id[server_id]
        names = tuple(sorted(label(by_id[member]) for member in members))
        provider = _ns_provider(server.normalized)
        if provider is not None:
            out.excluded.append(
                Exclusion(
                    "same_name_server",
                    label(server),
                    names,
                    f"{provider} hosts DNS for very many unrelated customers.",
                )
            )
            continue
        domains = {by_id[member].normalized for member in members}
        own = registered_domain(server.normalized) in domains
        evidence = tuple(sorted({finding for ids in members.values() for finding in ids}))
        out.correlations.append(
            Correlation(
                rule="same_name_server",
                members=names,
                via=label(server),
                confidence=Confidence.LIKELY if own else Confidence.WEAK,
                reason=(
                    "The name server belongs to one of these domains, so they share DNS "
                    "administration."
                    if own
                    else "Same name server; a DNS host can serve many unrelated customers."
                ),
                evidence=evidence,
            )
        )
    return out


def _is_old(finding: Finding, now: datetime) -> bool:
    if finding.kind == "archived_url":
        return True
    if finding.kind == "certificate":
        raw = finding.data.get("not_after")
        if not isinstance(raw, str):
            return finding.confidence is Confidence.WEAK
        try:
            not_after = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return finding.confidence is Confidence.WEAK
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=UTC)
        return not_after <= now
    return False


def only_in_old_records(data: CaseData) -> RuleOutput:
    """Hosts seen only in archived pages or expired certificates."""
    out = RuleOutput()
    by_id = data.by_id()
    findings = data.findings_by_id()
    evidence: dict[int, list[Finding]] = defaultdict(list)
    for relation in data.relations:
        finding = findings.get(relation.finding_id)
        if finding is not None:
            evidence[relation.dst_id].append(finding)
    for finding in data.findings:
        evidence[finding.entity_id].append(finding)
    dns_outcomes: dict[str, set[Outcome]] = defaultdict(set)
    for call in data.calls:
        if call.source == "dns":
            dns_outcomes[call.host].add(call.outcome)
    for entity_id in sorted(evidence):
        entity = by_id.get(entity_id)
        if entity is None or entity.type not in (EntityType.HOST, EntityType.DOMAIN):
            continue
        support = evidence[entity_id]
        if not support or not all(_is_old(finding, data.now) for finding in support):
            continue
        kinds = sorted({finding.kind for finding in support})
        outcomes = dns_outcomes.get(entity.normalized, set())
        if outcomes == {Outcome.NOT_FOUND}:
            reason = (
                "Seen only in archived pages or expired certificates, and its DNS lookup "
                "found no record; it may no longer exist."
            )
        elif not outcomes:
            reason = (
                "Seen only in archived pages or expired certificates. Its DNS was not "
                "looked up (out of scope or beyond the depth limit), so it may still exist."
            )
        else:
            reason = (
                "Seen only in archived pages or expired certificates. Its DNS lookup did "
                "not complete, so whether it still exists is unknown."
            )
        out.correlations.append(
            Correlation(
                rule="only_in_old_records",
                members=(label(entity),),
                via=", ".join(kinds),
                confidence=Confidence.WEAK,
                reason=reason,
                evidence=tuple(sorted({finding.id for finding in support})),
            )
        )
    return out


RULES: tuple[tuple[str, str, Callable[[CaseData], RuleOutput]], ...] = (
    ("shared_ip", "Hosts that resolve to the same IP address.", shared_ip),
    ("same_certificate", "Domains named on the same certificate.", same_certificate),
    ("same_name_server", "Domains that use the same name server.", same_name_server),
    (
        "only_in_old_records",
        "Hosts seen only in archived pages or expired certificates.",
        only_in_old_records,
    ),
)


def correlate(data: CaseData) -> RuleOutput:
    """Run every rule."""
    out = RuleOutput()
    for _, _, rule in RULES:
        out.extend(rule(data))
    return out
