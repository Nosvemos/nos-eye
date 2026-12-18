"""The decision rule and the connector that checks one site (PLAN.md section 9).

1. A username the site cannot have is never sent: the result is `skipped`.
2. 403, 429, and bot-protection pages are `blocked`.
3. Only the found signal matches: `found`. Only the missing signal: `not_found`.
4. Both or neither: `unknown`.

The same username on two sites does not mean the same person. A found result
says only that an account with this name exists on the site.
"""

from __future__ import annotations

import secrets
import string
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from datetime import date

from nos_eye.connectors.base import (
    ConnectorMeta,
    Context,
    EntityRef,
    Link,
    NewFinding,
    Result,
    ref,
    username_of,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.gateway import Response, SourceHttp
from nos_eye.net.limiter import Rate
from nos_eye.profile.extract import extract
from nos_eye.profile.model import Profile, profile_findings
from nos_eye.username.schema import Site

SOURCE_PREFIX = "site:"
TERMS_CHECKED_ON = date(2026, 12, 18)
TIMEOUT = 15.0
MAX_BYTES = 2 * 1024 * 1024
BLOCKED_STATUSES = frozenset({403, 429})

# Text that only bot-protection and challenge pages contain. Script paths that
# Cloudflare and AWS WAF also add to ordinary pages (/cdn-cgi/challenge-platform/,
# token.awswaf.com) are left out, because they would mark real profiles as blocked.
BOT_PAGE_MARKERS = (
    "<title>Just a moment...</title>",
    "cf-browser-verification",
    "Attention Required! | Cloudflare",
    "_Incapsula_Resource",
    "Incapsula incident ID",
    "captcha-delivery.com",
    "px-captcha",
    "DDoS-Guard",
    "ddos-guard.net/",
    # The AWS WAF challenge and CAPTCHA interstitial; normal pages do not set it.
    "window.gokuProps",
)


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    reason: str
    # The response the decision was made on, kept so a found page can be read.
    response: Response | None = None


def decide(site: Site, response: Response) -> Decision:
    """The outcome of one probe response, by the rule in the module docstring."""
    status = response.status
    if status in BLOCKED_STATUSES:
        return Decision(Outcome.BLOCKED, f"{site.name} refused the request ({status}).")
    if response.headers.get("cf-mitigated", "").lower() == "challenge":
        return Decision(Outcome.BLOCKED, f"{site.name} answered with a bot challenge.")
    body = response.text()
    if any(marker in body for marker in (*BOT_PAGE_MARKERS, *site.blocked_body_any)):
        return Decision(Outcome.BLOCKED, f"{site.name} answered with a bot-protection page.")
    found = site.found.matches(status, body)
    missing = site.missing.matches(status, body)
    if found and not missing:
        return Decision(Outcome.FOUND, f"{site.name} answered with its found signal.", response)
    if missing and not found:
        return Decision(Outcome.NOT_FOUND, f"{site.name} answered with its missing signal.")
    which = "both signals" if found else "neither signal"
    return Decision(
        Outcome.UNKNOWN, f"{site.name} answered with {which} (status {status}); cannot tell."
    )


async def probe(site: Site, username: str, http: SourceHttp) -> Decision:
    """Send the site's probe for one username. Gateway errors are raised, not hidden."""
    if not site.accepts(username):
        return Decision(Outcome.SKIPPED, f"{site.name} does not allow this username.")
    response = await http.get(
        site.url_for(site.probe_url, username),
        extra_hosts=site.hosts_for(username),
        follow_redirects=site.follow_redirects,
    )
    return decide(site, response)


def _random_name(shape: str, length: int) -> str:
    letters, digits = string.ascii_lowercase, string.digits
    if shape == "digits":
        return secrets.choice("123456789") + "".join(
            secrets.choice(digits) for _ in range(length - 1)
        )
    if shape == "letters":
        return "".join(secrets.choice(letters) for _ in range(length))
    if shape == "underscore":
        half = length // 2
        left = "".join(secrets.choice(letters) for _ in range(half))
        right = "".join(secrets.choice(letters) for _ in range(length - half - 1))
        return f"{left}_{right}"
    return secrets.choice(letters) + "".join(
        secrets.choice(letters + digits) for _ in range(length - 1)
    )


_SHAPES = ("mixed", "letters", "digits", "underscore")


def random_username(site: Site | None = None, *, length: int = 14) -> str:
    """A name nobody uses that fits the site's rule.

    Lowercase letters and digits starting with a letter come first. Sites with
    narrower rules get letters only, digits only, or two parts joined by an
    underscore, and shorter names, so a site with a strict rule can be checked.
    """
    lengths = (length, *(n for n in (12, 10, 8) if n < length))
    for size in lengths:
        for shape in _SHAPES:
            for _ in range(25):
                name = _random_name(shape, size)
                if site is None or site.accepts(name):
                    return name
    raise ValueError("No random username fits this site's rule.")


class SiteConnector:
    """Checks one site for an account with the scanned username."""

    def __init__(self, site: Site) -> None:
        self.site = site
        self.meta = ConnectorMeta(
            name=SOURCE_PREFIX + site.id,
            accepts=frozenset({EntityType.USERNAME}),
            produces=frozenset({EntityType.ACCOUNT}),
            hosts=site.base_hosts,
            rate=Rate(1, per_seconds=1),
            api_key_env=None,
            key_required=False,
            storage="transient",
            commercial_use="forbidden",
            terms_url=None,
            terms_checked_on=TERMS_CHECKED_ON,
            timeout=TIMEOUT,
            max_bytes=MAX_BYTES,
        )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        site = self.site
        username = username_of(entity)
        decision = await probe(site, username, ctx.require_http())
        if decision.outcome is not Outcome.FOUND:
            yield Result(decision.outcome, message=decision.reason)
            return
        url = site.url_for(site.profile_url, username)
        account = EntityRef.maybe(EntityType.ACCOUNT, url)
        links = () if account is None else (Link("has_account", account),)
        verified = site.health.state == "verified"
        confidence = Confidence.LIKELY if verified else Confidence.WEAK
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=ref(entity),
                    kind="account",
                    data={
                        "site": site.id,
                        "site_name": site.name,
                        "category": site.category,
                        "url": url,
                        "site_verified": verified,
                    },
                    evidence_url=url,
                    fetched_at=ctx.clock.now(),
                    confidence=confidence,
                    confidence_reason=(
                        f"{decision.reason} The site check is "
                        f"{'verified' if verified else 'not verified'}. The same name does "
                        "not mean the same person."
                    ),
                    links=links,
                ),
            ),
        )
        if decision.response is None or account is None:
            return
        extracted = extract(decision.response.url, decision.response.text())
        if extracted is None:
            return
        yield Result(
            Outcome.FOUND,
            profile_findings(
                Profile(site=site.name, url=url, fields=extracted.fields, links=extracted.links),
                subject=ref(entity),
                fetched_at=ctx.clock.now(),
                reason=(
                    f"Read from the page {site.name} returned for this name "
                    f"({extracted.scheme} scheme). The same name does not mean the same person."
                ),
                confidence=confidence,
            ),
        )


def site_connectors(sites: Mapping[str, Site] | None = None) -> dict[str, SiteConnector]:
    """One connector per site, keyed by source name."""
    if sites is None:
        from nos_eye.username.schema import load_sites

        sites = {site.id: site for site in load_sites().verified()}
    return {SOURCE_PREFIX + site_id: SiteConnector(site) for site_id, site in sites.items()}
