"""Public profile data: the fields kept, how they are cleaned, and the findings they make.

A profile is what an account shows about itself: an id, a display name, a short
biography, a creation date, an avatar, a website, follower counts, and the
other accounts it links to. Only these fields are kept. Phone numbers, street
addresses, and anything that is not on the public profile are never stored.

Links are graded. A link the platform has proven (a Keybase proof, a Mastodon
link with a verification date, a Bluesky handle on a domain) is `verified`: the
same person controls both accounts. Any other link is a lead: the owner says so,
nobody checked it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from html import unescape
from urllib.parse import urlsplit

from pydantic import JsonValue

from nos_eye.connectors.base import EntityRef, Link, NewFinding
from nos_eye.models import Confidence, EntityType

# Field name to the type kept. Anything else a source returns is dropped.
TEXT_FIELDS = ("uid", "username", "fullname", "bio", "image", "website", "location", "email")
COUNT_FIELDS = ("followers", "following", "posts")
FLAG_FIELDS = ("verified",)
DATE_FIELDS = ("created_at",)
FIELDS = (*TEXT_FIELDS, *COUNT_FIELDS, *FLAG_FIELDS, *DATE_FIELDS)
MAX_TEXT = 500
MAX_LINKS = 25
_TAGS = re.compile(r"<[^>]+>")
_SPACE = re.compile(r"\s+")
_EMAIL = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
# Phone-number-like text is removed from free text before it is stored.
_PHONE = re.compile(r"(?<![\w/])\+?\d[\d\s().-]{7,}\d(?![\w/])")


@dataclass(frozen=True)
class LinkedAccount:
    """Another account or website a profile points to."""

    url: str
    verified: bool
    how: str


@dataclass(frozen=True)
class Profile:
    """One public profile as a source returned it."""

    site: str
    url: str
    fields: Mapping[str, JsonValue]
    links: tuple[LinkedAccount, ...] = ()
    # Usernames on other services that the platform has proven belong to the owner.
    proven_usernames: tuple[str, ...] = ()
    # Domains the platform has proven the owner controls (a Bluesky domain handle).
    proven_domains: tuple[str, ...] = ()


def plain_text(value: object) -> str | None:
    """Free text without HTML tags, spare spaces, or phone numbers, cut to MAX_TEXT."""
    if not isinstance(value, str):
        return None
    text = _SPACE.sub(" ", unescape(_TAGS.sub(" ", value))).strip()
    text = _PHONE.sub("[number removed]", text)
    if not text:
        return None
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 1] + "\u2026"


def web_url(value: object) -> str | None:
    """An http or https URL with a host, or None."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 2048 or any(c.isspace() for c in text):
        return None
    if "://" not in text and re.match(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(/|$)", text):
        text = "https://" + text
    try:
        parts = urlsplit(text)
        host = parts.hostname
    except ValueError:
        # Free text such as "https://[my-site]" is not a URL.
        return None
    if parts.scheme not in ("http", "https") or not host:
        return None
    return text


def iso_date(value: object, *, unit: str = "s") -> str | None:
    """An ISO 8601 UTC timestamp from a date string or a Unix time in seconds or ms."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        seconds = value / 1000 if unit == "ms" else value
        if not 0 < seconds < 32503680000:
            return None
        return datetime.fromtimestamp(seconds, UTC).isoformat()
    if isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC).isoformat()
    return None


def clean_fields(raw: Mapping[str, object]) -> dict[str, JsonValue]:
    """Keep only the known profile fields, each with the right type."""
    result: dict[str, JsonValue] = {}
    for key, value in raw.items():
        if key in ("bio", "fullname", "location"):
            text = plain_text(value)
            if text is not None:
                result[key] = text
        elif key in ("image", "website"):
            url = web_url(value)
            if url is not None:
                result[key] = url
        elif key == "email":
            if isinstance(value, str) and _EMAIL.match(value.strip()):
                result[key] = value.strip()
        elif key in ("uid", "username"):
            if isinstance(value, int) and not isinstance(value, bool):
                result[key] = str(value)
            elif isinstance(value, str) and value.strip() and len(value) <= 256:
                result[key] = value.strip()
        elif key in COUNT_FIELDS:
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                result[key] = value
        elif key in FLAG_FIELDS:
            if isinstance(value, bool):
                result[key] = value
        elif key in DATE_FIELDS and isinstance(value, str):
            when = iso_date(value)
            if when is not None:
                result[key] = when
    return result


def dedupe_links(links: Iterable[LinkedAccount], *, own_url: str) -> tuple[LinkedAccount, ...]:
    """One entry per URL, verified first, without the profile's own URL."""
    best: dict[str, LinkedAccount] = {}
    own = own_url.rstrip("/").lower()
    for link in links:
        key = link.url.rstrip("/").lower()
        if key == own:
            continue
        current = best.get(key)
        if current is None or (link.verified and not current.verified):
            best[key] = link
    ordered = sorted(best.values(), key=lambda link: (not link.verified, link.url))
    return tuple(ordered[:MAX_LINKS])


def profile_findings(
    profile: Profile,
    *,
    subject: EntityRef,
    fetched_at: datetime,
    reason: str,
    confidence: Confidence = Confidence.CONFIRMED,
) -> tuple[NewFinding, ...]:
    """The `profile` finding and one `linked_account` finding per link."""
    account = EntityRef.maybe(EntityType.ACCOUNT, profile.url)
    links = dedupe_links(profile.links, own_url=profile.url)
    data: dict[str, JsonValue] = {"site": profile.site, "url": profile.url}
    data.update(profile.fields)
    if links:
        data["links"] = list[JsonValue](link.url for link in links)
    profile_links: list[Link] = []
    if account is not None:
        profile_links.append(Link("has_account", account))
    email = profile.fields.get("email")
    email_ref = EntityRef.maybe(EntityType.EMAIL, email)
    if email_ref is not None:
        profile_links.append(Link("lists_email", email_ref))
    findings = [
        NewFinding(
            subject=subject,
            kind="profile",
            data=data,
            evidence_url=profile.url,
            fetched_at=fetched_at,
            confidence=confidence,
            confidence_reason=reason,
            links=tuple(profile_links),
        )
    ]
    owner = account or subject
    for link in links:
        target = EntityRef.maybe(EntityType.ACCOUNT, link.url)
        if target is None:
            continue
        findings.append(
            NewFinding(
                subject=owner,
                kind="linked_account",
                data={
                    "site": profile.site,
                    "from_url": profile.url,
                    "url": link.url,
                    "verified": link.verified,
                    "how": link.how,
                },
                evidence_url=profile.url,
                fetched_at=fetched_at,
                confidence=Confidence.CONFIRMED if link.verified else Confidence.WEAK,
                confidence_reason=(
                    f"{link.how} The same person controls both accounts."
                    if link.verified
                    else f"{link.how} The owner says so; nobody checked it, so it is a lead."
                ),
                links=(Link("verified_link" if link.verified else "claims_link", target),),
            )
        )
    proven = _proven_refs(profile)
    if proven:
        findings.append(
            NewFinding(
                subject=owner,
                kind="proven_identity",
                data={
                    "site": profile.site,
                    "from_url": profile.url,
                    "usernames": list[JsonValue](sorted(profile.proven_usernames)),
                    "domains": list[JsonValue](sorted(profile.proven_domains)),
                },
                evidence_url=profile.url,
                fetched_at=fetched_at,
                confidence=Confidence.CONFIRMED,
                confidence_reason=(
                    f"{profile.site} has proven that the owner of this account controls these "
                    "names. A deep scan checks the usernames on the profile sources."
                ),
                links=proven,
            )
        )
    return tuple(findings)


def _proven_refs(profile: Profile) -> tuple[Link, ...]:
    links: list[Link] = []
    for name in sorted(set(profile.proven_usernames)):
        target = EntityRef.maybe(EntityType.USERNAME, name)
        if target is not None:
            links.append(Link("proven_username", target))
    for domain in sorted(set(profile.proven_domains)):
        target = EntityRef.maybe(EntityType.DOMAIN, domain)
        if target is not None:
            links.append(Link("proven_domain", target))
    return tuple(links)


# Hosts whose profile URLs carry the username as the first path segment, or after a prefix.
_SERVICES: dict[str, tuple[str, ...]] = {
    "github.com": ("",),
    "gitlab.com": ("",),
    "twitter.com": ("",),
    "x.com": ("",),
    "instagram.com": ("",),
    "www.instagram.com": ("",),
    "keybase.io": ("",),
    "reddit.com": ("user/", "u/"),
    "www.reddit.com": ("user/", "u/"),
    "linkedin.com": ("in/",),
    "www.linkedin.com": ("in/",),
    "youtube.com": ("@",),
    "www.youtube.com": ("@",),
    "t.me": ("",),
    "facebook.com": ("",),
    "www.facebook.com": ("",),
    "medium.com": ("@",),
    "dev.to": ("",),
    "hub.docker.com": ("u/",),
    "lichess.org": ("@/",),
    "www.chess.com": ("member/",),
    "huggingface.co": ("",),
    "news.ycombinator.com": (),
    "bsky.app": ("profile/",),
}
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
# First path segments that are pages of the service, not accounts.
_RESERVED = frozenset(
    {
        "about", "login", "signup", "settings", "home", "search", "explore",
        "orgs", "organizations", "sponsors", "features", "topics", "marketplace",
        "apps", "pricing", "groups", "users", "help", "intent", "i", "share",
        "hashtag", "joinchat", "addstickers", "s", "p", "reel", "reels", "stories",
        "tv", "profile.php", "pages", "events", "watch", "people", "sharer.php",
        "t", "tags", "team", "datasets", "spaces", "models", "docs", "blog",
        "join", "privacy", "terms", "contact",
    }
)  # fmt: skip


def username_in_url(url: str) -> str | None:
    """The username in a profile URL on a known service, or None."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    prefixes = _SERVICES.get(host)
    path = parts.path.lstrip("/")
    if not prefixes:
        # Mastodon-style https://host/@name
        if path.startswith("@") and "/" not in path[1:].strip("/"):
            name = path[1:].strip("/")
            return name if _NAME.match(name) else None
        return None
    for prefix in prefixes:
        if path.lower().startswith(prefix.lower()):
            segments = path[len(prefix) :].strip("/").split("/")
            rest = segments[0]
            if not prefix and len(segments) > 1:
                # With no prefix to mark a profile, a deeper path is a page of the
                # service or of the account (a repository, a post), not proof of a name.
                continue
            if _NAME.match(rest) and rest.lower() not in _RESERVED:
                return rest
    return None
