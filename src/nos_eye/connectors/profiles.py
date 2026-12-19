"""Profile APIs: public profile data for a username from each site's own JSON API.

Each source asks one documented or public endpoint of one site for the exact
username and keeps the profile fields listed in `nos_eye.profile.model`. Links
the site has proven are marked verified; any other link is a lead.

The extraction follows the approach of socid-extractor and Maigret (MIT):
ask the site's JSON endpoint instead of its HTML page, keep stable ids, and
follow only proven identities. The code here is our own.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Mapping
from datetime import date

from pydantic import JsonValue

from nos_eye.connectors.base import (
    CommercialUse,
    Connector,
    ConnectorMeta,
    Context,
    Result,
    check_status,
    ref,
    username_of,
)
from nos_eye.models import Entity, EntityType, Outcome
from nos_eye.net.errors import MalformedResponseError
from nos_eye.net.gateway import Response, Storage
from nos_eye.net.limiter import Rate
from nos_eye.profile.model import (
    LinkedAccount,
    Profile,
    clean_fields,
    iso_date,
    plain_text,
    profile_findings,
    username_in_url,
    web_url,
)

CHECKED = date(2026, 12, 18)
_SIMPLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}$")
_HREF = re.compile(r"""href=["']([^"']+)["']""")


def _obj(value: object) -> dict[str, object] | None:
    return value if isinstance(value, dict) else None


def _list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


class ProfileApiConnector(Connector):
    """The shared run loop. A subclass says what to ask and how to read the answer."""

    meta: ConnectorMeta
    site: str
    username_rule: re.Pattern[str] = _SIMPLE
    missing_statuses: frozenset[int] = frozenset({404})
    reason: str = "The site's own API returned this profile."

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        raise NotImplementedError

    def headers(self) -> Mapping[str, str]:
        return {"accept": "application/json"}

    def is_missing(self, response: Response) -> bool:
        return response.status in self.missing_statuses

    def parse(self, body: object, username: str) -> Profile | None:
        """The profile, or None if the answer says the account does not exist."""
        raise NotImplementedError

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        username = username_of(entity)
        if not self.username_rule.fullmatch(username):
            yield Result(Outcome.SKIPPED, message=f"{self.site} does not allow this username.")
            return
        http = ctx.require_http()
        url, params = self.request(username)
        response = await http.get(url, params=params or None, headers=self.headers())
        if self.is_missing(response):
            yield Result(Outcome.NOT_FOUND, message=f"{self.site} has no account with this name.")
            return
        check_status(response)
        profile = self.parse(response.json(), username)
        if profile is None:
            yield Result(Outcome.NOT_FOUND, message=f"{self.site} has no account with this name.")
            return
        yield Result(
            Outcome.FOUND,
            profile_findings(
                profile,
                subject=ref(entity),
                fetched_at=ctx.clock.now(),
                reason=f"{self.reason} The same name does not mean the same person.",
            ),
        )

    def malformed(self) -> MalformedResponseError:
        host = next(iter(sorted(self.meta.hosts)))
        return MalformedResponseError(
            f"{self.site} returned JSON in an unexpected shape.", host=host
        )

    def same_name(self, found: object, username: str) -> str:
        """The account name in the answer; it must be the name that was asked for."""
        if not isinstance(found, str) or found.lower() != username.lower():
            raise self.malformed()
        return found


def _meta(
    name: str,
    host: str,
    *,
    rate: Rate,
    terms_url: str,
    storage: Storage = "transient",
    commercial: CommercialUse = "not_stated",
    checked: date = CHECKED,
) -> ConnectorMeta:
    return ConnectorMeta(
        name=name,
        accepts=frozenset({EntityType.USERNAME}),
        produces=frozenset({EntityType.ACCOUNT, EntityType.URL}),
        hosts=frozenset({host}),
        rate=rate,
        api_key_env=None,
        key_required=False,
        storage=storage,
        commercial_use=commercial,
        terms_url=terms_url,
        terms_checked_on=checked,
    )


class KeybaseConnector(ProfileApiConnector):
    """Keybase: the profile and the accounts the owner has proven with signed statements."""

    site = "Keybase"
    username_rule = re.compile(r"^[A-Za-z0-9_]{2,16}$")
    meta = _meta(
        "keybase",
        "keybase.io",
        rate=Rate(1, per_seconds=2),
        terms_url="https://keybase.io/docs/terms",
    )

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        return "https://keybase.io/_/api/1.0/user/lookup.json", {
            "usernames": username,
            "fields": "basics,profile,proofs_summary",
        }

    def is_missing(self, response: Response) -> bool:
        if response.status == 404:
            return True
        if response.status != 200:
            return False
        body = _obj(response.json())
        status = _obj(body.get("status")) if body else None
        return status is not None and status.get("name") == "NOT_FOUND"

    def parse(self, body: object, username: str) -> Profile | None:
        data = _obj(body)
        status = _obj(data.get("status")) if data else None
        if data is None or status is None or status.get("code") != 0:
            raise self.malformed()
        them = data.get("them")
        if not isinstance(them, list) or not them:
            raise self.malformed()
        user = _obj(them[0])
        if user is None:
            return None
        basics = _obj(user.get("basics")) or {}
        name = self.same_name(basics.get("username"), username)
        profile = _obj(user.get("profile")) or {}
        fields = clean_fields(
            {
                "uid": user.get("id"),
                "username": name,
                "fullname": profile.get("full_name"),
                "bio": profile.get("bio"),
                "location": profile.get("location"),
                "created_at": iso_date(basics.get("ctime")),
            }
        )
        links: list[LinkedAccount] = []
        proven: list[str] = []
        domains: list[str] = []
        summary = _obj(user.get("proofs_summary")) or {}
        for item in _list(summary.get("all")):
            proof = _obj(item)
            if proof is None or proof.get("state") != 1:
                continue
            kind = _str(proof.get("proof_type")) or "proof"
            tag = _str(proof.get("nametag"))
            url = web_url(proof.get("service_url"))
            if url is not None:
                links.append(LinkedAccount(url, True, f"Keybase holds a signed {kind} proof."))
            if tag is None:
                continue
            if kind in ("dns", "generic_web_site"):
                domains.append(tag.lower())
            elif url is not None:
                proven.append(tag)
        return Profile(
            site=self.site,
            url=f"https://keybase.io/{name}",
            fields=fields,
            links=tuple(links),
            proven_usernames=tuple(proven),
            proven_domains=tuple(domains),
        )


class BlueskyConnector(ProfileApiConnector):
    """Bluesky: the public AppView profile of `<name>.bsky.social` or a domain handle."""

    site = "Bluesky"
    username_rule = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
    missing_statuses = frozenset({404})
    meta = _meta(
        "bluesky",
        "public.api.bsky.app",
        rate=Rate(1, per_seconds=1),
        terms_url="https://docs.bsky.app/docs/support/developer-guidelines",
    )

    @staticmethod
    def handle(username: str) -> str:
        return username.lower() if "." in username else f"{username.lower()}.bsky.social"

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        return "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile", {
            "actor": self.handle(username)
        }

    def is_missing(self, response: Response) -> bool:
        if response.status == 404:
            return True
        if response.status != 400:
            return False
        body = _obj(response.json())
        message = _str(body.get("message")) if body else None
        return message is not None and "not found" in message.lower()

    def parse(self, body: object, username: str) -> Profile | None:
        data = _obj(body)
        if data is None or not isinstance(data.get("did"), str):
            raise self.malformed()
        handle = _str(data.get("handle"))
        if handle is None or handle.lower() != self.handle(username):
            raise self.malformed()
        fields = clean_fields(
            {
                "uid": data.get("did"),
                "username": handle,
                "fullname": data.get("displayName"),
                "bio": data.get("description"),
                "image": data.get("avatar"),
                "followers": data.get("followersCount"),
                "following": data.get("followsCount"),
                "posts": data.get("postsCount"),
                "created_at": data.get("createdAt"),
            }
        )
        domains = () if handle.lower().endswith(".bsky.social") else (handle.lower(),)
        links = tuple(
            LinkedAccount(f"https://{domain}", True, "Bluesky checked the domain handle.")
            for domain in domains
        )
        return Profile(
            site=self.site,
            url=f"https://bsky.app/profile/{handle}",
            fields=fields,
            links=links,
            proven_domains=domains,
        )


class MastodonConnector(ProfileApiConnector):
    """Mastodon (mastodon.social): the account and the links Mastodon has verified."""

    site = "Mastodon (mastodon.social)"
    username_rule = re.compile(r"^[A-Za-z0-9_]{1,30}$")
    meta = _meta(
        "mastodon",
        "mastodon.social",
        rate=Rate(1, per_seconds=1),
        terms_url="https://mastodon.social/terms",
    )

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        return "https://mastodon.social/api/v1/accounts/lookup", {"acct": username}

    def parse(self, body: object, username: str) -> Profile | None:
        data = _obj(body)
        if data is None:
            raise self.malformed()
        name = self.same_name(data.get("username"), username)
        url = web_url(data.get("url")) or f"https://mastodon.social/@{name}"
        fields = clean_fields(
            {
                "uid": data.get("id"),
                "username": name,
                "fullname": data.get("display_name"),
                "bio": data.get("note"),
                "image": data.get("avatar"),
                "followers": data.get("followers_count"),
                "following": data.get("following_count"),
                "posts": data.get("statuses_count"),
                "created_at": data.get("created_at"),
            }
        )
        links: list[LinkedAccount] = []
        proven: list[str] = []
        for item in _list(data.get("fields")):
            field = _obj(item)
            value = _str(field.get("value")) if field else None
            if field is None or value is None:
                continue
            match = _HREF.search(value)
            link = web_url(match.group(1) if match else plain_text(value))
            if link is None:
                continue
            verified = isinstance(field.get("verified_at"), str)
            how = (
                "Mastodon found a link back to this account on that page."
                if verified
                else "The Mastodon profile lists this link."
            )
            links.append(LinkedAccount(link, verified, how))
            other = username_in_url(link) if verified else None
            if other is not None:
                proven.append(other)
        return Profile(
            site=self.site,
            url=url,
            fields=fields,
            links=tuple(links),
            proven_usernames=tuple(proven),
        )


class DevToConnector(ProfileApiConnector):
    """DEV (dev.to): the public user record from the Forem API."""

    site = "DEV"
    username_rule = re.compile(r"^[A-Za-z0-9_]{1,30}$")
    meta = _meta(
        "devto",
        "dev.to",
        rate=Rate(1, per_seconds=1),
        terms_url="https://developers.forem.com/api/v1",
    )

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        # Forem reads the path segment as a numeric id. A name is looked up only
        # through the literal "by_username" with the name in the query.
        return "https://dev.to/api/users/by_username", {"url": username}

    def parse(self, body: object, username: str) -> Profile | None:
        data = _obj(body)
        if data is None:
            raise self.malformed()
        name = self.same_name(data.get("username"), username)
        fields = clean_fields(
            {
                "uid": data.get("id"),
                "username": name,
                "fullname": data.get("name"),
                "bio": data.get("summary"),
                "location": data.get("location"),
                "website": data.get("website_url"),
                "image": data.get("profile_image"),
                "created_at": data.get("joined_at"),
            }
        )
        links: list[LinkedAccount] = []
        how = "The DEV profile lists this account."
        github = _str(data.get("github_username"))
        if github is not None and _SIMPLE.match(github):
            links.append(LinkedAccount(f"https://github.com/{github}", False, how))
        twitter = _str(data.get("twitter_username"))
        if twitter is not None and _SIMPLE.match(twitter):
            links.append(LinkedAccount(f"https://twitter.com/{twitter}", False, how))
        website = fields.get("website")
        if isinstance(website, str):
            links.append(LinkedAccount(website, False, "The DEV profile lists this link."))
        return Profile(self.site, f"https://dev.to/{name}", fields, tuple(links))


class WikipediaConnector(ProfileApiConnector):
    """English Wikipedia: the account's id, registration date, edit count, and groups."""

    site = "Wikipedia (English)"
    username_rule = re.compile(r"^[^#<>\[\]|{}/@:]{1,85}$")
    meta = _meta(
        "wikipedia",
        "en.wikipedia.org",
        rate=Rate(1, per_seconds=6),
        terms_url="https://foundation.wikimedia.org/wiki/Policy:Terms_of_Use",
        storage="allowed",
        commercial="allowed",
    )

    @staticmethod
    def title(username: str) -> str:
        name = username.replace("_", " ").strip()
        return name[:1].upper() + name[1:]

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        return "https://en.wikipedia.org/w/api.php", {
            "action": "query",
            "list": "users",
            "ususers": self.title(username),
            "usprop": "editcount|registration|groups",
            "format": "json",
            "formatversion": "2",
        }

    def parse(self, body: object, username: str) -> Profile | None:
        data = _obj(body)
        query = _obj(data.get("query")) if data else None
        users = query.get("users") if query else None
        if not isinstance(users, list) or len(users) != 1:
            raise self.malformed()
        user = _obj(users[0])
        if user is None or user.get("name") != self.title(username):
            raise self.malformed()
        if user.get("missing") is True or user.get("invalid") is True:
            return None
        name = str(user["name"])
        fields = clean_fields(
            {
                "uid": user.get("userid"),
                "username": name,
                "posts": user.get("editcount"),
                "created_at": user.get("registration"),
            }
        )
        groups = sorted(g for g in _list(user.get("groups")) if isinstance(g, str) and g != "*")
        if groups:
            fields["groups"] = list[JsonValue](groups[:20])
        url = "https://en.wikipedia.org/wiki/User:" + name.replace(" ", "_")
        return Profile(self.site, url, fields)


class HuggingFaceConnector(ProfileApiConnector):
    """Hugging Face: the public user overview."""

    site = "Hugging Face"
    username_rule = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,41}$")
    meta = _meta(
        "huggingface",
        "huggingface.co",
        rate=Rate(1, per_seconds=1),
        terms_url="https://huggingface.co/terms-of-service",
    )

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        return f"https://huggingface.co/api/users/{username}/overview", {}

    def parse(self, body: object, username: str) -> Profile | None:
        data = _obj(body)
        if data is None:
            raise self.malformed()
        name = self.same_name(data.get("user"), username)
        fields = clean_fields(
            {
                "uid": data.get("_id"),
                "username": name,
                "fullname": data.get("fullname"),
                "image": data.get("avatarUrl"),
                "followers": data.get("numFollowers"),
                "following": data.get("numFollowing"),
                "created_at": data.get("createdAt"),
            }
        )
        return Profile(self.site, f"https://huggingface.co/{name}", fields)


class ChessComConnector(ProfileApiConnector):
    """Chess.com: the player record from the published-data API."""

    site = "Chess.com"
    username_rule = re.compile(r"^[A-Za-z0-9_-]{3,25}$")
    meta = _meta(
        "chesscom",
        "api.chess.com",
        rate=Rate(1, per_seconds=1),
        terms_url="https://www.chess.com/news/view/published-data-api",
    )

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        return f"https://api.chess.com/pub/player/{username.lower()}", {}

    def parse(self, body: object, username: str) -> Profile | None:
        data = _obj(body)
        if data is None:
            raise self.malformed()
        name = self.same_name(data.get("username"), username)
        fields = clean_fields(
            {
                "uid": data.get("player_id"),
                "username": name,
                "fullname": data.get("name"),
                "location": data.get("location"),
                "image": data.get("avatar"),
                "followers": data.get("followers"),
                "verified": data.get("verified"),
                "created_at": iso_date(data.get("joined")),
            }
        )
        url = web_url(data.get("url")) or f"https://www.chess.com/member/{name}"
        return Profile(self.site, url, fields)


class LichessConnector(ProfileApiConnector):
    """Lichess: the public user record."""

    site = "Lichess"
    username_rule = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,29}$")
    meta = _meta(
        "lichess",
        "lichess.org",
        rate=Rate(1, per_seconds=1),
        terms_url="https://lichess.org/terms-of-service",
        commercial="allowed",
    )

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        return f"https://lichess.org/api/user/{username}", {}

    def parse(self, body: object, username: str) -> Profile | None:
        data = _obj(body)
        if data is None:
            raise self.malformed()
        name = self.same_name(data.get("username") or data.get("id"), username)
        if data.get("disabled") is True or data.get("closed") is True:
            return None
        profile = _obj(data.get("profile")) or {}
        fields = clean_fields(
            {
                "uid": data.get("id"),
                "username": name,
                "fullname": profile.get("realName"),
                "bio": profile.get("bio"),
                "location": profile.get("location"),
                "created_at": iso_date(data.get("createdAt"), unit="ms"),
            }
        )
        links = tuple(
            LinkedAccount(url, False, "The Lichess profile lists this link.")
            for url in (web_url(line) for line in str(profile.get("links") or "").splitlines())
            if url is not None
        )
        return Profile(self.site, f"https://lichess.org/@/{name}", fields, links)


class CodeforcesConnector(ProfileApiConnector):
    """Codeforces: the public user record."""

    site = "Codeforces"
    username_rule = re.compile(r"^[A-Za-z0-9_.-]{3,24}$")
    meta = _meta(
        "codeforces",
        "codeforces.com",
        rate=Rate(1, per_seconds=2),
        terms_url="https://codeforces.com/apiHelp",
    )

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        return "https://codeforces.com/api/user.info", {
            "handles": username,
            "checkHistoricHandles": "false",
        }

    def is_missing(self, response: Response) -> bool:
        if response.status != 400:
            return False
        body = _obj(response.json())
        comment = _str(body.get("comment")) if body else None
        return comment is not None and "not found" in comment.lower()

    def parse(self, body: object, username: str) -> Profile | None:
        data = _obj(body)
        if data is None or data.get("status") != "OK":
            raise self.malformed()
        result = data.get("result")
        if not isinstance(result, list) or len(result) != 1 or _obj(result[0]) is None:
            raise self.malformed()
        user: dict[str, object] = result[0]
        name = self.same_name(user.get("handle"), username)
        full = " ".join(
            part for part in (_str(user.get("firstName")), _str(user.get("lastName"))) if part
        )
        place = ", ".join(
            part for part in (_str(user.get("city")), _str(user.get("country"))) if part
        )
        fields = clean_fields(
            {
                "username": name,
                "fullname": full or None,
                "location": place or None,
                "image": user.get("titlePhoto"),
                "followers": user.get("friendOfCount"),
                "created_at": iso_date(user.get("registrationTimeSeconds")),
            }
        )
        rating = user.get("rating")
        if isinstance(rating, int) and not isinstance(rating, bool):
            fields["rating"] = rating
        return Profile(self.site, f"https://codeforces.com/profile/{name}", fields)


class CodebergConnector(ProfileApiConnector):
    """Codeberg: the public user record from its Forgejo API.

    The answer carries an email address, a Codeberg no-reply address unless the
    user made one public; it is never stored.
    """

    site = "Codeberg"
    meta = _meta(
        "codeberg",
        "codeberg.org",
        rate=Rate(1, per_seconds=1),
        terms_url="https://codeberg.org/codeberg/org/src/branch/main/TermsOfUse.md",
        checked=date(2026, 12, 19),
    )

    def request(self, username: str) -> tuple[str, Mapping[str, str]]:
        return f"https://codeberg.org/api/v1/users/{username}", {}

    def parse(self, body: object, username: str) -> Profile | None:
        data = _obj(body)
        if data is None:
            raise self.malformed()
        name = self.same_name(data.get("login"), username)
        fields = clean_fields(
            {
                "uid": data.get("id"),
                "username": name,
                "fullname": data.get("full_name"),
                "bio": data.get("description"),
                "location": data.get("location"),
                "website": data.get("website"),
                "image": data.get("avatar_url"),
                "followers": data.get("followers_count"),
                "following": data.get("following_count"),
                "created_at": data.get("created"),
            }
        )
        links: list[LinkedAccount] = []
        website = fields.get("website")
        if isinstance(website, str):
            links.append(LinkedAccount(website, False, "The Codeberg profile lists this link."))
        return Profile(self.site, f"https://codeberg.org/{name}", fields, tuple(links))


PROFILE_API_CONNECTORS: tuple[type[ProfileApiConnector], ...] = (
    KeybaseConnector,
    BlueskyConnector,
    MastodonConnector,
    DevToConnector,
    WikipediaConnector,
    HuggingFaceConnector,
    ChessComConnector,
    LichessConnector,
    CodeforcesConnector,
    CodebergConnector,
)
PROFILE_SOURCES: tuple[str, ...] = tuple(cls.meta.name for cls in PROFILE_API_CONNECTORS)
