"""GitHub: whether a user or organization account has a given name, and its public profile.

The `github_account` finding keeps the account facts: the login, account type,
profile URL, creation date, and the number of public repositories. The
`profile` finding keeps what the owner chose to show on the profile: display
name, biography, company, location, website, public email, avatar, follower
counts, and the social accounts listed on the profile. GitHub does not check
those links, so each one is a lead.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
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
    check_status,
    ref,
    username_of,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.errors import BlockedError, GatewayError, MalformedResponseError
from nos_eye.net.gateway import SourceHttp
from nos_eye.net.limiter import Rate
from nos_eye.profile.model import (
    LinkedAccount,
    Profile,
    clean_fields,
    profile_findings,
    web_url,
)

HOST = "api.github.com"
TOKEN_ENV = "GITHUB_TOKEN"
API_VERSION = "2026-03-10"
# GitHub's rule for user and organization names.
LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
_KEPT = ("login", "id", "type", "html_url", "created_at", "updated_at", "public_repos")
MAX_SOCIAL = 25
TWITTER = re.compile(r"[A-Za-z0-9_]{1,15}")


class GitHubConnector(Connector):
    meta = ConnectorMeta(
        name="github",
        accepts=frozenset({EntityType.USERNAME}),
        produces=frozenset({EntityType.ACCOUNT}),
        hosts=frozenset({HOST}),
        rate=Rate(1, per_seconds=1),
        api_key_env=TOKEN_ENV,
        key_required=False,
        storage="allowed",
        commercial_use="allowed",
        terms_url="https://docs.github.com/en/site-policy/github-terms/github-terms-of-service",
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        login = username_of(entity)
        if not LOGIN.match(login):
            yield Result(Outcome.SKIPPED, message="GitHub does not allow this username.")
            return
        http = ctx.require_http()
        headers = {"accept": "application/vnd.github+json", "x-github-api-version": API_VERSION}
        if http.api_key:
            headers["authorization"] = f"Bearer {http.api_key}"
        response = await http.get(f"https://{HOST}/users/{login}", headers=headers)
        if response.status == 404:
            yield Result(Outcome.NOT_FOUND, message="GitHub has no account with this name.")
            return
        if response.status in (403, 429) and response.headers.get("x-ratelimit-remaining") == "0":
            raise BlockedError(
                "GitHub's hourly limit is used up; set GITHUB_TOKEN for a higher limit.",
                host=HOST,
                status=response.status,
            )
        check_status(response)
        body = response.json()
        if not isinstance(body, dict) or not isinstance(body.get("login"), str):
            raise MalformedResponseError("GitHub returned JSON in an unexpected shape.", host=HOST)
        if body["login"].lower() != login.lower():
            raise MalformedResponseError("GitHub answered for a different account.", host=HOST)
        data: dict[str, JsonValue] = {
            key: body[key]
            for key in _KEPT
            if isinstance(body.get(key), str | int) and not isinstance(body.get(key), bool)
        }
        url = data.get("html_url")
        account = EntityRef.maybe(EntityType.ACCOUNT, url)
        if not isinstance(url, str) or account is None or not url.startswith("https://github.com/"):
            raise MalformedResponseError("GitHub returned an unexpected profile URL.", host=HOST)
        account_finding = NewFinding(
            subject=ref(entity),
            kind="github_account",
            data=data,
            evidence_url=url,
            fetched_at=ctx.clock.now(),
            confidence=Confidence.CONFIRMED,
            confidence_reason=(
                "GitHub's API returned this account. The same name does not mean the same person."
            ),
            links=(Link("has_account", account),),
        )
        yield Result(Outcome.FOUND, (account_finding,))
        refused: GatewayError | None = None
        try:
            social = await self._social_accounts(http, login, headers)
        except GatewayError as error:
            # The second call can hit the rate limit. The profile from the first
            # answer is still reported, then the failure of this call.
            social, refused = [], error
        profile = _profile(body, url, social)
        yield Result(
            Outcome.FOUND,
            profile_findings(
                profile,
                subject=ref(entity),
                fetched_at=ctx.clock.now(),
                reason=(
                    "GitHub's API returned this public profile. The same name does not mean "
                    "the same person."
                ),
            ),
        )
        if refused is not None:
            raise refused

    async def _social_accounts(
        self, http: SourceHttp, login: str, headers: dict[str, str]
    ) -> list[str]:
        """The social account URLs on the profile. A failure is raised for the caller to report."""
        response = await http.get(f"https://{HOST}/users/{login}/social_accounts", headers=headers)
        if response.status == 404:
            return []
        if response.status in (403, 429) and response.headers.get("x-ratelimit-remaining") == "0":
            raise BlockedError(
                "GitHub's hourly limit is used up; set GITHUB_TOKEN for a higher limit.",
                host=HOST,
                status=response.status,
            )
        check_status(response)
        body = response.json()
        if not isinstance(body, list):
            raise MalformedResponseError("GitHub returned JSON in an unexpected shape.", host=HOST)
        urls: list[str] = []
        for item in body[:MAX_SOCIAL]:
            link = web_url(item.get("url")) if isinstance(item, dict) else None
            if link is not None:
                urls.append(link)
        return urls


def _profile(body: dict[str, object], url: str, social: list[str]) -> Profile:
    fields = clean_fields(
        {
            "uid": body.get("id"),
            "username": body.get("login"),
            "fullname": body.get("name"),
            "bio": body.get("bio"),
            "location": body.get("location"),
            "website": body.get("blog"),
            "email": body.get("email"),
            "image": body.get("avatar_url"),
            "followers": body.get("followers"),
            "following": body.get("following"),
            "created_at": body.get("created_at"),
        }
    )
    company = body.get("company")
    if isinstance(company, str) and company.strip():
        fields["company"] = company.strip()[:200]
    how = "The GitHub profile lists this account."
    links = [LinkedAccount(link, False, how) for link in social]
    website = fields.get("website")
    if isinstance(website, str):
        links.append(LinkedAccount(website, False, "The GitHub profile lists this website."))
    twitter = body.get("twitter_username")
    if isinstance(twitter, str) and TWITTER.fullmatch(twitter):
        links.append(LinkedAccount(f"https://twitter.com/{twitter}", False, how))
    return Profile(site="GitHub", url=url, fields=fields, links=tuple(links))
