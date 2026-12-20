"""The site list: one entry per site that can say whether a username exists.

An entry says where to look and how to read the answer. `found` and `missing`
are signals; the decision rule in `checker.py` turns them into an outcome.
The list ships as `data/sites.json` and is built by `tools/import_sites.py`.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlsplit

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

PLACEHOLDER = "{username}"
SITES_PATH = Path(__file__).parent / "data" / "sites.json"
SCHEMA_VERSION = 1

HealthState = Literal["unverified", "verified", "failed"]
_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Signal(_Model):
    """A pattern in a response. It matches when every condition holds.

    `status` lists the status codes that match; an empty list matches any.
    `body_any` needs at least one of its strings in the body (if it has any).
    `body_none` needs none of its strings in the body.
    """

    status: tuple[int, ...] = ()
    body_any: tuple[str, ...] = ()
    body_none: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _not_empty(self) -> Signal:
        if not (self.status or self.body_any or self.body_none):
            raise ValueError("A signal needs at least one condition.")
        if any(not text for text in (*self.body_any, *self.body_none)):
            raise ValueError("Signal strings must not be empty.")
        return self

    def matches(self, status: int, body: str) -> bool:
        if self.status and status not in self.status:
            return False
        if self.body_any and not any(text in body for text in self.body_any):
            return False
        return not any(text in body for text in self.body_none)


class Probe(_Model):
    """The request that is sent. Only GET exists: sign-up and login forms are never used."""

    url: str
    method: Literal["GET"] = "GET"
    follow_redirects: bool = True


class Origin(_Model):
    project: str
    license: str
    commit: str


class Health(_Model):
    state: HealthState = "unverified"
    checked_at: AwareDatetime | None = None
    note: str | None = None


class Site(_Model):
    id: str
    name: str
    category: str
    profile_url: str
    probe: Probe | None = None
    username_regex: str | None = None
    found: Signal
    missing: Signal
    blocked_body_any: tuple[str, ...] = ()
    known_username: str
    source: Origin
    health: Health = Field(default_factory=Health)

    @field_validator("id")
    @classmethod
    def _valid_id(cls, value: str) -> str:
        if not _ID.match(value):
            raise ValueError(f"Invalid site id: {value!r}")
        return value

    @field_validator("username_regex")
    @classmethod
    def _valid_regex(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                re.compile(value)
            except re.error as error:
                raise ValueError(f"Invalid username rule: {error}") from None
        return value

    @model_validator(mode="after")
    def _valid_urls(self) -> Site:
        for url in (self.profile_url, self.probe_url):
            if PLACEHOLDER not in url:
                raise ValueError(f"{self.id}: the URL has no {PLACEHOLDER} placeholder.")
            parts = urlsplit(url.replace(PLACEHOLDER, "x"))
            if parts.scheme != "https" or not parts.hostname:
                raise ValueError(f"{self.id}: only https URLs are allowed.")
            if parts.username or parts.password:
                raise ValueError(f"{self.id}: URLs must not contain credentials.")
        if self.blocked_body_any and any(not text for text in self.blocked_body_any):
            raise ValueError(f"{self.id}: blocked markers must not be empty.")
        return self

    @property
    def probe_url(self) -> str:
        return self.probe.url if self.probe is not None else self.profile_url

    @property
    def follow_redirects(self) -> bool:
        return self.probe.follow_redirects if self.probe is not None else True

    def accepts(self, username: str) -> bool:
        """Whether the site could have this username, so a request makes sense."""
        if not username.strip("."):
            # "." and ".." in a URL path lead to the site itself, not to an account.
            return False
        # The whole name must fit: a rule such as [a-z0-9]{4,16} is not met by a
        # longer name that merely contains a matching piece.
        if self.username_regex is not None and not re.fullmatch(self.username_regex, username):
            return False
        if self._in_host(self.profile_url) or self._in_host(self.probe_url):
            return _LABEL.match(username.lower()) is not None
        return True

    def url_for(self, template: str, username: str) -> str:
        if self._in_host(template):
            return template.replace(PLACEHOLDER, username.lower())
        return template.replace(PLACEHOLDER, quote(username, safe=""))

    def hosts_for(self, username: str) -> frozenset[str]:
        return frozenset(
            _host(self.url_for(url, username)) for url in (self.profile_url, self.probe_url)
        )

    @property
    def base_hosts(self) -> frozenset[str]:
        """Hosts that do not depend on the username."""
        hosts = set()
        for url in (self.profile_url, self.probe_url):
            host = _host(url.replace(PLACEHOLDER + ".", "").replace(PLACEHOLDER, "x"))
            hosts.add(host)
        return frozenset(hosts)

    @staticmethod
    def _in_host(template: str) -> bool:
        return PLACEHOLDER in urlsplit(template).netloc


class SiteList(_Model):
    version: int = SCHEMA_VERSION
    attribution: str
    sites: tuple[Site, ...]

    @model_validator(mode="after")
    def _unique_ids(self) -> SiteList:
        seen: set[str] = set()
        for site in self.sites:
            if site.id in seen:
                raise ValueError(f"Duplicate site id: {site.id}")
            seen.add(site.id)
        return self

    def verified(self) -> tuple[Site, ...]:
        return tuple(site for site in self.sites if site.health.state == "verified")


def _host(url: str) -> str:
    host = urlsplit(url).hostname
    if not host:
        raise ValueError(f"No host in {url!r}")
    return host


def load_sites(path: Path = SITES_PATH) -> SiteList:
    return SiteList.model_validate_json(path.read_text(encoding="utf-8"))


def save_sites(sites: SiteList, path: Path = SITES_PATH) -> None:
    data = sites.model_dump(mode="json", exclude_defaults=False)
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def with_health(site: Site, state: HealthState, now: datetime, note: str | None) -> Site:
    return site.model_copy(update={"health": Health(state=state, checked_at=now, note=note)})
