"""Convert Sherlock and Maigret site data to the nos-eye site schema.

Both projects are MIT licensed; their notices are in THIRD_PARTY_LICENSES.md.
The rules come from PLAN.md section 9:

- Only GET probes with no custom headers, payloads, or tokens.
- No Maigret entry that is disabled, runs on a shared forum engine, or carries
  a protection label.
- No adult, dating, health, political, or religious sites: membership can
  reveal special categories of personal data.
- No service that searches breach or infostealer data.
- Every imported entry starts as `unverified`.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from nos_eye.username.schema import PLACEHOLDER, Health, Site, SiteList

ATTRIBUTION = (
    "Site data adapted from Sherlock (MIT) and Maigret (MIT). "
    "See THIRD_PARTY_LICENSES.md for their notices."
)
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
MISSING_STATUSES = (404, 410)
EXCLUDED_TAGS = frozenset(
    {
        "adult",
        "dating",
        "erotic",
        "health",
        "lgbt",
        "medicine",
        "nsfw",
        "political",
        "politics",
        "porn",
        "religion",
        "sex",
        "webcam",
    }
)
# Sites with a dedicated connector, and religious sites whose upstream category
# ("education", "social") does not say so.
EXCLUDED_IDS = frozenset({"github", "bible-com", "gloria-tv"})
# Services that look a name up in breach or infostealer data. Searching leaked
# data is a hard limit (AGENTS.md), whatever the upstream category says.
LEAK_DATA_IDS = frozenset({"hudsonrock"})
BLOCK_WORDS = ("captcha", "bot", "block", "denied", "rate", "limit", "too many", "verif")
DEFAULT_MAX_RANK = 100_000
# Written as code points so this file stays ASCII.
_TURKISH_LETTERS = tuple(chr(code) for code in (0x0131, 0x0130, 0x011F, 0x011E, 0x015F, 0x015E))


@dataclass
class ImportReport:
    imported: Counter[str] = field(default_factory=Counter)
    skipped: Counter[str] = field(default_factory=Counter)


class Skip(Exception):
    """An entry that the import rules leave out. The message is the reason."""


def site_id(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:64] or "site"


def _strings(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,) if value else ()
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(item for item in value if item)
    raise Skip("unexpected string list")


def _origin(project: str, commit: str) -> dict[str, str]:
    return {"project": project, "license": "MIT", "commit": commit}


def _check_regex(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise Skip("unexpected regex")
    try:
        re.compile(value)
    except re.error:
        raise Skip("regex does not compile in Python") from None
    return value


def convert_sherlock(name: str, entry: Mapping[str, Any], commit: str) -> dict[str, Any]:
    if entry.get("isNSFW"):
        raise Skip("adult content")
    if entry.get("request_method", "GET") != "GET" or "request_payload" in entry:
        raise Skip("not a plain GET")
    if "headers" in entry:
        raise Skip("custom headers")
    kind = entry.get("errorType")
    url = str(entry.get("url", "")).replace("{}", PLACEHOLDER)
    probe_url = entry.get("urlProbe")
    signals = _signals(
        kind,
        absence=_strings(entry.get("errorMsg", [])) if kind == "message" else (),
        presence=(),
        missing_statuses=_statuses(entry.get("errorCode")),
    )
    known = entry.get("username_claimed")
    if not isinstance(known, str) or not known:
        raise Skip("no known username")
    return {
        "id": site_id(name),
        "name": name,
        "category": "other",
        "profile_url": url,
        "probe": _probe(probe_url, kind, sherlock=True),
        "username_regex": _check_regex(entry.get("regexCheck")),
        **signals,
        "known_username": known,
        "source": _origin("sherlock", commit),
    }


def convert_maigret(
    name: str, entry: Mapping[str, Any], commit: str, *, max_rank: int = DEFAULT_MAX_RANK
) -> dict[str, Any]:
    if entry.get("disabled"):
        raise Skip("disabled upstream")
    if "engine" in entry:
        raise Skip("shared forum engine")
    if entry.get("protection"):
        raise Skip("protection label")
    for key in ("headers", "activation", "requestHeadOnly", "requestPayload", "protocol"):
        if key in entry:
            raise Skip(f"uses {key}")
    if entry.get("requestMethod", "GET") != "GET":
        raise Skip("not a plain GET")
    if entry.get("ignore403") or entry.get("similarSearch"):
        raise Skip("unreliable check")
    if entry.get("type", "username") != "username":
        raise Skip("not a username check")
    tags = [tag for tag in entry.get("tags", []) if isinstance(tag, str)]
    if EXCLUDED_TAGS.intersection(tags):
        raise Skip("excluded category")
    rank = entry.get("alexaRank")
    if not isinstance(rank, int) or not 0 < rank <= max_rank:
        raise Skip("unranked or low rank")
    kind = entry.get("checkType")
    url_main = str(entry.get("urlMain", "")).rstrip("/")
    subpath = str(entry.get("urlSubpath", ""))

    def expand(template: object) -> str:
        text = str(template).replace("{urlMain}", url_main).replace("{urlSubpath}", subpath)
        return text

    url = expand(entry.get("url", ""))
    probe_url = entry.get("urlProbe")
    signals = _signals(
        kind,
        absence=_strings(entry.get("absenceStrs", [])),
        presence=_strings(entry.get("presenseStrs", [])),
        missing_statuses=(),
    )
    errors = entry.get("errors", {})
    blocked = tuple(
        text
        for text, meaning in (errors.items() if isinstance(errors, dict) else ())
        if isinstance(text, str)
        and text
        and isinstance(meaning, str)
        and any(word in meaning.lower() for word in BLOCK_WORDS)
    )
    known = entry.get("usernameClaimed")
    if not isinstance(known, str) or not known:
        raise Skip("no known username")
    category = next((tag for tag in tags if len(tag) > 2 and tag != "global"), "other")
    return {
        "id": site_id(name),
        "name": name,
        "category": category,
        "profile_url": url,
        "probe": _probe(None if probe_url is None else expand(probe_url), kind, sherlock=False),
        "username_regex": _check_regex(entry.get("regexCheck")),
        **signals,
        "blocked_body_any": list(blocked),
        "known_username": known,
        "source": _origin("maigret", commit),
    }


def _statuses(value: object) -> tuple[int, ...]:
    if value is None:
        return ()
    if isinstance(value, int) and not isinstance(value, bool):
        return (value,)
    if isinstance(value, list) and all(isinstance(item, int) for item in value):
        return tuple(value)
    raise Skip("unexpected status list")


def _signals(
    kind: object,
    *,
    absence: tuple[str, ...],
    presence: tuple[str, ...],
    missing_statuses: tuple[int, ...],
) -> dict[str, Any]:
    if kind == "status_code":
        return {
            "found": {"status": [200]},
            "missing": {"status": list(missing_statuses or MISSING_STATUSES)},
        }
    if kind == "message":
        if not (absence or presence):
            raise Skip("message check without strings")
        found = {"status": [200], "body_any": list(presence), "body_none": list(absence)}
        missing = {"body_any": list(absence)} if absence else {"status": list(MISSING_STATUSES)}
        return {"found": found, "missing": missing}
    if kind == "response_url":
        return {"found": {"status": [200]}, "missing": {"status": list(REDIRECT_STATUSES)}}
    raise Skip("unsupported check type")


def _probe(url: object, kind: object, *, sherlock: bool) -> dict[str, Any] | None:
    follow = kind != "response_url"
    if url is None:
        return None if follow else {"url": None, "follow_redirects": False}
    text = str(url).replace("{}", PLACEHOLDER) if sherlock else str(url)
    return {"url": text, "follow_redirects": follow}


def _finish(values: dict[str, Any]) -> Site:
    probe = values.get("probe")
    if probe is not None and probe.get("url") is None:
        probe["url"] = values["profile_url"]
    for key in ("profile_url",):
        text = values[key]
        if "{" in text.replace(PLACEHOLDER, ""):
            raise Skip("unknown placeholder")
    if probe is not None and "{" in probe["url"].replace(PLACEHOLDER, ""):
        raise Skip("unknown placeholder")
    if values["id"] in LEAK_DATA_IDS:
        raise Skip("searches leaked data")
    if values["id"] in EXCLUDED_IDS:
        raise Skip("has a dedicated connector")
    if any(letter in repr(values) for letter in _TURKISH_LETTERS):
        # The repository is English only (AGENTS.md); such entries stay out.
        raise Skip("contains Turkish-specific letters")
    try:
        return Site.model_validate(values)
    except ValidationError:
        raise Skip("does not fit the schema (for example, not https)") from None


def probe_key(site: Site) -> str:
    """The URL a site is probed at, in a form where spelling variants compare equal."""
    url = site.probe.url if site.probe is not None and site.probe.url else site.profile_url
    url = url.lower().removeprefix("https://").removeprefix("http://").removeprefix("www.")
    return url.rstrip("/")


def build_site_list(
    *,
    sherlock: Mapping[str, Any] | None,
    sherlock_commit: str,
    maigret: Mapping[str, Any] | None,
    maigret_commit: str,
    existing: SiteList | None = None,
    max_rank: int = DEFAULT_MAX_RANK,
) -> tuple[SiteList, ImportReport]:
    """Convert both data sets. Maigret wins when both have a site.

    An entry that did not change keeps the health it had in `existing`.
    """
    report = ImportReport()
    sites: dict[str, Site] = {}
    probes: set[str] = set()

    def add(project: str, entries: Iterable[tuple[str, Any]], convert: Any) -> None:
        for name, entry in entries:
            if not isinstance(entry, dict) or name.startswith("$"):
                continue
            try:
                site = _finish(convert(name, entry))
            except Skip as reason:
                report.skipped[f"{project}: {reason}"] += 1
                continue
            if site.id in sites and project == "sherlock":
                report.skipped[f"{project}: also in maigret"] += 1
                continue
            if site.id in sites:
                report.skipped[f"{project}: duplicate id"] += 1
                continue
            url = probe_key(site)
            if url in probes:
                # Two names for one site would send the same request twice and
                # count one account as two.
                report.skipped[f"{project}: same probe URL as another site"] += 1
                continue
            probes.add(url)
            sites[site.id] = site
            report.imported[project] += 1

    if maigret is not None:
        add(
            "maigret",
            maigret.get("sites", {}).items(),
            lambda name, entry: convert_maigret(name, entry, maigret_commit, max_rank=max_rank),
        )
    if sherlock is not None:
        add(
            "sherlock",
            sherlock.items(),
            lambda name, entry: convert_sherlock(name, entry, sherlock_commit),
        )

    previous = {site.id: site for site in existing.sites} if existing is not None else {}
    merged = []
    for site_key in sorted(sites):
        site = sites[site_key]
        old = previous.get(site_key)
        if old is not None and old.model_copy(update={"health": Health()}) == site:
            site = site.model_copy(update={"health": old.health})
        merged.append(site)
    return SiteList(attribution=ATTRIBUTION, sites=tuple(merged)), report
