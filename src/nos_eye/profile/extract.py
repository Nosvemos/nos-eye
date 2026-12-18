"""Profile fields read from a page a username check already fetched.

Each scheme names a site's markers (text that must all be on the page), the URL
hints it applies to, and how to read its fields: either the named groups of a
regular expression, or a JSON block found by a regular expression and a path
into it for each field. No extra request is sent: only the body the site check
received is read.

The schemes are adapted from socid-extractor (MIT); see THIRD_PARTY_LICENSES.md.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from html import unescape
from pathlib import Path
from typing import Literal

from pydantic import JsonValue

from nos_eye.profile.model import LinkedAccount, clean_fields, iso_date, plain_text

EXTRACTORS_PATH = Path(__file__).parent / "data" / "extractors.json"
# Only the start of a large page is searched, so one regex cannot run for long.
MAX_SCAN = 512 * 1024
# Field names in the schemes that mean a field nos-eye keeps under another name.
_ALIASES = {"posts_count": "posts", "blog_url": "website"}
_EXTRA_TEXT = ("company", "country")
_EXTRA_FLAGS = ("is_private", "is_suspended", "is_banned")
_HANDLE = re.compile(r"^[A-Za-z0-9_]{1,15}$")
_TRUE = frozenset({"true", "1", "yes"})
_FALSE = frozenset({"false", "0", "no"})

Path_ = tuple[str | int, ...]


@dataclass(frozen=True)
class Scheme:
    name: str
    hints: tuple[str, ...]
    flags: tuple[str, ...]
    mode: Literal["json", "regex"]
    pattern: re.Pattern[str]
    # json mode: field -> path into the JSON; regex mode: field -> group name.
    fields: Mapping[str, Path_ | str]

    def applies(self, url: str, body: str) -> bool:
        if self.hints and not any(hint in url for hint in self.hints):
            return False
        return all(flag in body for flag in self.flags)


@dataclass(frozen=True)
class Extracted:
    scheme: str
    fields: dict[str, JsonValue]
    links: tuple[LinkedAccount, ...]


def _scheme(raw: Mapping[str, object]) -> Scheme:
    mode = raw["mode"]
    if mode not in ("json", "regex"):
        raise ValueError(f"unknown extractor mode {mode!r}")
    fields: dict[str, Path_ | str] = {}
    raw_fields = raw["fields"]
    assert isinstance(raw_fields, dict)
    for name, where in raw_fields.items():
        if mode == "json":
            if not isinstance(where, list) or not all(
                isinstance(step, str | int) and not isinstance(step, bool) for step in where
            ):
                raise ValueError(f"bad path for {name!r}")
            fields[name] = tuple(where)
        else:
            if not isinstance(where, str):
                raise ValueError(f"bad group for {name!r}")
            fields[name] = where
    hints, flags = raw.get("hints") or [], raw["flags"]
    assert isinstance(hints, list) and isinstance(flags, list)
    return Scheme(
        name=str(raw["name"]),
        hints=tuple(str(hint) for hint in hints),
        flags=tuple(str(flag) for flag in flags),
        mode=mode,
        pattern=re.compile(str(raw["pattern"])),
        fields=fields,
    )


@lru_cache(maxsize=1)
def load_schemes(path: Path = EXTRACTORS_PATH) -> tuple[Scheme, ...]:
    document = json.loads(path.read_text(encoding="utf-8"))
    return tuple(_scheme(raw) for raw in document["schemes"])


def _walk(value: object, path: Path_) -> object:
    for step in path:
        if isinstance(step, str) and isinstance(value, dict):
            value = value.get(step)
        elif isinstance(step, int) and isinstance(value, list) and -len(value) <= step < len(value):
            value = value[step]
        else:
            return None
    return value


def _json_block(text: str) -> object:
    for candidate in (text, unescape(text)):
        try:
            return json.loads(candidate)
        except ValueError:
            continue
    return None


def _raw_values(scheme: Scheme, body: str) -> dict[str, object]:
    match = scheme.pattern.search(body[:MAX_SCAN])
    if match is None:
        return {}
    if scheme.mode == "regex":
        groups = match.groupdict()
        return {
            field: unescape(groups[group])
            for field, group in scheme.fields.items()
            if isinstance(group, str) and groups.get(group)
        }
    data = _json_block(match.group(1) if match.groups() else match.group(0))
    if data is None:
        return {}
    return {
        field: _walk(data, path) for field, path in scheme.fields.items() if isinstance(path, tuple)
    }


def _count(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _flag(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in _TRUE | _FALSE:
        return value.strip().lower() in _TRUE
    return None


def normalize(raw: Mapping[str, object]) -> tuple[dict[str, JsonValue], tuple[LinkedAccount, ...]]:
    """Scheme values as profile fields and leads. Unknown fields are dropped."""
    values = {_ALIASES.get(key, key): value for key, value in raw.items() if value is not None}
    for key in ("followers", "following", "posts"):
        if key in values:
            values[key] = _count(values[key])
    if "verified" in values:
        values["verified"] = _flag(values["verified"])
    created = values.get("created_at")
    if isinstance(created, int | float) and not isinstance(created, bool):
        values["created_at"] = iso_date(created, unit="ms" if created > 1e11 else "s")
    fields = clean_fields(values)
    for key in _EXTRA_TEXT:
        text = plain_text(values.get(key))
        if text is not None:
            fields[key] = text[:200]
    for key in _EXTRA_FLAGS:
        flag = _flag(values.get(key))
        if flag is not None:
            fields[key] = flag
    links: list[LinkedAccount] = []
    website = fields.get("website")
    if isinstance(website, str):
        links.append(LinkedAccount(website, False, "The profile lists this website."))
    twitter = values.get("twitter_username")
    if isinstance(twitter, str) and _HANDLE.match(twitter.lstrip("@")):
        links.append(
            LinkedAccount(
                f"https://twitter.com/{twitter.lstrip('@')}",
                False,
                "The profile names this account.",
            )
        )
    return fields, tuple(links)


def extract(url: str, body: str, schemes: Sequence[Scheme] | None = None) -> Extracted | None:
    """Fields from the first scheme that applies and reads more than the name, or None."""
    for scheme in load_schemes() if schemes is None else schemes:
        if not scheme.applies(url, body):
            continue
        fields, links = normalize(_raw_values(scheme, body))
        if set(fields) - {"username"}:
            return Extracted(scheme.name, fields, links)
    return None
