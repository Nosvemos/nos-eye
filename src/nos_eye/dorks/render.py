"""Fill dork templates with validated values, and build search links.

Injection is prevented in two layers. Each value must match a strict pattern
for its kind, so it cannot contain quotes, operators, or a leading minus. And
the schema only lets values that may contain spaces appear inside quotes.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import quote_plus

from nos_eye.dorks.schema import Dork, placeholders
from nos_eye.normalize import (
    NormalizationError,
    normalize_domain,
    normalize_email,
    normalize_organization,
    normalize_username,
)

SEARCH_ENGINES: dict[str, str] = {
    "google": "https://www.google.com/search?q=",
    "bing": "https://www.bing.com/search?q=",
    "duckduckgo": "https://duckduckgo.com/?q=",
    "brave": "https://search.brave.com/search?q=",
    "startpage": "https://www.startpage.com/do/search?q=",
    "mojeek": "https://www.mojeek.com/search?q=",
    "yandex": "https://yandex.com/search/?text=",
}

_SAFE = {
    "domain": re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$"),
    "username": re.compile(r"^[a-z0-9_][a-z0-9._-]{0,63}$"),
    "organization": re.compile(r"^[\w][\w .,&'-]{0,99}$"),
    "email": re.compile(r"^[a-z0-9_][a-z0-9._%+-]{0,63}@[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$"),
}
_NORMALIZE = {
    "domain": normalize_domain,
    "username": normalize_username,
    "organization": normalize_organization,
    "email": normalize_email,
}
# Words that act as operators even without a colon.
_KEYWORDS = re.compile(r"\b(?:OR|AND|NOT)\b")
OPERATOR = re.compile(r"(?:^|[\s(])-?([a-z]+):", re.IGNORECASE)


class VariableError(ValueError):
    """A value is not safe to put into a search query."""


def check_value(kind: str, value: str) -> str:
    """The normalized value, or VariableError if it could change the query."""
    normalize = _NORMALIZE.get(kind)
    if normalize is None:
        raise VariableError(f"unknown variable: {kind}")
    try:
        normalized = normalize(value)
    except NormalizationError as error:
        raise VariableError(f"{kind} is not valid: {error}") from None
    if not _SAFE[kind].match(normalized) or (kind == "organization" and ".." in normalized):
        raise VariableError(f"{kind} contains characters that are not allowed in a search query")
    if kind == "organization" and _KEYWORDS.search(value):
        raise VariableError("organization must not contain the search words OR, AND, or NOT")
    return normalized


def render(dork: Dork, values: Mapping[str, str]) -> str:
    """The query with each variable replaced by its checked value."""
    checked: dict[str, str] = {name: check_value(name, values[name]) for name in dork.requires}
    return re.sub(r"\{([a-z]+)\}", lambda match: checked[match.group(1)], dork.query)


def applicable(dork: Dork, values: Mapping[str, str]) -> bool:
    return all(name in values for name in placeholders(dork.query))


def search_links(query: str) -> dict[str, str]:
    """Links that open the query in the user's own browser."""
    return {name: base + quote_plus(query) for name, base in SEARCH_ENGINES.items()}


def operators_in(query: str) -> set[str]:
    """Operators a provider must support to run the query as written."""
    bare = re.sub(r'"[^"]*"', " ", query)
    used = {match.group(1).lower() + ":" for match in OPERATOR.finditer(bare)}
    if re.search(r"(?:^|\s)-\S", bare):
        used.add("-")
    if '"' in query:
        used.add('"')
    if re.search(r"\bOR\b", bare):
        used.add("OR")
    if "(" in bare:
        used.add("()")
    return used
