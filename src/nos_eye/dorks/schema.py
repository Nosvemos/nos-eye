"""Dork files (PLAN.md section 8).

A dork is a search query template. Its variables are filled only with values
that passed validation in `render.py`, and the template itself is checked
here so that every variable sits where a validated value is safe.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

DATA_DIR = Path(__file__).parent / "data"

Variable = Literal["domain", "username", "organization", "email"]
VARIABLES: frozenset[str] = frozenset({"domain", "username", "organization", "email"})
# Values with spaces or an @ are only safe inside a quoted phrase.
QUOTED_ONLY: frozenset[str] = frozenset({"organization", "email"})

_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


class DorkFileError(ValueError):
    """A dork file could not be read or is invalid."""


def placeholders(template: str) -> list[str]:
    return _PLACEHOLDER.findall(template)


def _outside_quotes(template: str) -> str:
    """The template with every quoted phrase removed."""
    return re.sub(r'"[^"]*"', " ", template)


class Dork(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    title: str = Field(min_length=1, max_length=120)
    category: str = Field(min_length=1, max_length=40)
    requires: tuple[Variable, ...] = Field(min_length=1)
    query: str = Field(min_length=1, max_length=500)
    scope: Literal["any", "authorized"] = "any"
    why: str = Field(min_length=1, max_length=400)

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not _ID.match(value):
            raise ValueError("ids use lower-case letters, digits, and hyphens")
        return value

    @model_validator(mode="after")
    def _template(self) -> Dork:
        names = placeholders(self.query)
        unknown = set(names) - VARIABLES
        if unknown:
            raise ValueError(f"unknown variables: {', '.join(sorted(unknown))}")
        if set(names) != set(self.requires):
            raise ValueError("`requires` must list exactly the variables the query uses")
        if "{" in _PLACEHOLDER.sub("", self.query) or "}" in _PLACEHOLDER.sub("", self.query):
            raise ValueError("stray brace in the query")
        if self.query.count('"') % 2:
            raise ValueError("unbalanced quotes in the query")
        depth = 0
        for char in _outside_quotes(self.query):
            depth += {"(": 1, ")": -1}.get(char, 0)
            if depth < 0:
                break
        if depth:
            raise ValueError("unbalanced parentheses in the query")
        bare = _outside_quotes(self.query)
        for name in QUOTED_ONLY:
            if "{" + name + "}" in bare:
                raise ValueError(f"{{{name}}} must be inside quotes")
        if self.scope == "authorized" and "domain" not in self.requires:
            raise ValueError("an authorized dork must use {domain}")
        return self


class DorkSet(BaseModel):
    model_config = ConfigDict(frozen=True)

    dorks: tuple[Dork, ...]

    @model_validator(mode="after")
    def _unique(self) -> DorkSet:
        seen: set[str] = set()
        for dork in self.dorks:
            if dork.id in seen:
                raise ValueError(f"duplicate dork id: {dork.id}")
            seen.add(dork.id)
        return self

    def get(self, dork_id: str) -> Dork | None:
        return next((dork for dork in self.dorks if dork.id == dork_id), None)

    def categories(self) -> list[str]:
        return sorted({dork.category for dork in self.dorks})


def parse_dorks(text: str, *, origin: str = "<text>") -> list[Dork]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise DorkFileError(f"{origin}: not valid YAML ({error})") from None
    if not isinstance(data, list):
        raise DorkFileError(f"{origin}: expected a list of dorks")
    dorks = []
    for index, item in enumerate(data):
        try:
            dorks.append(Dork.model_validate(item))
        except ValidationError as error:
            first = error.errors()[0]
            raise DorkFileError(f"{origin}, entry {index + 1}: {first['msg']}") from None
    return dorks


def load_dorks(paths: Iterable[Path] | None = None) -> DorkSet:
    files = sorted(DATA_DIR.glob("*.yaml")) if paths is None else list(paths)
    dorks: list[Dork] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            raise DorkFileError(f"cannot read {path}: {error}") from None
        dorks.extend(parse_dorks(text, origin=path.name))
    try:
        return DorkSet(dorks=tuple(dorks))
    except ValidationError as error:
        raise DorkFileError(error.errors()[0]["msg"]) from None
