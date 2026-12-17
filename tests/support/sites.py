"""Invented username sites for tests."""

from __future__ import annotations

from typing import Any

from nos_eye.username.schema import Site

ORIGIN = {"project": "invented", "license": "MIT", "commit": "0" * 40}


def make_site(**overrides: Any) -> Site:
    values: dict[str, Any] = {
        "id": "social",
        "name": "Social",
        "category": "social",
        "profile_url": "https://social.example/u/{username}",
        "username_regex": "^[a-z0-9_]{3,20}$",
        "found": {"status": [200], "body_any": ['"profile"']},
        "missing": {"status": [404]},
        "known_username": "known_user",
        "source": ORIGIN,
        "health": {"state": "verified"},
    }
    values.update(overrides)
    return Site.model_validate(values)
