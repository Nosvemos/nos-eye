"""The HIBP breach model, reduced to what nos-eye may keep.

Every HIBP connector stores a breach the same way: its name, title, domain,
dates, the number of affected addresses, the types of data it exposed, and its
flags. The breach description and logo are not kept. Data from HIBP is
licensed CC BY 4.0 and findings name it as the source.
"""

from __future__ import annotations

from pydantic import JsonValue

from nos_eye.net.errors import MalformedResponseError

HOST = "haveibeenpwned.com"
FLAGS = ("IsVerified", "IsFabricated", "IsSensitive", "IsSpamList", "IsMalware", "IsStealerLog")
# Data types that let an attacker sign in or reset an account: reset these first.
CREDENTIAL_CLASSES = frozenset(
    {
        "Auth tokens",
        "Historical passwords",
        "Password hints",
        "Passwords",
        "Security questions and answers",
    }
)


def _text(item: dict[str, object], key: str, limit: int = 200) -> str | None:
    value = item.get(key)
    return value[:limit] if isinstance(value, str) else None


def breach_record(item: object) -> dict[str, JsonValue]:
    """One breach from HIBP's breach model, checked and trimmed."""
    if not isinstance(item, dict) or not isinstance(item.get("Name"), str):
        raise MalformedResponseError("HIBP returned a breach without a name.", host=HOST)
    classes = item.get("DataClasses")
    data_classes = [str(c)[:100] for c in classes] if isinstance(classes, list) else []
    count = item.get("PwnCount")
    # The first fields are what a one-line summary of the finding shows.
    return {
        "title": _text(item, "Title") or item["Name"][:200],
        "breach_date": _text(item, "BreachDate", 40),
        "data_classes": list[JsonValue](data_classes),
        "exposes_credentials": any(c in CREDENTIAL_CLASSES for c in data_classes),
        "accounts": count if isinstance(count, int) and not isinstance(count, bool) else None,
        "name": item["Name"][:200],
        "domain": _text(item, "Domain"),
        "added_date": _text(item, "AddedDate", 40),
        "flags": [flag[2:] for flag in FLAGS if item.get(flag) is True],
    }


def trusted(item: object) -> bool:
    """Whether HIBP treats a raw breach as genuine: not unverified, not fabricated."""
    if not isinstance(item, dict):
        return False
    return item.get("IsVerified") is not False and item.get("IsFabricated") is not True


def catalog(body: object) -> dict[str, dict[str, JsonValue]]:
    """HIBP's breach list, by breach name."""
    if not isinstance(body, list):
        raise MalformedResponseError("HIBP returned JSON in an unexpected shape.", host=HOST)
    records = (breach_record(item) for item in body)
    return {str(record["name"]): record for record in records}
