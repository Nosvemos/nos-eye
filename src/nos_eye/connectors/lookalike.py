"""Lookalike domains: registered names one typo away from a domain.

Typosquatting and phishing domains copy a brand's name with one small change.
This connector builds those names itself (a character left out, doubled,
swapped, replaced by a neighbouring key or a lookalike character, a hyphen
added, a vowel changed, or a different top-level domain) and asks the local DNS
resolver whether each one has name servers. Nothing is sent to the domain's
own servers or to the lookalikes' web servers.

A registered lookalike is not proof of abuse: the owner may have registered it
to protect the brand, or it may be an unrelated name. The finding says only
that the name is registered, with its addresses and mail servers.

Lookups that fail are reported as an error, never as "not registered".
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Iterable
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
    ref,
)
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.dns import DnsError, NameNotFoundError
from nos_eye.net.errors import GatewayError
from nos_eye.net.limiter import Rate

# The most names one domain is checked against; each costs one DNS query.
MAX_CANDIDATES = 250
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
VOWELS = "aeiou"
TLDS = ("com", "net", "org", "info", "biz", "co", "io", "online", "shop", "xyz")
# Neighbouring keys on a QWERTY keyboard.
KEYBOARD = {
    "1": "2q",
    "2": "13wq",
    "3": "24ew",
    "4": "35re",
    "5": "46tr",
    "6": "57yt",
    "7": "68uy",
    "8": "79iu",
    "9": "80oi",
    "0": "9po",
    "q": "12wa",
    "w": "23qeas",
    "e": "34wrsd",
    "r": "45etdf",
    "t": "56ryfg",
    "y": "67tugh",
    "u": "78yihj",
    "i": "89uojk",
    "o": "90ipkl",
    "p": "0ol",
    "a": "qwsz",
    "s": "weadzx",
    "d": "ersfxc",
    "f": "rtdgcv",
    "g": "tyfhvb",
    "h": "yugjbn",
    "j": "uihknm",
    "k": "iojlm",
    "l": "opk",
    "z": "asx",
    "x": "zsdc",
    "c": "xdfv",
    "v": "cfgb",
    "b": "vghn",
    "n": "bhjm",
    "m": "njk",
}
# ASCII strings that read like others in many fonts.
HOMOGLYPHS = (
    ("o", "0"),
    ("0", "o"),
    ("l", "1"),
    ("1", "l"),
    ("i", "1"),
    ("i", "l"),
    ("l", "i"),
    ("m", "rn"),
    ("rn", "m"),
    ("w", "vv"),
    ("vv", "w"),
    ("d", "cl"),
    ("cl", "d"),
    ("s", "5"),
    ("e", "3"),
    ("a", "4"),
)


def _omission(label: str) -> set[str]:
    return {label[:i] + label[i + 1 :] for i in range(len(label))}


def _repetition(label: str) -> set[str]:
    return {label[: i + 1] + label[i:] for i in range(len(label)) if label[i] != "-"}


def _transposition(label: str) -> set[str]:
    return {
        label[:i] + label[i + 1] + label[i] + label[i + 2 :]
        for i in range(len(label) - 1)
        if label[i] != label[i + 1]
    }


def _replacement(label: str) -> set[str]:
    return {
        label[:i] + key + label[i + 1 :]
        for i, char in enumerate(label)
        for key in KEYBOARD.get(char, "")
    }


def _homoglyph(label: str) -> set[str]:
    names: set[str] = set()
    for old, new in HOMOGLYPHS:
        start = label.find(old)
        while start != -1:
            names.add(label[:start] + new + label[start + len(old) :])
            start = label.find(old, start + 1)
    return names


def _hyphenation(label: str) -> set[str]:
    return {label[:i] + "-" + label[i:] for i in range(1, len(label))}


def _vowel_swap(label: str) -> set[str]:
    return {
        label[:i] + vowel + label[i + 1 :]
        for i, char in enumerate(label)
        if char in VOWELS
        for vowel in VOWELS
        if vowel != char
    }


TECHNIQUES = (
    ("omission", _omission),
    ("transposition", _transposition),
    ("homoglyph", _homoglyph),
    ("repetition", _repetition),
    ("hyphenation", _hyphenation),
    ("vowel_swap", _vowel_swap),
    ("replacement", _replacement),
)


def _valid(label: str) -> bool:
    # A label with "--" in the third and fourth places is reserved (IDNA).
    return bool(LABEL.fullmatch(label)) and label[2:4] != "--"


def lookalikes(domain: str) -> list[tuple[str, str]]:
    """Lookalike names of a domain and the technique that made each, most likely first.

    The first label is changed; the rest of the name is kept. A different
    top-level domain is tried only for a name with two labels. Names already in
    IDNA form (``xn--``) are not changed.
    """
    label, _, suffix = domain.partition(".")
    if not suffix or not _valid(label) or label.startswith("xn--"):
        return []
    seen = {domain}
    names: list[tuple[str, str]] = []
    if "." not in suffix:
        for tld in TLDS:
            name = f"{label}.{tld}"
            if name not in seen:
                seen.add(name)
                names.append((name, "tld_swap"))
    for technique, make in TECHNIQUES:
        for candidate in sorted(make(label)):
            name = f"{candidate}.{suffix}"
            if _valid(candidate) and name not in seen:
                seen.add(name)
                names.append((name, technique))
    return names


class LookalikeConnector(Connector):
    meta = ConnectorMeta(
        name="lookalike",
        accepts=frozenset({EntityType.DOMAIN}),
        produces=frozenset({EntityType.DOMAIN}),
        hosts=frozenset(),
        rate=Rate(20, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="allowed",
        terms_url=None,
        terms_checked_on=date(2026, 12, 19),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        domain = entity.normalized
        candidates = lookalikes(domain)
        if not candidates:
            yield Result(
                Outcome.SKIPPED,
                message="nos-eye builds lookalikes only for plain ASCII domain names.",
            )
            return
        checked = candidates[:MAX_CANDIDATES]
        findings: list[NewFinding] = []
        failed: list[str] = []
        stopped: GatewayError | None = None
        tried = 0
        for name, technique in checked:
            try:
                servers = await ctx.dns.query(name, "NS", audit_host=name)
            except NameNotFoundError:
                tried += 1
                continue
            except DnsError:
                tried += 1
                failed.append(name)
                continue
            except GatewayError as error:
                # The scan's request budget ran out: keep what was found so far.
                stopped = error
                break
            tried += 1
            if not servers:
                continue
            data: dict[str, JsonValue] = {
                "domain": name,
                "technique": technique,
                "name_servers": list[JsonValue](sorted(_names(servers))),
            }
            for rdtype, key in (("A", "addresses"), ("MX", "mail_servers")):
                try:
                    records = await ctx.dns.query(name, rdtype, audit_host=name)
                except DnsError:
                    records = []
                except GatewayError as error:
                    stopped = stopped or error
                    records = []
                if rdtype == "MX":
                    records = _names(record.split()[-1] for record in records if record.strip())
                data[key] = list[JsonValue](sorted(records))
            findings.append(
                NewFinding(
                    subject=ref(entity),
                    kind="lookalike_domain",
                    data=data,
                    evidence_url=None,
                    fetched_at=ctx.clock.now(),
                    confidence=Confidence.CONFIRMED,
                    confidence_reason=(
                        "The name has name servers, so it is registered. A registered "
                        "lookalike may belong to the brand owner or be unrelated."
                    ),
                    links=_link(name),
                )
            )
            if stopped is not None:
                break
        skipped = len(candidates) - len(checked)
        note = f" {skipped} less likely names were not checked." if skipped else ""
        if findings:
            yield Result(Outcome.FOUND, tuple(findings), message=note.strip() or None)
        if stopped is not None:
            yield Result(
                stopped.outcome,
                message=f"Only {tried} of {len(checked)} lookalike names were checked. {stopped}",
            )
        elif failed:
            yield Result(
                Outcome.ERROR,
                message=f"The NS lookup failed for {len(failed)} of {len(checked)} names.",
            )
        elif not findings:
            yield Result(
                Outcome.NOT_FOUND,
                message=f"None of {len(checked)} lookalike names is registered.{note}",
            )


def _names(records: Iterable[str]) -> list[str]:
    return sorted({record.lower().rstrip(".") for record in records})


def _link(name: str) -> tuple[Link, ...]:
    target = EntityRef.maybe(EntityType.DOMAIN, name)
    return () if target is None else (Link("lookalike_domain", target),)
