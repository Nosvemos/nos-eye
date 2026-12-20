"""Tests for entity normalization.

Non-ASCII letters are written as code points so this file stays ASCII.
"""

from __future__ import annotations

import pytest

from nos_eye.models import EntityType
from nos_eye.normalize import NormalizationError, normalize, strip_control_characters

U_UMLAUT = chr(0x00FC)
CAPITAL_U_UMLAUT = chr(0x00DC)
SHARP_S = chr(0x00DF)
IDEOGRAPHIC_FULL_STOP = chr(0x3002)
FULLWIDTH_A = chr(0xFF21)

SAME_ENTITY_SPELLINGS: list[tuple[EntityType, list[str], str]] = [
    (
        EntityType.DOMAIN,
        ["example.com", "Example.COM", "example.com.", "  EXAMPLE.com.  "],
        "example.com",
    ),
    (
        EntityType.DOMAIN,
        [
            f"b{U_UMLAUT}cher.example",
            f"B{CAPITAL_U_UMLAUT}CHER.example.",
            "xn--bcher-kva.example",
            "XN--BCHER-KVA.EXAMPLE",
            f"b{U_UMLAUT}cher{IDEOGRAPHIC_FULL_STOP}example",
        ],
        "xn--bcher-kva.example",
    ),
    (
        EntityType.HOST,
        ["WWW.Example.com.", "www.example.com"],
        "www.example.com",
    ),
    (
        EntityType.HOST,
        ["_DMARC.example.com", "_dmarc.example.com."],
        "_dmarc.example.com",
    ),
    (
        EntityType.IP,
        ["192.0.2.1", " 192.0.2.1 ", "::ffff:192.0.2.1", "[::FFFF:192.0.2.1]"],
        "192.0.2.1",
    ),
    (
        EntityType.IP,
        [
            "2001:db8::1",
            "2001:DB8::1",
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "2001:db8:0:0:0:0:0:1",
            "[2001:db8::1]",
        ],
        "2001:db8::1",
    ),
    (
        EntityType.EMAIL,
        ["Someone@Example.COM", "someone@example.com.", " someone@EXAMPLE.com "],
        "someone@example.com",
    ),
    (
        EntityType.EMAIL,
        [f"someone@b{U_UMLAUT}cher.example", "someone@xn--bcher-kva.example"],
        "someone@xn--bcher-kva.example",
    ),
    (EntityType.USERNAME, ["Sample", "sample", "@sample", " SAMPLE "], "sample"),
    (EntityType.ASN, ["AS64500", "as64500", "64500", " AS 64500 "], "AS64500"),
    (
        EntityType.CERTIFICATE,
        [
            "AB" * 32,
            "ab" * 32,
            ":".join(["AB"] * 32),
            " ".join(["ab"] * 32),
        ],
        "ab" * 32,
    ),
    (
        EntityType.ORGANIZATION,
        ["Example Corp", "  example   CORP ", "EXAMPLE CORP"],
        "example corp",
    ),
    (
        EntityType.URL,
        [
            "https://Example.COM/Path?q=1",
            "HTTPS://example.com:443/Path?q=1",
            "https://example.com./Path?q=1#section",
        ],
        "https://example.com/Path?q=1",
    ),
    (
        EntityType.URL,
        ["http://example.com", "http://EXAMPLE.com:80/", "http://example.com/"],
        "http://example.com/",
    ),
    (
        EntityType.URL,
        ["http://[2001:DB8::1]:8080/a", "http://[2001:db8:0:0::1]:8080/a"],
        "http://[2001:db8::1]:8080/a",
    ),
    (
        EntityType.ACCOUNT,
        ["https://GitHub.com/sample", "https://github.com:443/sample#top"],
        "https://github.com/sample",
    ),
]


@pytest.mark.parametrize(
    ("entity_type", "spellings", "expected"),
    SAME_ENTITY_SPELLINGS,
    ids=[f"{case[0].value}-{case[2]}" for case in SAME_ENTITY_SPELLINGS],
)
def test_spellings_of_same_entity_normalize_to_one_value(
    entity_type: EntityType, spellings: list[str], expected: str
) -> None:
    assert {normalize(entity_type, spelling) for spelling in spellings} == {expected}


def test_idna_2008_keeps_sharp_s() -> None:
    # IDNA 2003 would map this to "fass.example", which is a different domain.
    assert normalize(EntityType.DOMAIN, f"fa{SHARP_S}.example") == "xn--fa-hia.example"


def test_fullwidth_letters_are_mapped() -> None:
    assert normalize(EntityType.DOMAIN, f"{FULLWIDTH_A}.example") == "a.example"


def test_url_with_path_case_is_preserved() -> None:
    assert normalize(EntityType.URL, "https://example.com/A") != normalize(
        EntityType.URL, "https://example.com/a"
    )


def test_ipv4_and_ipv6_stay_distinct() -> None:
    assert normalize(EntityType.IP, "192.0.2.1") != normalize(EntityType.IP, "2001:db8::1")


INVALID_VALUES: list[tuple[EntityType, str]] = [
    (EntityType.DOMAIN, ""),
    (EntityType.DOMAIN, "   "),
    (EntityType.DOMAIN, "."),
    (EntityType.DOMAIN, "example..com"),
    (EntityType.DOMAIN, "-example.com"),
    (EntityType.DOMAIN, "example-.com"),
    (EntityType.DOMAIN, "exa mple.com"),
    (EntityType.DOMAIN, "a" * 64 + ".com"),
    (EntityType.DOMAIN, ".".join(["a" * 60] * 5)),
    (EntityType.DOMAIN, "example.com/path"),
    (EntityType.DOMAIN, "*.example.com"),
    (EntityType.DOMAIN, "192.0.2.1"),
    (EntityType.DOMAIN, "xn--invalid-.example"),
    (EntityType.IP, "999.0.0.1"),
    (EntityType.IP, "010.0.0.1"),
    (EntityType.IP, "fe80::1%eth0"),
    (EntityType.IP, "example.com"),
    (EntityType.EMAIL, "no-at-sign.example.com"),
    (EntityType.EMAIL, "@example.com"),
    (EntityType.EMAIL, "someone@"),
    (EntityType.EMAIL, "some one@example.com"),
    (EntityType.EMAIL, "a@b@example.com"),
    (EntityType.USERNAME, ""),
    (EntityType.USERNAME, "@"),
    (EntityType.USERNAME, "two words"),
    (EntityType.USERNAME, "tab\there"),
    (EntityType.ASN, "AS"),
    (EntityType.ASN, "AS0"),
    (EntityType.ASN, "AS4294967296"),
    (EntityType.ASN, "ASX1"),
    (EntityType.CERTIFICATE, "abc"),
    (EntityType.CERTIFICATE, "zz" * 32),
    (EntityType.ORGANIZATION, "   "),
    (EntityType.URL, "ftp://example.com/"),
    (EntityType.URL, "javascript:alert(1)"),
    (EntityType.URL, "https://"),
    (EntityType.URL, "https://user:secret@example.com/"),
    (EntityType.URL, "https://example.com:99999/"),
    (EntityType.ACCOUNT, "not a url"),
]


@pytest.mark.parametrize(
    ("entity_type", "value"),
    INVALID_VALUES,
    ids=[f"{case[0].value}-{case[1]!r}" for case in INVALID_VALUES],
)
def test_invalid_values_are_rejected(entity_type: EntityType, value: str) -> None:
    with pytest.raises(NormalizationError):
        normalize(entity_type, value)


def test_control_characters_are_rejected() -> None:
    with pytest.raises(NormalizationError):
        normalize(EntityType.ORGANIZATION, "Example\x1b[31m Corp")


@pytest.mark.parametrize("value", [".", "..", "...", "@.."])
def test_a_username_of_dots_only_is_rejected(value: str) -> None:
    # In a profile URL "." and ".." lead to the site itself, which answers 200.
    with pytest.raises(NormalizationError):
        normalize(EntityType.USERNAME, value)
    assert normalize(EntityType.USERNAME, "a.b") == "a.b"


@pytest.mark.parametrize("mark", ["\u200e", "\u200f", "\u061c", "\u2028", "\u2029", "\u202e"])
def test_direction_marks_and_line_separators_are_rejected(mark: str) -> None:
    with pytest.raises(NormalizationError):
        normalize(EntityType.ORGANIZATION, f"Example{mark} Corp")


def test_shown_text_keeps_words_apart_and_loses_control_characters() -> None:
    assert strip_control_characters("a\nb\tc\r\nd") == "a b c  d"
    assert strip_control_characters("v=spf1\u2028-all") == "v=spf1 -all"
    assert strip_control_characters("red\x1b[31m\u200f\u202e!") == "red[31m!"
