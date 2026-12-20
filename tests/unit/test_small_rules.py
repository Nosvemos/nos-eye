"""Rules of the small building blocks: input limits, site and dork definitions, report links."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sites import make_site

from nos_eye.dorks.schema import Dork, DorkFileError, load_dorks
from nos_eye.net.errors import TargetRejectedError
from nos_eye.net.guard import is_public_ip, parse_target, require_public
from nos_eye.normalize import (
    NormalizationError,
    normalize_domain,
    normalize_email,
    normalize_username,
)
from nos_eye.report.html import is_web_url, link
from nos_eye.username.schema import SiteList, load_sites, save_sites

# --- input limits ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domain",
    [
        "xn--zz.example",  # not a valid encoded label
        "exa\u0378mple.example",  # a code point that is not assigned
    ],
)
def test_domain_with_a_bad_international_label_is_refused(domain: str) -> None:
    with pytest.raises(NormalizationError):
        normalize_domain(domain)


def test_email_with_a_local_part_over_64_characters_is_refused() -> None:
    with pytest.raises(NormalizationError, match="longer than 64"):
        normalize_email("a" * 65 + "@example.com")
    assert normalize_email("a" * 64 + "@example.com").startswith("a" * 64)


def test_username_that_is_too_long_is_refused() -> None:
    with pytest.raises(NormalizationError, match="too long"):
        normalize_username("a" * 500)


# --- what the gateway may connect to --------------------------------------------------------


def test_teredo_address_is_not_public() -> None:
    assert not is_public_ip(ipaddress.ip_address("2001:0:4136:e378:8000:63bf:3fff:fdd2"))


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("https://[::1", "not valid"),
        ("https://exa mple.example/", "not valid"),
    ],
)
def test_address_that_cannot_be_read_is_refused(url: str, message: str) -> None:
    with pytest.raises(TargetRejectedError, match=message):
        parse_target(url, frozenset())


def test_host_without_an_address_is_refused() -> None:
    with pytest.raises(TargetRejectedError, match="has no addresses") as refused:
        require_public("empty.example", [])
    assert refused.value.host == "empty.example"


# --- site definitions -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"found": {"status": [200], "body_any": [""]}}, "Signal strings must not be empty"),
        ({"blocked_body_any": ["captcha", ""]}, "blocked markers must not be empty"),
        ({"profile_url": "https://user:secret@social.example/{username}"}, "credentials"),
    ],
)
def test_site_definition_that_breaks_a_rule_is_refused(
    overrides: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        make_site(**overrides)


def test_site_list_with_one_id_twice_is_refused() -> None:
    bundled = load_sites()
    with pytest.raises(ValidationError, match="Duplicate site id: social"):
        SiteList(
            version=bundled.version,
            attribution=bundled.attribution,
            sites=(make_site(), make_site(profile_url="https://other.example/{username}")),
        )


def test_saved_site_list_reads_back_the_same(tmp_path: Path) -> None:
    bundled = load_sites()
    sites = SiteList(version=bundled.version, attribution=bundled.attribution, sites=(make_site(),))
    target = tmp_path / "sites.json"
    save_sites(sites, target)
    assert load_sites(target) == sites
    assert target.read_text(encoding="utf-8").endswith("\n")


# --- dork definitions -----------------------------------------------------------------------


def dork(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "id": "test",
        "title": "Test",
        "category": "documents",
        "requires": ["domain"],
        "query": "site:{domain} filetype:pdf",
        "why": "Because.",
    }
    values.update(overrides)
    return values


@pytest.mark.parametrize(
    "query", ["site:{domain} )filetype:pdf(", "site:{domain} (filetype:pdf", "site:{domain} )"]
)
def test_dork_with_unbalanced_parentheses_is_refused(query: str) -> None:
    with pytest.raises(ValidationError, match="unbalanced parentheses"):
        Dork.model_validate(dork(query=query))


def test_dork_file_that_cannot_be_read_is_reported_by_name(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    with pytest.raises(DorkFileError, match=r"cannot read .*missing\.yaml"):
        load_dorks([missing])


def test_one_dork_id_in_two_files_is_reported(tmp_path: Path) -> None:
    entry = (
        "- id: same-id\n  title: Test\n  category: documents\n  requires: [domain]\n"
        '  query: "site:{domain}"\n  why: Because.\n'
    )
    first, second = tmp_path / "a.yaml", tmp_path / "b.yaml"
    first.write_text(entry, encoding="utf-8")
    second.write_text(entry, encoding="utf-8")
    with pytest.raises(DorkFileError, match="duplicate dork id: same-id"):
        load_dorks([first, second])
    loaded = load_dorks([first])
    assert loaded.get("same-id") is not None
    assert loaded.get("other-id") is None


# --- links in the HTML report ---------------------------------------------------------------


@pytest.mark.parametrize("value", [None, 42, ["https://example.com/"], "https://[::1/"])
def test_value_that_is_not_a_web_address_is_never_a_link(value: object) -> None:
    assert not is_web_url(value)
    assert "<a " not in str(link(value))
