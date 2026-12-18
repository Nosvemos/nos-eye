"""Dork schema, rendering, and injection checks."""

from __future__ import annotations

import pytest

from nos_eye.dorks.render import (
    SEARCH_ENGINES,
    VariableError,
    check_value,
    operators_in,
    render,
    search_links,
)
from nos_eye.dorks.schema import Dork, DorkFileError, load_dorks, parse_dorks


def dork(**overrides: object) -> Dork:
    values: dict[str, object] = {
        "id": "test",
        "title": "Test",
        "category": "documents",
        "requires": ["domain"],
        "query": "site:{domain} filetype:pdf",
        "why": "Because.",
    }
    values.update(overrides)
    return Dork.model_validate(values)


def test_shipped_set_has_at_least_30_valid_dorks() -> None:
    dorks = load_dorks()
    assert len(dorks.dorks) >= 100
    authorized = [d for d in dorks.dorks if d.scope == "authorized"]
    assert authorized
    assert all("domain" in d.requires for d in authorized)


def test_render_fills_checked_values() -> None:
    assert render(dork(), {"domain": "Example.COM"}) == "site:example.com filetype:pdf"


def test_internationalized_domain_is_rendered_as_ascii() -> None:
    name = "b" + chr(0xFC) + "cher.example"
    assert render(dork(), {"domain": name}) == "site:xn--bcher-kva.example filetype:pdf"


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("domain", 'example.com" OR site:evil.example'),
        ("domain", "example.com OR site:evil.example"),
        ("domain", "example.com site:evil.example"),
        ("domain", "-example.com"),
        ("domain", "example.com)"),
        ("username", "-site:evil.example"),
        ("username", 'name" OR "x'),
        ("username", "name OR x"),
        ("username", "name:x"),
        ("username", "name(x)"),
        ("username", "na*me"),
        ("organization", 'Acme" OR site:evil.example "'),
        ("organization", "Acme OR Evil"),
        ("organization", "Acme site:evil.example"),
        ("organization", "-Acme"),
        ("organization", "Acme\nsite:x"),
        ("email", 'a"@example.com'),
        ("email", "a@example.com OR b@example.com"),
        ("email", "a@example.com site:evil.example"),
        ("email", "-a@example.com"),
    ],
)
def test_injection_is_rejected(kind: str, value: str) -> None:
    with pytest.raises(VariableError):
        check_value(kind, value)


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        ("username", "@Sample_User", "sample_user"),
        ("username", "first.last-1", "first.last-1"),
        ("organization", "Example  Widgets & Co.", "example widgets & co."),
        ("email", "Someone@Example.com", "someone@example.com"),
    ],
)
def test_ordinary_values_pass(kind: str, value: str, expected: str) -> None:
    assert check_value(kind, value) == expected


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"query": "site:{domain} {username}"}, "requires"),
        ({"query": "site:{domian}"}, "unknown variables"),
        ({"requires": ["organization"], "query": "{organization} report"}, "inside quotes"),
        ({"requires": ["email"], "query": "{email}"}, "inside quotes"),
        ({"query": 'site:{domain} "open'}, "quotes"),
        ({"query": "site:{domain} (a OR b"}, "parentheses"),
        ({"query": "site:{domain} }{"}, "brace"),
        ({"requires": ["username"], "query": '"{username}"', "scope": "authorized"}, "authorized"),
        ({"id": "Bad Id"}, "ids"),
    ],
)
def test_invalid_templates_are_rejected(overrides: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        dork(**overrides)


def test_bad_yaml_and_duplicates_are_reported() -> None:
    with pytest.raises(DorkFileError, match="list"):
        parse_dorks("id: x")
    with pytest.raises(DorkFileError, match="entry 1"):
        parse_dorks("- id: x\n  title: T\n")
    with pytest.raises(DorkFileError, match="YAML"):
        parse_dorks("- [unclosed")


def test_yaml_is_loaded_safely() -> None:
    with pytest.raises(DorkFileError):
        parse_dorks("- !!python/object/apply:os.system ['echo hi']")


def test_search_links_encode_the_query() -> None:
    links = search_links('site:example.com "a b" & c')
    assert set(links) == set(SEARCH_ENGINES)
    assert links["google"] == ("https://www.google.com/search?q=site%3Aexample.com+%22a+b%22+%26+c")
    assert links["yandex"] == ("https://yandex.com/search/?text=site%3Aexample.com+%22a+b%22+%26+c")
    assert all(url.startswith("https://") for url in links.values())


def test_operators_are_detected_outside_quotes() -> None:
    used = operators_in('site:example.com -site:www.example.com "inurl:x" (a OR b)')
    assert used == {"site:", "-", '"', "OR", "()"}


def test_every_bundled_dork_renders_for_sample_values() -> None:
    values = {
        "domain": "example.com",
        "username": "example_user",
        "email": "someone@example.com",
        "organization": "Example Org",
    }
    for item in load_dorks().dorks:
        query = render(item, values)
        assert "{" not in query and "}" not in query, item.id
        assert operators_in(query) is not None


def test_exposure_dorks_need_authorization() -> None:
    for item in load_dorks().dorks:
        if item.category == "exposure":
            assert item.scope == "authorized", item.id
