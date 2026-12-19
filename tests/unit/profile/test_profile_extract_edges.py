"""Extraction schemes that are written wrong, and values that are not what a scheme expects."""

from __future__ import annotations

from typing import Any

import pytest

from nos_eye.profile.extract import _scheme, extract, normalize


def scheme(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "name": "Social API",
        "hints": ["social.example"],
        "flags": ['"profile"'],
        "mode": "json",
        "pattern": r"^({.+})$",
        "fields": {"username": ["profile", "nick"], "followers": ["profile", "fans"]},
    }
    raw.update(overrides)
    return raw


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"mode": "xpath"}, "unknown extractor mode 'xpath'"),
        ({"fields": {"username": "profile.nick"}}, "bad path for 'username'"),
        ({"fields": {"username": ["profile", True]}}, "bad path for 'username'"),
        ({"mode": "regex", "fields": {"username": ["profile"]}}, "bad group for 'username'"),
    ],
)
def test_scheme_that_is_written_wrong_is_refused(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _scheme(scheme(**overrides))


def test_path_can_step_into_a_list() -> None:
    reader = _scheme(
        scheme(
            fields={
                "username": ["profile", "nick"],
                "fullname": ["profile", "names", 0],
                "location": ["profile", "names", -1],
                "bio": ["profile", "names", 5],
            }
        )
    )
    page = '{"profile": {"nick": "sample_user", "names": ["Sample Person", "Exampleville"]}}'
    found = extract("https://social.example/u/sample_user", page, [reader])
    assert found is not None
    assert found.fields == {
        "username": "sample_user",
        "fullname": "Sample Person",
        "location": "Exampleville",
    }


def test_json_inside_an_html_attribute_is_unescaped() -> None:
    reader = _scheme(scheme(pattern=r'data-state="([^"]+)"', flags=["data-state"]))
    page = '<div data-state="{&quot;profile&quot;: {&quot;nick&quot;: &quot;sample_user&quot;, &quot;fans&quot;: 3}}"></div>'  # noqa: E501
    found = extract("https://social.example/u/sample_user", page, [reader])
    assert found is not None
    assert found.fields == {"username": "sample_user", "followers": 3}


def test_block_that_is_not_json_reads_nothing() -> None:
    reader = _scheme(scheme(pattern=r'data-state="([^"]+)"', flags=["data-state"]))
    page = '<div data-state="&quot;profile&quot; is loading"></div>'
    assert extract("https://social.example/u/sample_user", page, [reader]) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [(12, 12), (" 40 ", 40), ("1.2k", None), (-3, None), (True, None), (4.5, None)],
)
def test_counts_are_kept_only_when_they_are_whole_numbers(value: object, expected: object) -> None:
    fields, _ = normalize({"username": "sample_user", "followers": value})
    assert fields.get("followers") == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [(True, True), ("Yes", True), ("1", True), ("false", False), (" no ", False)],
)
def test_flags_are_read_from_words(value: object, expected: bool) -> None:
    fields, _ = normalize({"verified": value, "is_private": value})
    assert fields["verified"] is expected
    assert fields["is_private"] is expected


def test_value_that_is_not_a_flag_is_dropped() -> None:
    fields, _ = normalize({"username": "sample_user", "verified": "maybe", "is_banned": 7})
    assert fields == {"username": "sample_user"}


def test_other_names_for_a_field_are_kept_under_the_usual_name() -> None:
    fields, links = normalize(
        {
            "posts_count": "8",
            "blog_url": "https://blog.example/",
            "company": "Example <b>Works</b>",
            "country": "Exampleland",
        }
    )
    assert fields["posts"] == 8
    assert fields["website"] == "https://blog.example/"
    assert fields["company"] == "Example Works"
    assert fields["country"] == "Exampleland"
    assert [(link.url, link.verified) for link in links] == [("https://blog.example/", False)]


def test_creation_time_in_milliseconds_is_read_as_a_date() -> None:
    fields, _ = normalize({"created_at": 1_600_000_000_000})
    assert fields["created_at"] == "2020-09-13T12:26:40+00:00"


def test_handle_that_cannot_be_an_account_name_is_not_a_lead() -> None:
    _, links = normalize({"twitter_username": "not a handle!"})
    assert links == ()
