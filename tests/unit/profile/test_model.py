"""Tests for the profile model helpers that read URLs."""

from __future__ import annotations

import pytest

from nos_eye.profile import model


@pytest.mark.parametrize("value", ["https://[my-site]", "http://[abc", "//[x"])
def test_text_that_is_not_a_url_is_dropped_without_an_error(value: str) -> None:
    assert model.web_url(value) is None
    assert model.username_in_url(value) is None


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/orgs/acme",
        "https://github.com/sponsors/jane",
        "https://twitter.com/intent/user",
        "https://t.me/joinchat/abc",
        "https://facebook.com/profile.php?id=1",
        "https://instagram.com/p/abc123",
        "https://x.com/i/flow",
        "https://dev.to/t/python",
        "https://huggingface.co/datasets/foo",
        "https://gitlab.com/groups/acme",
        "https://keybase.io/team/acme",
        "https://github.com/sample-user/some-repository",
    ],
)
def test_a_service_page_is_not_read_as_a_username(url: str) -> None:
    assert model.username_in_url(url) is None


@pytest.mark.parametrize(
    ("url", "name"),
    [
        ("https://github.com/sample-user", "sample-user"),
        ("https://github.com/sample-user/", "sample-user"),
        ("https://www.reddit.com/user/sample-user/comments", "sample-user"),
        ("https://social.example/@sample", "sample"),
    ],
)
def test_a_profile_url_still_gives_its_username(url: str, name: str) -> None:
    assert model.username_in_url(url) == name
