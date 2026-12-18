"""Profile extraction from pages a site check already fetched. All pages are invented."""

from __future__ import annotations

import re
from typing import Any

import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned
from sites import make_site

from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.profile import extract as extract_module
from nos_eye.profile.extract import Scheme, _scheme, extract, load_schemes
from nos_eye.username.checker import SiteConnector

JSON_SCHEME = _scheme(
    {
        "name": "Social API",
        "hints": ["social.example"],
        "flags": ['"profile"', '"nick"'],
        "mode": "json",
        "pattern": r"^({.+})$",
        "fields": {
            "uid": ["profile", "id"],
            "username": ["profile", "nick"],
            "fullname": ["profile", "display"],
            "followers": ["profile", "stats", "fans"],
            "created_at": ["profile", "joined"],
            "verified": ["profile", "badge"],
            "twitter_username": ["profile", "tw"],
            "secret": ["profile", "missing", 3],
        },
    }
)
REGEX_SCHEME = _scheme(
    {
        "name": "Social page",
        "hints": [],
        "flags": ["data-user"],
        "mode": "regex",
        "pattern": r'data-user="(?P<username>[^"]+)" data-name="(?P<fullname>[^"]+)"'
        r' data-fans="(?P<followers>\d+)"',
        "fields": {"username": "username", "fullname": "fullname", "followers": "followers"},
    }
)
PROFILE = (
    '{"profile": {"id": 77, "nick": "sample_user", "display": "Sample <b>Person</b>", '
    '"stats": {"fans": 12}, "joined": 1600000000, "badge": true, "tw": "@sample_tw"}}'
)


def test_json_scheme_reads_its_paths() -> None:
    found = extract("https://social.example/u/sample_user", PROFILE, [JSON_SCHEME])
    assert found is not None
    assert found.scheme == "Social API"
    assert found.fields == {
        "uid": "77",
        "username": "sample_user",
        "fullname": "Sample Person",
        "followers": 12,
        "created_at": "2020-09-13T12:26:40+00:00",
        "verified": True,
    }
    assert [link.url for link in found.links] == ["https://twitter.com/sample_tw"]
    assert not found.links[0].verified


def test_regex_scheme_reads_named_groups() -> None:
    page = '<div data-user="sample_user" data-name="Sample &amp; Co" data-fans="5"></div>'
    found = extract("https://other.example/sample_user", page, [REGEX_SCHEME])
    assert found is not None
    assert found.fields == {"username": "sample_user", "fullname": "Sample & Co", "followers": 5}


@pytest.mark.parametrize(
    ("url", "page"),
    [
        ("https://elsewhere.example/u/sample_user", PROFILE),
        ("https://social.example/u/sample_user", '{"profile": {"id": 1}}'),
        ("https://social.example/u/sample_user", '{"profile": {"nick": "x"}} trailing'),
        ("https://social.example/u/sample_user", '"profile" "nick" not json'),
    ],
)
def test_scheme_that_does_not_apply_reads_nothing(url: str, page: str) -> None:
    assert extract(url, page, [JSON_SCHEME]) is None


def test_name_alone_is_not_a_profile() -> None:
    page = '{"profile": {"nick": "sample_user"}}'
    assert extract("https://social.example/u/sample_user", page, [JSON_SCHEME]) is None


def test_phone_numbers_in_text_are_removed() -> None:
    page = '<i data-user="sample_user" data-name="Call +1 555 010 0000" data-fans="1"></i>'
    found = extract("https://social.example/", page, [REGEX_SCHEME])
    assert found is not None
    assert found.fields["fullname"] == "Call [number removed]"


def test_bundled_schemes_load_and_keep_no_personal_fields() -> None:
    schemes = load_schemes()
    assert len(schemes) > 50
    banned = re.compile(r"phone|address|birth|gender|sex|password|cookie|token", re.I)
    for scheme in schemes:
        assert scheme.flags, scheme.name
        assert not [name for name in scheme.fields if banned.search(name)], scheme.name


def run_site(monkeypatch: pytest.MonkeyPatch, schemes: list[Scheme], body: str) -> list[Any]:
    monkeypatch.setattr(extract_module, "load_schemes", lambda: tuple(schemes))
    site = make_site(found={"status": [200], "body_any": ['"profile"']})
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("social.example"), path="/u/sample_user").respond(
            200, text=body
        )
        return ConnectorHarness().run(
            SiteConnector(site), make_entity(EntityType.USERNAME, "sample_user")
        )


def test_found_page_adds_a_profile_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    account, profile = run_site(monkeypatch, [JSON_SCHEME], PROFILE)
    assert account.findings[0].kind == "account"
    assert profile.outcome is Outcome.FOUND
    summary, linked = profile.findings
    assert summary.kind == "profile"
    assert summary.data["site"] == "Social"
    assert summary.data["fullname"] == "Sample Person"
    assert summary.evidence_url == "https://social.example/u/sample_user"
    assert summary.confidence is Confidence.LIKELY
    assert "Social API scheme" in summary.confidence_reason
    assert linked.kind == "linked_account"
    assert linked.confidence is Confidence.WEAK


def test_found_page_without_a_scheme_adds_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    results = run_site(monkeypatch, [REGEX_SCHEME], PROFILE)
    assert [result.findings[0].kind for result in results] == ["account"]
