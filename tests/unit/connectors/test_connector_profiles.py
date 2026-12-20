"""Profile API connectors: the five cases of PLAN.md section 14 for each source.

Every response here is invented. Names are sample names, sites are example hosts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
import respx
from scanning import ConnectorHarness, make_entity, pinned

from nos_eye.connectors.base import EntityRef, Link
from nos_eye.connectors.profiles import (
    BlueskyConnector,
    ChessComConnector,
    CodebergConnector,
    CodeforcesConnector,
    DevToConnector,
    HuggingFaceConnector,
    KeybaseConnector,
    LichessConnector,
    MastodonConnector,
    ProfileApiConnector,
    WikipediaConnector,
)
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.errors import BlockedError, MalformedResponseError, RequestTimeoutError


@dataclass
class Case:
    connector: type[ProfileApiConnector]
    host: str
    path: str
    username: str
    found: Any
    profile_url: str
    fields: dict[str, Any]
    missing: tuple[int, Any]
    malformed: list[Any]
    links: list[tuple[str, bool]] = field(default_factory=list)
    proven: list[Link] = field(default_factory=list)


CASES = [
    Case(
        KeybaseConnector,
        "keybase.io",
        "/_/api/1.0/user/lookup.json",
        "sample_kb",
        {
            "status": {"code": 0, "name": "OK"},
            "them": [
                {
                    "id": "abc123",
                    "basics": {"username": "sample_kb", "ctime": 1500000000},
                    "profile": {"full_name": "Sample Person", "bio": "Invented bio"},
                    "proofs_summary": {
                        "all": [
                            {
                                "proof_type": "github",
                                "nametag": "sample-gh",
                                "state": 1,
                                "service_url": "https://github.com/sample-gh",
                            },
                            {
                                "proof_type": "dns",
                                "nametag": "sample.example",
                                "state": 1,
                                "service_url": "dns://sample.example",
                            },
                            {
                                "proof_type": "generic_web_site",
                                "nametag": "blog.example",
                                "state": 1,
                                "service_url": "https://blog.example",
                            },
                            {
                                "proof_type": "twitter",
                                "nametag": "revoked_one",
                                "state": 2,
                                "service_url": "https://twitter.com/revoked_one",
                            },
                        ]
                    },
                }
            ],
        },
        "https://keybase.io/sample_kb",
        {
            "uid": "abc123",
            "username": "sample_kb",
            "fullname": "Sample Person",
            "bio": "Invented bio",
            "created_at": "2017-07-14T02:40:00+00:00",
        },
        (200, {"status": {"code": 0, "name": "OK"}, "them": [None]}),
        [[], {"status": {"code": 0}, "them": "x"}, {"status": {"code": 0}, "them": [{}]}],
        [("https://blog.example", True), ("https://github.com/sample-gh", True)],
        [
            Link("proven_username", EntityRef.of(EntityType.USERNAME, "sample-gh")),
            Link("proven_domain", EntityRef.of(EntityType.DOMAIN, "blog.example")),
            Link("proven_domain", EntityRef.of(EntityType.DOMAIN, "sample.example")),
        ],
    ),
    Case(
        BlueskyConnector,
        "public.api.bsky.app",
        "/xrpc/app.bsky.actor.getProfile",
        "sample.example",
        {
            "did": "did:plc:sample",
            "handle": "sample.example",
            "displayName": "Sample",
            "description": "Invented",
            "followersCount": 2,
            "followsCount": 1,
            "createdAt": "2024-01-01T00:00:00.000Z",
        },
        "https://bsky.app/profile/sample.example",
        {
            "uid": "did:plc:sample",
            "username": "sample.example",
            "fullname": "Sample",
            "bio": "Invented",
            "followers": 2,
            "following": 1,
            "created_at": "2024-01-01T00:00:00+00:00",
        },
        (400, {"error": "InvalidRequest", "message": "Profile not found"}),
        [[], {"handle": "sample.example"}, {"did": "did:plc:x", "handle": "other.example"}],
        [("https://sample.example", True)],
        [Link("proven_domain", EntityRef.of(EntityType.DOMAIN, "sample.example"))],
    ),
    Case(
        MastodonConnector,
        "mastodon.social",
        "/api/v1/accounts/lookup",
        "sample_m",
        {
            "id": "1001",
            "username": "sample_m",
            "display_name": "Sample",
            "note": "<p>Invented &amp; short</p>",
            "url": "https://mastodon.social/@sample_m",
            "followers_count": 5,
            "following_count": 6,
            "statuses_count": 7,
            "created_at": "2022-11-01T00:00:00.000Z",
            "fields": [
                {
                    "name": "Code",
                    "value": '<a href="https://github.com/sample-gh" rel="me">github</a>',
                    "verified_at": "2023-01-01T00:00:00.000+00:00",
                },
                {"name": "Blog", "value": "blog.example", "verified_at": None},
            ],
        },
        "https://mastodon.social/@sample_m",
        {
            "uid": "1001",
            "username": "sample_m",
            "fullname": "Sample",
            "bio": "Invented & short",
            "followers": 5,
            "following": 6,
            "posts": 7,
            "created_at": "2022-11-01T00:00:00+00:00",
        },
        (404, {"error": "Record not found"}),
        [[], {"username": "someone_else"}],
        [("https://blog.example", False), ("https://github.com/sample-gh", True)],
        [Link("proven_username", EntityRef.of(EntityType.USERNAME, "sample-gh"))],
    ),
    Case(
        DevToConnector,
        "dev.to",
        "/api/users/by_username",
        "sample_dev",
        {
            "id": 42,
            "username": "sample_dev",
            "name": "Sample",
            "summary": "Invented",
            "github_username": "sample-gh",
            "twitter_username": None,
            "joined_at": "Jan 1, 2020",
        },
        "https://dev.to/sample_dev",
        {"uid": "42", "username": "sample_dev", "fullname": "Sample", "bio": "Invented"},
        (404, {"error": "not found", "status": 404}),
        [[], {"username": None}],
        [("https://github.com/sample-gh", False)],
    ),
    Case(
        WikipediaConnector,
        "en.wikipedia.org",
        "/w/api.php",
        "Sample_wiki",
        {
            "batchcomplete": True,
            "query": {
                "users": [
                    {
                        "userid": 77,
                        "name": "Sample wiki",
                        "editcount": 12,
                        "registration": "2010-02-03T04:05:06Z",
                        "groups": ["*", "user", "autoconfirmed"],
                    }
                ]
            },
        },
        "https://en.wikipedia.org/wiki/User:Sample_wiki",
        {
            "uid": "77",
            "username": "Sample wiki",
            "posts": 12,
            "created_at": "2010-02-03T04:05:06+00:00",
            "groups": ["autoconfirmed", "user"],
        },
        (200, {"query": {"users": [{"name": "Sample wiki", "missing": True}]}}),
        [[], {"query": {"users": []}}, {"query": {"users": [{"name": "Other"}]}}],
    ),
    Case(
        HuggingFaceConnector,
        "huggingface.co",
        "/api/users/sample-hf/overview",
        "sample-hf",
        {
            "_id": "hf1",
            "user": "sample-hf",
            "fullname": "Sample",
            "numFollowers": 1,
            "createdAt": "2023-03-03T00:00:00.000Z",
        },
        "https://huggingface.co/sample-hf",
        {
            "uid": "hf1",
            "username": "sample-hf",
            "fullname": "Sample",
            "followers": 1,
            "created_at": "2023-03-03T00:00:00+00:00",
        },
        (404, {"error": "User not found"}),
        [[], {"user": "other"}],
    ),
    Case(
        ChessComConnector,
        "api.chess.com",
        "/pub/player/samplechess",
        "SampleChess",
        {
            "player_id": 9,
            "username": "samplechess",
            "url": "https://www.chess.com/member/SampleChess",
            "joined": 1600000000,
            "followers": 3,
            "verified": False,
        },
        "https://www.chess.com/member/SampleChess",
        {
            "uid": "9",
            "username": "samplechess",
            "followers": 3,
            "verified": False,
            "created_at": "2020-09-13T12:26:40+00:00",
        },
        (404, {"code": 0, "message": "User not found"}),
        [[], {"username": "other"}],
    ),
    Case(
        LichessConnector,
        "lichess.org",
        "/api/user/sample_li",
        "sample_li",
        {
            "id": "sample_li",
            "username": "Sample_Li",
            "createdAt": 1600000000000,
            "profile": {"bio": "Invented", "links": "https://blog.example\nnot a link"},
        },
        "https://lichess.org/@/Sample_Li",
        {
            "uid": "sample_li",
            "username": "Sample_Li",
            "bio": "Invented",
            "created_at": "2020-09-13T12:26:40+00:00",
        },
        (404, {"error": "Not found"}),
        [[], {"username": "other"}],
        [("https://blog.example", False)],
    ),
    Case(
        CodeforcesConnector,
        "codeforces.com",
        "/api/user.info",
        "sample_cf",
        {
            "status": "OK",
            "result": [
                {
                    "handle": "sample_cf",
                    "firstName": "Sample",
                    "lastName": "Person",
                    "country": "Exampleland",
                    "rating": 1500,
                    "friendOfCount": 4,
                    "registrationTimeSeconds": 1500000000,
                }
            ],
        },
        "https://codeforces.com/profile/sample_cf",
        {
            "username": "sample_cf",
            "fullname": "Sample Person",
            "location": "Exampleland",
            "followers": 4,
            "rating": 1500,
            "created_at": "2017-07-14T02:40:00+00:00",
        },
        (400, {"status": "FAILED", "comment": "handles: User with handle sample_cf not found"}),
        [[], {"status": "FAILED"}, {"status": "OK", "result": [{"handle": "other"}]}],
    ),
    Case(
        CodebergConnector,
        "codeberg.org",
        "/api/v1/users/sample_cb",
        "sample_cb",
        {
            "id": 31,
            "login": "sample_cb",
            "full_name": "Sample",
            "email": "sample_cb@noreply.codeberg.org",
            "description": "Invented",
            "website": "https://blog.example",
            "location": "",
            "avatar_url": "https://codeberg.org/avatars/abc",
            "followers_count": 2,
            "following_count": 3,
            "created": "2021-05-06T07:08:09+02:00",
        },
        "https://codeberg.org/sample_cb",
        {
            "uid": "31",
            "username": "sample_cb",
            "fullname": "Sample",
            "bio": "Invented",
            "website": "https://blog.example",
            "image": "https://codeberg.org/avatars/abc",
            "followers": 2,
            "following": 3,
            "created_at": "2021-05-06T05:08:09+00:00",
        },
        (404, {"message": "user redirect does not exist [name: sample_cb]"}),
        [[], {"login": "someone_else"}],
        [("https://blog.example", False)],
    ),
]
IDS = [case.connector.meta.name for case in CASES]


def route(mock: respx.MockRouter, case: Case) -> respx.Route:
    return mock.get(scheme="https", host=pinned(case.host), path=case.path)


def run(case: Case, username: str | None = None) -> list[Any]:
    entity = make_entity(EntityType.USERNAME, username or case.username)
    return ConnectorHarness().run(case.connector(), entity)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_normal_response(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(json=case.found)
        [result] = run(case)
    assert result.outcome is Outcome.FOUND
    profile, *rest = result.findings
    assert profile.kind == "profile"
    assert profile.confidence is Confidence.CONFIRMED
    assert profile.evidence_url == case.profile_url
    expected = {"site": case.connector.site, "url": case.profile_url, **case.fields}
    if case.links:
        expected["links"] = sorted(url for url, _ in case.links)
    actual = dict(profile.data)
    if "links" in actual:
        actual["links"] = sorted(actual["links"])
    assert actual == expected
    assert Link("has_account", EntityRef.of(EntityType.ACCOUNT, case.profile_url)) in profile.links
    linked = [f for f in rest if f.kind == "linked_account"]
    assert sorted((f.data["url"], f.data["verified"]) for f in linked) == sorted(case.links)
    for finding in linked:
        verified = finding.data["verified"]
        assert finding.confidence is (Confidence.CONFIRMED if verified else Confidence.WEAK)
    proven = [f for f in rest if f.kind == "proven_identity"]
    if case.proven:
        [identity] = proven
        assert sorted(identity.links, key=repr) == sorted(case.proven, key=repr)
    else:
        assert not proven


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_missing_account_is_not_found(case: Case) -> None:
    status, body = case.missing
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(status, json=body)
        [result] = run(case)
    assert result.outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_rate_limited_is_blocked(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(429)
        with pytest.raises(BlockedError):
            run(case)


@pytest.mark.parametrize(
    ("case", "body"),
    [(case, body) for case in CASES for body in [b"<html></html>", *case.malformed]],
)
def test_malformed_response(case: Case, body: Any) -> None:
    with respx.mock(assert_all_called=False) as mock:
        if isinstance(body, bytes):
            route(mock, case).respond(200, content=body)
        else:
            route(mock, case).respond(200, json=body)
        with pytest.raises(MalformedResponseError):
            run(case)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_timeout(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run(case)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_name_the_site_cannot_have_is_skipped(case: Case) -> None:
    with respx.mock(assert_all_called=False) as mock:
        sent = mock.get(scheme="https", host=pinned(case.host))
        [result] = run(case, "bad/name")
    assert result.outcome is Outcome.SKIPPED
    assert not sent.called


def test_profile_text_drops_phone_numbers() -> None:
    case = CASES[2]
    body = {**case.found, "note": "Call me on +1 (555) 010-0000 any time"}
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(json=body)
        [result] = run(case)
    assert result.findings[0].data["bio"] == "Call me on [number removed] any time"


def test_keybase_old_not_found_status_is_not_found() -> None:
    case = CASES[0]
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(json={"status": {"code": 205, "name": "NOT_FOUND"}})
        [result] = run(case)
    assert result.outcome is Outcome.NOT_FOUND


def test_disabled_lichess_account_is_not_found() -> None:
    case = CASES[7]
    with respx.mock(assert_all_called=False) as mock:
        route(mock, case).respond(
            json={"id": "sample_li", "username": "sample_li", "disabled": True}
        )
        [result] = run(case)
    assert result.outcome is Outcome.NOT_FOUND


def test_dev_looks_the_name_up_by_username_not_by_id() -> None:
    # The Forem API reads /api/users/<value> as a numeric id, so a name sent there
    # is answered 404 although the account exists.
    assert DevToConnector().request("sample_dev") == (
        "https://dev.to/api/users/by_username",
        {"url": "sample_dev"},
    )
