"""Phase 4 acceptance through the command line, with every site mocked.

A username scan checks verified sites and GitHub, reports found accounts with
their evidence, and never reports a blocked site as `not_found`. Random
usernames produce no `found` result.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import AsyncIterator
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import respx
from fakes import FakeClock
from scanning import pinned, scan_lookup, source_resolver
from sites import make_site
from typer.testing import CliRunner, Result

from nos_eye import cli
from nos_eye.connectors.base import Connector, ConnectorMeta, Context
from nos_eye.connectors.base import Result as SourceResult
from nos_eye.connectors.registry import builtin_connectors
from nos_eye.models import Entity, EntityType, Outcome
from nos_eye.net.limiter import Rate
from nos_eye.username.checker import random_username
from nos_eye.username.schema import SiteList

runner = CliRunner()

SOCIAL = make_site()
BLOG = make_site(
    id="blog",
    name="Blog",
    profile_url="https://{username}.blog.example/",
    known_username="known",
)
GUARDED = make_site(
    id="guarded", name="Guarded", profile_url="https://api.social.example/people/{username}"
)
DRAFT = make_site(
    id="draft",
    name="Draft",
    profile_url="https://social.example/draft/{username}",
    health={"state": "unverified"},
)
BROKEN = make_site(
    id="broken",
    name="Broken",
    profile_url="https://social.example/broken/{username}",
    health={"state": "failed"},
)
SITES = SiteList(attribution="test", sites=(SOCIAL, BLOG, GUARDED, DRAFT, BROKEN))


class NeedsKey(Connector):
    meta = ConnectorMeta(
        name="keyed",
        accepts=frozenset({EntityType.USERNAME}),
        produces=frozenset(),
        hosts=frozenset({"api.social.example"}),
        rate=Rate(1, per_seconds=1),
        api_key_env="KEYED_TOKEN",
        key_required=True,
        storage="allowed",
        commercial_use="unverified",
        terms_url=None,
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[SourceResult]:
        yield SourceResult(Outcome.NOT_FOUND)


@pytest.fixture
def keys() -> dict[str, str]:
    return {}


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch, keys: dict[str, str]) -> None:
    def environment() -> cli.ScanEnvironment:
        connectors = builtin_connectors()
        connectors["keyed"] = NeedsKey()
        return cli.ScanEnvironment(
            resolver=source_resolver(),
            lookup=scan_lookup(),
            clock=FakeClock(),
            connectors=connectors,
            keys=keys,
            sites=SITES,
        )

    monkeypatch.setattr(cli, "scan_environment", environment)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "cli.db"


def create_case(db_path: Path) -> int:
    result = runner.invoke(
        cli.app, ["--db", str(db_path), "case", "create", "Name check", "--purpose", "test"]
    )
    assert result.exit_code == 0, result.output
    with sqlite3.connect(db_path) as raw:
        return int(raw.execute("SELECT max(id) FROM cases").fetchone()[0])


def routes(mock: respx.MockRouter, owner: str = "sample") -> dict[str, Any]:
    social = pinned("social.example")
    taken = mock.get(scheme="https", host=social, path=f"/u/{owner}").respond(
        200, text='{"profile": true}'
    )
    social_other = mock.get(scheme="https", host=social).respond(404)
    mock.get(scheme="https", host=pinned(f"{owner}.blog.example")).respond(200, text='"profile"')
    mock.get(scheme="https", host=pinned("api.social.example")).respond(403, text="Forbidden")
    github = mock.get(scheme="https", host=pinned("api.github.com")).respond(
        404, json={"message": "Not Found"}
    )
    gitlab = mock.get(scheme="https", host=pinned("gitlab.com")).respond(json=[])
    hackernews = mock.get(scheme="https", host=pinned("hacker-news.firebaseio.com")).respond(
        content=b"null", headers={"Content-Type": "application/json"}
    )
    return {
        "taken": taken,
        "social": social_other,
        "github": github,
        "gitlab": gitlab,
        "hackernews": hackernews,
    }


def scan(
    db_path: Path, value: str, *extra: str, out: Path | None = None
) -> tuple[Result, dict[str, Any], dict[str, Any]]:
    case_id = create_case(db_path)
    args: list[str] = ["--db", str(db_path), "scan", "username", value, "--case", str(case_id)]
    args.extend(extra)
    report_path = out or db_path.with_name("report.json")
    args += ["--out", str(report_path)]
    with respx.mock(assert_all_called=False) as mock:
        called = routes(mock)
        result = runner.invoke(cli.app, args)
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {}
    return result, report, called


def statuses(report: dict[str, Any]) -> dict[str, str]:
    return {source["name"]: source["status"] for source in report["sources"]}


def test_found_accounts_have_evidence_and_blocked_is_not_not_found(db_path: Path) -> None:
    result, report, _ = scan(db_path, "sample")
    assert result.exit_code == 3, result.output
    found = statuses(report)
    assert found["site:social"] == "found"
    assert found["site:blog"] == "found"
    assert found["site:guarded"] == "blocked"
    assert found["github"] == "not_found"
    assert found["gitlab"] == "not_found"
    assert found["hackernews"] == "not_found"
    assert found["keyed"] == "skipped"
    assert "site:draft" not in found and "site:broken" not in found

    urls = {account["url"] for account in report["accounts"]}
    assert urls == {"https://social.example/u/sample", "https://sample.blog.example/"}
    for account in report["accounts"]:
        assert account["confidence"] == "likely"
        assert "same person" in account["confidence_reason"]
        assert account["fetched_at"]

    not_checked = {item["name"]: item for item in report["not_checked"]}
    assert not_checked["site:guarded"]["status"] == "blocked"
    assert "403" in " ".join(not_checked["site:guarded"]["reasons"])
    assert not_checked["keyed"]["reasons"] == ["Set KEYED_TOKEN to use keyed."]

    assert "Accounts using this name" in result.output
    assert "guarded (blocked)" in result.output
    assert "Sites checked: 3" in result.output


@pytest.mark.parametrize("attempt", range(5))
def test_random_usernames_are_never_found(db_path: Path, attempt: int) -> None:
    name = random_username()
    result, report, _ = scan(db_path, name, "--sites", "social,github")
    assert result.exit_code == 0, result.output
    assert report["accounts"] == []
    assert set(statuses(report).values()) == {"not_found"}


def test_the_blocked_site_stays_blocked_with_any_name(db_path: Path) -> None:
    _, report, _ = scan(db_path, random_username(), "--sites", "guarded")
    assert statuses(report) == {"site:guarded": "blocked"}
    assert report["run"]["status"] == "partial"


def test_unverified_sites_need_all_sites(db_path: Path) -> None:
    _, report, _ = scan(db_path, "sample", "--all-sites")
    found = statuses(report)
    assert "site:draft" in found
    assert "site:broken" not in found


def test_unknown_site_id_is_a_usage_error(db_path: Path) -> None:
    result, _, _ = scan(db_path, "sample", "--sites", "nowhere")
    assert result.exit_code == 2


@pytest.mark.parametrize(
    ("named", "reason"),
    [("broken", "failed their last check"), ("social,broken", "failed their last check")],
)
def test_a_failed_site_named_with_sites_is_refused_by_name(
    db_path: Path, named: str, reason: str
) -> None:
    result, report, called = scan(db_path, "sample", "--sites", named)
    assert result.exit_code == 2
    assert reason in result.output and "broken" in result.output
    assert not report and not any(route.called for route in called.values())


def test_a_username_made_of_dots_is_an_input_error(db_path: Path) -> None:
    result, report, called = scan(db_path, "..")
    assert result.exit_code == 2
    assert not report and not any(route.called for route in called.values())


def test_invalid_username_is_an_input_error(db_path: Path) -> None:
    result, _, called = scan(db_path, "a/b c")
    assert result.exit_code in (1, 2)
    assert not called["taken"].called


class TestKeys:
    @pytest.fixture
    def keys(self) -> dict[str, str]:
        return {"GITHUB_TOKEN": "test-token-not-real", "KEYED_TOKEN": "test-key"}

    def test_keys_from_the_environment_reach_the_source(self, db_path: Path) -> None:
        _, report, called = scan(db_path, "sample", "--sites", "github,keyed")
        request = called["github"].calls.last.request
        assert request.headers["authorization"] == "Bearer test-token-not-real"
        assert statuses(report)["keyed"] == "not_found"


def test_domain_scans_do_not_check_usernames(db_path: Path) -> None:
    from scanning import scan_routes

    case_id = create_case(db_path)
    with respx.mock(assert_all_called=False) as mock:
        scan_routes(mock)
        github = mock.get(scheme="https", host=pinned("api.github.com")).respond(404)
        result = runner.invoke(
            cli.app, ["--db", str(db_path), "scan", "domain", "example.com", "--case", str(case_id)]
        )
    assert result.exit_code in (0, 3), result.output
    assert not github.called


def test_api_keys_are_read_from_named_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "test-token-not-real")
    monkeypatch.delenv("KEYED_TOKEN", raising=False)
    connectors: dict[str, Connector] = {**builtin_connectors(), "keyed": NeedsKey()}
    assert cli.api_keys(connectors) == {"GITHUB_TOKEN": "test-token-not-real"}


def test_gitlab_and_hacker_news_accounts_are_listed(db_path: Path) -> None:
    case_id = create_case(db_path)
    out = db_path.with_name("api.json")
    args = ["--db", str(db_path), "scan", "username", "sample", "--case", str(case_id)]
    args += ["--sites", "gitlab,hackernews", "--out", str(out)]
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("gitlab.com")).respond(
            json=[
                {
                    "id": 7,
                    "username": "sample",
                    "web_url": "https://gitlab.com/sample",
                    "state": "active",
                }
            ]
        )
        mock.get(scheme="https", host=pinned("hacker-news.firebaseio.com")).respond(
            json={"id": "sample", "created": 1700000000, "karma": 3}
        )
        result = runner.invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    sites = {account["site"] for account in report["accounts"]}
    assert sites == {"GitLab", "Hacker News"}
