"""`nos-eye sources`: every source with its status, key, limits, and terms.

A key is only ever reported as set or not set; its value never appears.
"""

from __future__ import annotations

import json
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from nos_eye import cli, service
from nos_eye.connectors.registry import builtin_connectors
from nos_eye.dorks.providers import builtin_providers
from nos_eye.models import Outcome
from nos_eye.sources import format_rate
from nos_eye.store import db

runner = CliRunner()
SECRET = "do-not-print-this-key-1234"
KEYS = ("GITHUB_TOKEN", "GRAVATAR_API_KEY", "HIBP_API_KEY", "BRAVE_API_KEY", "MOJEEK_API_KEY")


@pytest.fixture(autouse=True)
def _no_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in KEYS:
        monkeypatch.delenv(name, raising=False)


def run(db_path: Path, *args: str) -> Any:
    result = runner.invoke(
        cli.app, ["--db", str(db_path), "sources", *args], env={"COLUMNS": "200"}
    )
    assert result.exit_code == 0, result.output
    return result


def rows(db_path: Path) -> dict[str, dict[str, Any]]:
    report = json.loads(run(db_path, "--json").stdout)
    return {row["name"]: row for row in report["sources"]}


def test_lists_every_connector_and_search_provider(tmp_path: Path) -> None:
    output = run(tmp_path / "x.db").stdout
    for name in [*builtin_connectors(), *builtin_providers()]:
        assert name in output
    listed = rows(tmp_path / "x.db")
    assert set(listed) == {*builtin_connectors(), *builtin_providers()}


def test_status_follows_the_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    listed = rows(tmp_path / "x.db")
    assert listed["dns"]["status"] == "ready"
    assert listed["dns"]["key"] == {"env": None, "required": False, "set": False}
    assert listed["hibp"]["status"] == "needs key"
    assert listed["github"]["status"] == "ready"
    assert listed["github"]["key"] == {"env": "GITHUB_TOKEN", "required": False, "set": False}

    monkeypatch.setenv("HIBP_API_KEY", SECRET)
    listed = rows(tmp_path / "x.db")
    assert listed["hibp"]["status"] == "ready"
    assert listed["hibp"]["key"]["set"] is True


def test_a_key_value_is_never_shown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in KEYS:
        monkeypatch.setenv(name, SECRET)
    table = run(tmp_path / "x.db").stdout
    as_json = run(tmp_path / "x.db", "--json").stdout
    assert SECRET not in table
    assert SECRET not in as_json
    assert "HIBP_API_KEY" in table


def test_a_blank_key_counts_as_not_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "  ")
    assert rows(tmp_path / "x.db")["hibp"]["status"] == "needs key"


def test_limits_and_terms_come_from_the_source_rules(tmp_path: Path) -> None:
    listed = rows(tmp_path / "x.db")
    crtsh = builtin_connectors()["crtsh"].meta
    assert listed["crtsh"]["rate"] == format_rate(crtsh.rate)
    assert listed["crtsh"]["storage"] == crtsh.storage
    assert listed["crtsh"]["commercial_use"] == crtsh.commercial_use
    assert listed["crtsh"]["terms_url"] == crtsh.terms_url
    assert listed["crtsh"]["terms_checked_on"] == crtsh.terms_checked_on.isoformat()
    assert listed["crtsh"]["accepts"] == ["domain"]
    assert listed["brave"]["kind"] == "search"


@pytest.mark.parametrize(
    ("requests", "seconds", "text"),
    [(10, 1, "10/second"), (5, 60, "5/minute"), (10, 3600, "10/hour"), (1, 6, "1 per 6 s")],
)
def test_format_rate(requests: int, seconds: float, text: str) -> None:
    from nos_eye.net.limiter import Rate

    assert format_rate(Rate(requests, per_seconds=seconds)) == text


def test_recent_outcomes_come_from_the_database(tmp_path: Path) -> None:
    path = tmp_path / "x.db"
    now = datetime.now(UTC)
    with closing(db.open_database(path)) as connection:
        case = service.create_case(connection, name="c", purpose="t", now=now)
        run_ = db.insert_run(connection, case.id, started_at=now, options={})
        for outcome, at in [
            (Outcome.FOUND, now),
            (Outcome.BLOCKED, now),
            (Outcome.BLOCKED, now - timedelta(hours=1)),
            (Outcome.ERROR, now - timedelta(days=30)),
        ]:
            db.insert_source_call(
                connection,
                run_id=run_.id,
                source="crtsh",
                host="crt.sh",
                status=200,
                outcome=outcome,
                duration_ms=5,
                from_cache=False,
                at=at,
            )
    listed = rows(path)
    assert listed["crtsh"]["recent"] == {"blocked": 2, "found": 1}
    assert listed["dns"]["recent"] == {}
    assert "2 blocked" in run(path).stdout
    wider = json.loads(run(path, "--json", "--days", "60").stdout)
    crtsh = next(row for row in wider["sources"] if row["name"] == "crtsh")
    assert crtsh["recent"] == {"blocked": 2, "error": 1, "found": 1}


def test_does_not_create_a_database(tmp_path: Path) -> None:
    path = tmp_path / "missing.db"
    run(path)
    assert not path.exists()


def test_shows_the_username_site_list(tmp_path: Path) -> None:
    report = json.loads(run(tmp_path / "x.db", "--json").stdout)
    sites = report["username_sites"]
    assert sites["total"] == sites["verified"] + sites["unverified"] + sites["failed"]
    assert sites["total"] > 0
    assert "Username site list" in run(tmp_path / "x.db").stdout


def test_every_source_rule_was_checked() -> None:
    from nos_eye.username.checker import SiteConnector
    from nos_eye.username.schema import load_sites

    metas = [connector.meta for connector in builtin_connectors().values()]
    metas += [provider.meta for provider in builtin_providers().values()]
    metas.append(SiteConnector(load_sites().sites[0]).meta)
    unchecked = [meta.name for meta in metas if meta.commercial_use == "unverified"]
    assert unchecked == []


@pytest.mark.parametrize(
    ("name", "commercial_use"),
    [("wayback", "forbidden"), ("gitlab", "allowed"), ("gravatar", "allowed")],
)
def test_published_commercial_rules(name: str, commercial_use: str) -> None:
    assert builtin_connectors()[name].meta.commercial_use == commercial_use


def test_gitlab_stays_under_the_anonymous_hourly_limit() -> None:
    rate = builtin_connectors()["gitlab"].meta.rate
    assert rate.requests * 3600 / rate.per_seconds <= 60


def test_site_answers_are_counted_under_their_source_name() -> None:
    from nos_eye import sources
    from nos_eye.username.checker import SOURCE_PREFIX
    from nos_eye.username.schema import load_sites

    site_list = load_sites()
    first, second = site_list.sites[0].id, site_list.sites[1].id
    recent = {
        f"{SOURCE_PREFIX}{first}": {"found": 1, "not_found": 2},
        f"{SOURCE_PREFIX}{second}": {"error": 1},
        "dns": {"found": 9},
    }
    summary = sources.site_summary(site_list, recent)
    assert summary["recent"] == {"error": 1, "found": 1, "not_found": 2}
