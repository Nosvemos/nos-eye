"""`nos-eye sites`: the username sites by id, as `scan username --sites` takes them."""

from __future__ import annotations

import json
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from nos_eye import cli, service
from nos_eye.models import Outcome
from nos_eye.store import db
from nos_eye.username.checker import SOURCE_PREFIX
from nos_eye.username.schema import load_sites

runner = CliRunner()


def run(db_path: Path, *args: str, code: int = 0) -> Any:
    result = runner.invoke(cli.app, ["--db", str(db_path), "sites", *args], env={"COLUMNS": "200"})
    assert result.exit_code == code, result.output
    return result


def listed(db_path: Path, *args: str) -> list[dict[str, Any]]:
    sites: list[dict[str, Any]] = json.loads(run(db_path, "--json", *args).stdout)["sites"]
    return sites


def test_lists_every_site_id_in_order(tmp_path: Path) -> None:
    sites = listed(tmp_path / "x.db")
    ids = [site["id"] for site in sites]
    assert ids == sorted(site.id for site in load_sites().sites)
    assert set(sites[0]) == {"id", "name", "category", "state", "checked_at", "note", "recent"}


def test_state_filter(tmp_path: Path) -> None:
    site_list = load_sites()
    for state in ("verified", "unverified", "failed"):
        sites = listed(tmp_path / "x.db", "--state", state)
        assert {site["state"] for site in sites} <= {state}
        assert len(sites) == sum(1 for site in site_list.sites if site.health.state == state)


def test_unknown_state_is_refused(tmp_path: Path) -> None:
    run(tmp_path / "x.db", "--state", "maybe", code=2)


def test_search_matches_id_or_name(tmp_path: Path) -> None:
    first = load_sites().sites[0]
    sites = listed(tmp_path / "x.db", "--search", first.name.upper())
    assert first.id in {site["id"] for site in sites}
    assert listed(tmp_path / "x.db", "--search", "no-site-has-this-name") == []


def test_table_names_the_ids_and_how_to_use_them(tmp_path: Path) -> None:
    first = load_sites().sites[0]
    output = run(tmp_path / "x.db").stdout
    assert first.id in output
    assert "--sites" in output


def test_recent_outcomes_come_from_the_database(tmp_path: Path) -> None:
    path = tmp_path / "x.db"
    site = load_sites().sites[0]
    now = datetime.now(UTC)
    with closing(db.open_database(path)) as connection:
        case = service.create_case(connection, name="c", purpose="t", now=now)
        run_ = db.insert_run(connection, case.id, started_at=now, options={})
        db.insert_source_call(
            connection,
            run_id=run_.id,
            source=f"{SOURCE_PREFIX}{site.id}",
            host="example.com",
            status=200,
            outcome=Outcome.FOUND,
            duration_ms=5,
            from_cache=False,
            at=now,
        )
    sites = {row["id"]: row for row in listed(path)}
    assert sites[site.id]["recent"] == {"found": 1}


def test_does_not_create_a_database(tmp_path: Path) -> None:
    path = tmp_path / "missing.db"
    run(path)
    assert not path.exists()


def test_sources_mark_the_authorization_gated_breach_checks(tmp_path: Path) -> None:
    result = runner.invoke(
        cli.app, ["--db", str(tmp_path / "x.db"), "sources", "--json"], env={"COLUMNS": "200"}
    )
    rows = {row["name"]: row for row in json.loads(result.stdout)["sources"]}
    assert rows["hibp-domain"]["needs_authorization"] is True
    assert rows["hibp-stealer"]["needs_authorization"] is True
    assert rows["hibp-catalog"]["needs_authorization"] is False
    assert rows["hibp-catalog"]["status"] == "ready"
    table = runner.invoke(
        cli.app, ["--db", str(tmp_path / "x.db"), "sources"], env={"COLUMNS": "200"}
    ).stdout
    assert "(authorized only)" in table
    assert "nos-eye sites" in table
