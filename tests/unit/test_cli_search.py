"""The search command: it reads stored data only and sends nothing anywhere."""

from __future__ import annotations

import json
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import respx
from typer.testing import CliRunner, Result

from nos_eye import cli
from nos_eye.models import Confidence, EntityType
from nos_eye.store import db

runner = CliRunner()
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    path = tmp_path / "search.db"
    with closing(db.open_database(path)) as connection:
        for name in ("One", "Two"):
            db.insert_case(
                connection,
                name=name,
                purpose="t",
                authorization_note=None,
                created_at=NOW,
                expires_at=NOW + timedelta(days=90),
            )
        domain = db.upsert_entity(connection, 1, EntityType.DOMAIN, "example.com", NOW)
        db.upsert_entity(connection, 2, EntityType.DOMAIN, "example.org", NOW)
        db.insert_finding(
            connection,
            case_id=1,
            entity_id=domain.id,
            run_id=None,
            source="crtsh",
            kind="certificate",
            data={"issuer": "Invented Test CA"},
            evidence_url=None,
            fetched_at=NOW,
            confidence=Confidence.CONFIRMED,
            confidence_reason="Logged certificate.",
        )
        connection.commit()
    return path


def search(db_path: Path, *args: str) -> Result:
    with respx.mock(assert_all_called=False) as mock:
        result = runner.invoke(cli.app, ["--db", str(db_path), "search", *args])
        assert not mock.calls
    return result


def test_search_prints_matches_from_every_case(db_path: Path) -> None:
    result = search(db_path, "example")
    assert result.exit_code == 0, result.output
    assert "example.com" in result.output
    assert "example.org" in result.output


def test_search_json_and_case_filter(db_path: Path) -> None:
    result = search(db_path, "invented test", "--case", "1", "--json")
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["entities"] == []
    assert [(f["case"], f["entity"], f["kind"]) for f in payload["findings"]] == [
        (1, "domain:example.com", "certificate")
    ]

    other = json.loads(search(db_path, "example", "--case", "2", "--json").output)
    assert [e["value"] for e in other["entities"]] == ["example.org"]


def test_search_rejects_short_text_and_unknown_cases(db_path: Path) -> None:
    assert search(db_path, "e").exit_code == 2
    assert search(db_path, "example", "--case", "9").exit_code != 0
