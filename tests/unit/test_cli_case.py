"""Tests for the case, scope, and purge commands."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from nos_eye.cli import app
from nos_eye.models import EntityType
from nos_eye.store import db

runner = CliRunner()


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "cli.db"


def run(db_path: Path, args: Sequence[str], input: str | None = None) -> Result:
    return runner.invoke(app, ["--db", str(db_path), *args], input=input)


def create_case(db_path: Path, name: str = "My own domain") -> int:
    result = run(db_path, ["case", "create", name, "--purpose", "self-audit"])
    assert result.exit_code == 0, result.output
    with sqlite3.connect(db_path) as raw:
        row = raw.execute("SELECT max(id) FROM cases").fetchone()
    return int(row[0])


def insert_raw_case(db_path: Path, name: str, expires_at: datetime) -> int:
    connection = db.open_database(db_path)
    case = db.insert_case(
        connection,
        name=name,
        purpose="self-audit",
        authorization_note=None,
        created_at=expires_at - timedelta(days=90),
        expires_at=expires_at,
    )
    connection.close()
    return case.id


# --- case create ----------------------------------------------------------------


def test_case_create_stores_case_with_default_retention(db_path: Path) -> None:
    before = datetime.now(UTC).replace(microsecond=0)

    result = run(db_path, ["case", "create", "My own domain", "--purpose", "self-audit"])

    assert result.exit_code == 0, result.output
    assert "Created case 1" in result.stdout
    connection = db.open_database(db_path)
    (case,) = db.list_cases(connection)
    connection.close()
    assert case.name == "My own domain"
    assert case.purpose == "self-audit"
    assert case.authorization_note is None
    assert before <= case.created_at
    assert case.expires_at - case.created_at == timedelta(days=90)


def test_case_create_accepts_expiry_and_authorization_note(db_path: Path) -> None:
    result = run(
        db_path,
        [
            "case",
            "create",
            "Client test",
            "--purpose",
            "external surface review",
            "--expires",
            "30d",
            "--authorization-note",
            "Signed engagement letter",
        ],
    )

    assert result.exit_code == 0, result.output
    connection = db.open_database(db_path)
    (case,) = db.list_cases(connection)
    connection.close()
    assert case.expires_at - case.created_at == timedelta(days=30)
    assert case.authorization_note == "Signed engagement letter"


@pytest.mark.parametrize(
    "args",
    [
        ["case", "create", "No purpose"],
        ["case", "create", "Blank purpose", "--purpose", "   "],
        ["case", "create", "   ", "--purpose", "self-audit"],
        ["case", "create", "Bad expiry", "--purpose", "self-audit", "--expires", "soon"],
        ["case", "create", "Zero expiry", "--purpose", "self-audit", "--expires", "0d"],
        ["case", "create", "Escape\x1b[2J", "--purpose", "self-audit"],
    ],
)
def test_case_create_rejects_bad_input_as_usage_error(db_path: Path, args: list[str]) -> None:
    result = run(db_path, args)

    assert result.exit_code == 2, result.output


# --- case list ------------------------------------------------------------------


def test_case_list_shows_cases(db_path: Path) -> None:
    create_case(db_path, "First case")
    create_case(db_path, "Second case")

    result = run(db_path, ["case", "list"])

    assert result.exit_code == 0, result.output
    assert "First case" in result.stdout
    assert "Second case" in result.stdout


def test_case_list_on_empty_database(db_path: Path) -> None:
    result = run(db_path, ["case", "list"])

    assert result.exit_code == 0, result.output
    assert "No cases" in result.stdout


def test_output_strips_control_characters_and_markup(db_path: Path) -> None:
    # Written straight to the database to simulate untrusted stored text.
    case_id = insert_raw_case(
        db_path, "Evil\x1b[2J[red]name[/red]", datetime(2099, 1, 1, tzinfo=UTC)
    )

    result = run(db_path, ["case", "list"])

    assert result.exit_code == 0, result.output
    assert "\x1b" not in result.stdout
    assert "[red]name[/red]" in result.stdout
    assert str(case_id) in result.stdout


# --- case delete ----------------------------------------------------------------


def test_case_delete_with_yes_removes_everything(db_path: Path) -> None:
    case_id = create_case(db_path)
    assert run(db_path, ["scope", "add", str(case_id), "domain", "example.com"]).exit_code == 0

    result = run(db_path, ["case", "delete", str(case_id), "--yes"])

    assert result.exit_code == 0, result.output
    assert f"Deleted case {case_id}" in result.stdout
    with sqlite3.connect(db_path) as raw:
        assert raw.execute("SELECT count(*) FROM cases").fetchone()[0] == 0
        assert raw.execute("SELECT count(*) FROM case_scope").fetchone()[0] == 0


def test_case_delete_asks_and_can_be_cancelled(db_path: Path) -> None:
    case_id = create_case(db_path)

    result = run(db_path, ["case", "delete", str(case_id)], input="n\n")

    assert result.exit_code == 1
    with sqlite3.connect(db_path) as raw:
        assert raw.execute("SELECT count(*) FROM cases").fetchone()[0] == 1


def test_case_delete_confirmed_interactively(db_path: Path) -> None:
    case_id = create_case(db_path)

    result = run(db_path, ["case", "delete", str(case_id)], input="y\n")

    assert result.exit_code == 0, result.output
    with sqlite3.connect(db_path) as raw:
        assert raw.execute("SELECT count(*) FROM cases").fetchone()[0] == 0


def test_case_delete_missing_case_is_an_error(db_path: Path) -> None:
    result = run(db_path, ["case", "delete", "42", "--yes"])

    assert result.exit_code == 1
    assert "Case 42 does not exist" in result.stderr


# --- scope ----------------------------------------------------------------------


def test_scope_add_normalizes_and_lists(db_path: Path) -> None:
    case_id = create_case(db_path)

    added = run(db_path, ["scope", "add", str(case_id), "domain", "Example.COM.", "--authorized"])
    listed = run(db_path, ["scope", "list", str(case_id)])

    assert added.exit_code == 0, added.output
    assert "example.com" in added.stdout
    assert listed.exit_code == 0, listed.output
    assert "example.com" in listed.stdout
    assert "yes" in listed.stdout
    connection = db.open_database(db_path)
    (entry,) = db.list_scope(connection, case_id)
    connection.close()
    assert entry.kind is EntityType.DOMAIN
    assert entry.value == "example.com"
    assert entry.authorized is True


def test_scope_add_same_value_twice_keeps_one_entry(db_path: Path) -> None:
    case_id = create_case(db_path)

    run(db_path, ["scope", "add", str(case_id), "domain", "example.com"])
    run(db_path, ["scope", "add", str(case_id), "domain", "EXAMPLE.com.", "--authorized"])

    connection = db.open_database(db_path)
    entries = db.list_scope(connection, case_id)
    connection.close()
    assert [(e.value, e.authorized) for e in entries] == [("example.com", True)]


def test_scope_add_invalid_value_is_usage_error(db_path: Path) -> None:
    case_id = create_case(db_path)

    result = run(db_path, ["scope", "add", str(case_id), "domain", "not a domain"])

    assert result.exit_code == 2


def test_scope_add_unknown_kind_is_usage_error(db_path: Path) -> None:
    case_id = create_case(db_path)

    result = run(db_path, ["scope", "add", str(case_id), "planet", "earth"])

    assert result.exit_code == 2


def test_scope_add_to_missing_case_is_an_error(db_path: Path) -> None:
    result = run(db_path, ["scope", "add", "42", "domain", "example.com"])

    assert result.exit_code == 1
    assert "Case 42 does not exist" in result.stderr


# --- purge and the start-up report ---------------------------------------------------


def test_purge_expired_deletes_only_expired_cases(db_path: Path) -> None:
    insert_raw_case(db_path, "Old case", datetime(2000, 1, 1, tzinfo=UTC))
    keep_id = create_case(db_path, "Current case")

    result = run(db_path, ["purge", "--expired"])

    assert result.exit_code == 0, result.output
    assert "Deleted 1 expired case" in result.stdout
    connection = db.open_database(db_path)
    assert [case.id for case in db.list_cases(connection)] == [keep_id]
    connection.close()


def test_purge_without_expired_flag_is_usage_error(db_path: Path) -> None:
    insert_raw_case(db_path, "Old case", datetime(2000, 1, 1, tzinfo=UTC))

    result = run(db_path, ["purge"])

    assert result.exit_code == 2
    with sqlite3.connect(db_path) as raw:
        assert raw.execute("SELECT count(*) FROM cases").fetchone()[0] == 1


def test_expired_cases_are_reported_at_start(db_path: Path) -> None:
    insert_raw_case(db_path, "Old case", datetime(2000, 1, 1, tzinfo=UTC))

    result = run(db_path, ["case", "list"])

    assert result.exit_code == 0, result.output
    assert "1 expired case" in result.stderr
    assert "nos-eye purge --expired" in result.stderr


def test_no_report_when_nothing_expired(db_path: Path) -> None:
    create_case(db_path)

    result = run(db_path, ["case", "list"])

    assert "expired" not in result.stderr


def test_version_does_not_create_database(db_path: Path) -> None:
    result = run(db_path, ["--version"])

    assert result.exit_code == 0
    assert not db_path.exists()


def test_database_path_from_environment(tmp_path: Path) -> None:
    path = tmp_path / "from-env.db"

    result = runner.invoke(
        app,
        ["case", "create", "Env case", "--purpose", "self-audit"],
        env={"NOS_EYE_DB": str(path)},
    )

    assert result.exit_code == 0, result.output
    assert path.exists()


# --- case extend ----------------------------------------------------------------


def test_case_extend_keeps_an_expired_case_from_today(db_path: Path) -> None:
    case_id = insert_raw_case(db_path, "Old case", datetime(2000, 1, 1, tzinfo=UTC))
    before = datetime.now(UTC).replace(microsecond=0)

    result = run(db_path, ["case", "extend", str(case_id), "--expires", "30d"])

    assert result.exit_code == 0, result.output
    connection = db.open_database(db_path)
    case = db.get_case(connection, case_id)
    connection.close()
    assert case is not None
    assert case.expires_at >= before + timedelta(days=30)


def test_case_extend_never_shortens(db_path: Path) -> None:
    case_id = create_case(db_path)  # 90 days by default
    result = run(db_path, ["case", "extend", str(case_id), "--expires", "1d"])
    assert result.exit_code == 0, result.output
    connection = db.open_database(db_path)
    case = db.get_case(connection, case_id)
    connection.close()
    assert case is not None
    assert case.expires_at > datetime.now(UTC) + timedelta(days=80)


def test_scan_into_an_expired_case_is_refused(db_path: Path) -> None:
    case_id = insert_raw_case(db_path, "Old case", datetime(2000, 1, 1, tzinfo=UTC))

    result = run(db_path, ["scan", "domain", "example.com", "--case", str(case_id)])

    assert result.exit_code != 0
    assert "expired" in result.output
    with sqlite3.connect(db_path) as raw:
        assert raw.execute("SELECT count(*) FROM runs").fetchone()[0] == 0
