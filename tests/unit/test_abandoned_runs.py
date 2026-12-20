"""A run whose process died is closed as interrupted, not left running forever."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from fakes import FakeClock
from typer.testing import CliRunner

from nos_eye import cli, service
from nos_eye.process import process_alive
from nos_eye.store import db

runner = CliRunner()
GONE = 4_000_000  # Above the largest process ID Linux hands out by default.


@pytest.fixture
def connection(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = db.open_database(tmp_path / "runs.db")
    yield connection
    connection.close()


def running_run(connection: sqlite3.Connection, owner: dict[str, int] | None) -> int:
    clock = FakeClock()
    with db.transaction(connection):
        case = service.create_case(connection, name="Own", purpose="self-audit", now=clock.now())
        run = db.insert_run(
            connection,
            case.id,
            started_at=clock.now(),
            options={"kind": "domain", "target": "example.com"},
            summary=owner,
        )
    return run.id


def status(connection: sqlite3.Connection, run_id: int) -> str:
    run = db.get_run(connection, run_id)
    assert run is not None
    return run.status


def test_this_process_is_alive_and_a_finished_one_is_not() -> None:
    assert process_alive(os.getpid())
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()
    assert not process_alive(child.pid)
    assert not process_alive(0)
    assert not process_alive(-1)


def test_a_run_whose_process_is_gone_is_closed_as_interrupted(
    connection: sqlite3.Connection,
) -> None:
    run_id = running_run(connection, {"pid": GONE})
    clock = FakeClock()
    closed = service.close_abandoned_runs(connection, clock.now(), alive=lambda pid: False)
    assert closed == 1
    run = db.get_run(connection, run_id)
    assert run is not None
    assert run.status == service.RunStatus.INTERRUPTED
    assert run.finished_at == clock.now()
    assert "stopped before the scan finished" in str(run.summary["error"])
    assert "pid" not in run.summary


def test_a_run_whose_process_is_alive_is_left_alone(connection: sqlite3.Connection) -> None:
    run_id = running_run(connection, {"pid": os.getpid()})
    assert service.close_abandoned_runs(connection, FakeClock().now()) == 0
    assert status(connection, run_id) == service.RunStatus.RUNNING


def test_a_running_run_without_an_owner_is_closed(connection: sqlite3.Connection) -> None:
    # Written by a version that did not record the process: nothing can still be running it.
    run_id = running_run(connection, None)
    assert service.close_abandoned_runs(connection, FakeClock().now()) == 1
    assert status(connection, run_id) == service.RunStatus.INTERRUPTED


def test_a_finished_run_is_never_touched(connection: sqlite3.Connection) -> None:
    run_id = running_run(connection, {"pid": GONE})
    clock = FakeClock()
    with db.transaction(connection):
        db.finish_run(connection, run_id, finished_at=clock.now(), status="completed")
    assert service.close_abandoned_runs(connection, clock.now(), alive=lambda pid: False) == 0
    assert status(connection, run_id) == service.RunStatus.COMPLETED


def test_any_command_closes_an_abandoned_run(tmp_path: Path) -> None:
    path = tmp_path / "cli.db"
    connection = db.open_database(path)
    try:
        run_id = running_run(connection, {"pid": GONE})
    finally:
        connection.close()
    result = runner.invoke(cli.app, ["--db", str(path), "case", "list"])
    assert result.exit_code == 0, result.output
    connection = db.open_database(path)
    try:
        assert status(connection, run_id) == service.RunStatus.INTERRUPTED
    finally:
        connection.close()
