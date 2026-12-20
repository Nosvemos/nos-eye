"""Changes between two runs of the same target.

A finding missing from the newer run counts as gone only if its source
answered in that run without failures. Otherwise it is "not rechecked": a
blocked or skipped source is never read as the data having disappeared.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from nos_eye import cli, service
from nos_eye.changes import pick_runs, run_changes
from nos_eye.models import Confidence, EntityType, Outcome, Run
from nos_eye.store import db

runner = CliRunner()
START = datetime(2026, 12, 1, tzinfo=UTC)


class Builder:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.c = connection
        self.case = service.create_case(connection, name="c", purpose="t", now=START)
        self.clock = START

    def run(
        self, target: str = "example.com", kind: str = "domain", status: str = "completed"
    ) -> Run:
        self.clock += timedelta(days=1)
        run = db.insert_run(
            self.c,
            self.case.id,
            started_at=self.clock,
            options={"kind": kind, "target": target},
            status="running",
        )
        return db.finish_run(self.c, run.id, finished_at=self.clock, status=status)

    def finding(
        self,
        run: Run,
        value: str,
        source: str,
        kind: str,
        data: dict[str, Any],
        confidence: Confidence = Confidence.CONFIRMED,
    ) -> None:
        entity = db.upsert_entity(self.c, self.case.id, EntityType.DOMAIN, value, self.clock)
        db.insert_finding(
            self.c,
            case_id=self.case.id,
            entity_id=entity.id,
            run_id=run.id,
            source=source,
            kind=kind,
            data=data,
            evidence_url=None,
            fetched_at=self.clock,
            confidence=confidence,
            confidence_reason="test",
        )

    def call(self, run: Run, source: str, outcome: Outcome) -> None:
        db.insert_source_call(
            self.c,
            run_id=run.id,
            source=source,
            host=f"{source}.example",
            status=200,
            outcome=outcome,
            duration_ms=1,
            from_cache=False,
            at=self.clock,
        )


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "changes.db"


@pytest.fixture
def built(path: Path) -> Iterator[Builder]:
    with closing(db.open_database(path)) as connection:
        yield Builder(connection)


def scenario(b: Builder) -> tuple[Run, Run]:
    old = b.run()
    b.call(old, "dns", Outcome.FOUND)
    b.call(old, "crtsh", Outcome.FOUND)
    b.finding(old, "example.com", "dns", "dns_a", {"address": "192.0.2.1"})
    b.finding(old, "example.com", "dns", "dns_mx", {"exchange": "mail.example.com"})
    b.finding(old, "example.com", "crtsh", "certificate", {"names": ["example.com"]})
    b.finding(old, "example.com", "dns", "spf", {"all": "~"}, confidence=Confidence.LIKELY)
    new = b.run(status="partial")
    b.call(new, "dns", Outcome.FOUND)
    b.call(new, "crtsh", Outcome.BLOCKED)
    b.finding(new, "example.com", "dns", "dns_a", {"address": "192.0.2.1"})
    b.finding(new, "example.com", "dns", "dns_a", {"address": "192.0.2.99"})
    b.finding(new, "example.com", "dns", "spf", {"all": "~"}, confidence=Confidence.CONFIRMED)
    return old, new


def test_added_gone_unchanged_and_not_rechecked(built: Builder) -> None:
    old, new = scenario(built)
    report = run_changes(built.c, built.case.id, old, new)
    assert [f["data"] for f in report["added"]] == [{"address": "192.0.2.99"}]
    assert [f["kind"] for f in report["gone"]] == ["dns_mx"]
    assert [f["kind"] for f in report["not_rechecked"]] == ["certificate"]
    assert report["not_rechecked"][0]["why"] == "crtsh: 1 blocked"
    assert report["unchanged"] == 2
    assert report["confidence_changed"] == [
        {
            "entity": "domain:example.com",
            "source": "dns",
            "kind": "spf",
            "data": {"all": "~"},
            "from": "likely",
            "to": "confirmed",
        }
    ]
    assert report["summary"] == {
        "added": 1,
        "gone": 1,
        "not_rechecked": 1,
        "unchanged": 2,
        "confidence_changed": 1,
    }
    assert report["sources"]["crtsh"] == {"from": {"found": 1}, "to": {"blocked": 1}}


def test_a_source_not_called_again_is_not_rechecked(built: Builder) -> None:
    old = built.run()
    built.call(old, "wayback", Outcome.FOUND)
    built.finding(old, "example.com", "wayback", "archived_url", {"url": "http://example.com/"})
    new = built.run()
    report = run_changes(built.c, built.case.id, old, new)
    assert report["gone"] == []
    assert report["not_rechecked"][0]["why"] == "wayback: not called"


def test_an_entity_not_reached_again_is_not_rechecked(built: Builder) -> None:
    old = built.run()
    built.call(old, "dns", Outcome.FOUND)
    built.finding(old, "sub.example.com", "dns", "dns_a", {"address": "192.0.2.5"})
    new = built.run()
    built.call(new, "dns", Outcome.FOUND)
    report = run_changes(built.c, built.case.id, old, new)
    assert report["gone"] == []
    assert report["not_rechecked"][0]["why"] == (
        "domain:sub.example.com was not reached in the newer run"
    )


def test_data_order_does_not_matter(built: Builder) -> None:
    old = built.run()
    built.call(old, "crtsh", Outcome.FOUND)
    built.finding(old, "example.com", "crtsh", "certificate", {"a": 1, "b": [1, 2]})
    new = built.run()
    built.call(new, "crtsh", Outcome.FOUND)
    built.finding(new, "example.com", "crtsh", "certificate", {"b": [1, 2], "a": 1})
    assert run_changes(built.c, built.case.id, old, new)["unchanged"] == 1


def test_default_runs_are_the_last_two_of_the_same_target(built: Builder) -> None:
    first = built.run()
    built.run(target="other.example")
    second = built.run()
    built.run(target="other.example", status="running")
    old, new = pick_runs(built.c, built.case.id)
    assert (old.id, new.id) == (first.id, second.id)
    old, new = pick_runs(built.c, built.case.id, to_run=second.id)
    assert old.id == first.id


def test_a_later_scan_of_another_target_does_not_hide_the_pair(built: Builder) -> None:
    first = built.run()
    second = built.run()
    built.run(target="other.example")
    built.run(target="example.com", kind="dorks")
    old, new = pick_runs(built.c, built.case.id)
    assert (old.id, new.id) == (first.id, second.id)


def test_explicit_runs_and_errors(built: Builder) -> None:
    a = built.run()
    b = built.run(target="other.example")
    old, new = pick_runs(built.c, built.case.id, from_run=a.id, to_run=b.id)
    assert (old.id, new.id) == (a.id, b.id)
    with pytest.raises(service.InputError, match="no earlier run"):
        pick_runs(built.c, built.case.id, to_run=a.id)
    with pytest.raises(service.InputError, match="has no run 99"):
        pick_runs(built.c, built.case.id, from_run=a.id, to_run=99)
    with pytest.raises(service.InputError, match="before"):
        pick_runs(built.c, built.case.id, from_run=b.id, to_run=a.id)


def test_a_case_with_one_run_has_nothing_to_compare(built: Builder) -> None:
    built.run()
    with pytest.raises(service.InputError, match="no earlier run"):
        pick_runs(built.c, built.case.id)


# --- Command line ------------------------------------------------------------------------


def invoke(path: Path, *args: str) -> Any:
    return runner.invoke(cli.app, ["--db", str(path), "changes", *args], env={"COLUMNS": "200"})


def test_cli_table_and_json(path: Path, built: Builder) -> None:
    scenario(built)
    table = invoke(path, "1")
    assert table.exit_code == 0, table.output
    assert "Changes in case 1: run 1 -> run 2" in table.stdout
    assert "1 added, 1 gone, 1 not rechecked, 2 unchanged" in table.stdout
    assert "192.0.2.99" in table.stdout
    assert "crtsh: 1 blocked" in table.stdout

    as_json = invoke(path, "1", "--json")
    assert as_json.exit_code == 0
    report = json.loads(as_json.stdout)
    assert report["summary"]["added"] == 1
    assert report["from"]["id"] == 1
    assert report["to"]["id"] == 2


def test_cli_errors(path: Path, built: Builder) -> None:
    built.run()
    alone = invoke(path, "1")
    assert alone.exit_code == 2
    assert "no earlier run" in alone.output
    missing = invoke(path, "9")
    assert missing.exit_code == 1


def test_cli_escapes_control_characters(path: Path, built: Builder) -> None:
    old = built.run()
    new = built.run()
    built.call(new, "dns", Outcome.FOUND)
    built.finding(new, "example.com", "dns", "txt", {"text": "\x1b[31mred\x1b[0m"})
    result = invoke(path, "1", "--from", str(old.id), "--to", str(new.id))
    assert result.exit_code == 0
    assert "\x1b[31m" not in result.stdout
