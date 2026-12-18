"""`nos-eye scan organization`: a legal name looked up in the Global LEI Index only."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import respx
from fakes import FakeClock
from scanning import FakeLookup, pinned, source_resolver
from typer.testing import CliRunner

from nos_eye import cli
from nos_eye.connectors.registry import builtin_connectors

runner = CliRunner()
LEI = "5493001KJTIIGC8Y1R12"
RECORD = {
    "data": [
        {
            "type": "lei-records",
            "id": LEI,
            "attributes": {
                "lei": LEI,
                "entity": {
                    "legalName": {"name": "Example Holdings Ltd"},
                    "jurisdiction": "GB",
                    "legalAddress": {"city": "Sampleton", "country": "GB"},
                    "status": "ACTIVE",
                },
                "registration": {"status": "ISSUED"},
            },
        }
    ]
}


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def environment() -> cli.ScanEnvironment:
        return cli.ScanEnvironment(
            resolver=source_resolver(),
            lookup=FakeLookup(),
            clock=FakeClock(),
            connectors=builtin_connectors(),
            keys={},
        )

    monkeypatch.setattr(cli, "scan_environment", environment)


def test_scan_organization_reads_gleif_only(tmp_path: Path) -> None:
    db = tmp_path / "cli.db"
    created = runner.invoke(cli.app, ["--db", str(db), "case", "create", "Org", "--purpose", "t"])
    assert created.exit_code == 0
    out = tmp_path / "report.json"
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("api.gleif.org")).respond(json=RECORD)
        result = runner.invoke(
            cli.app,
            [
                "--db",
                str(db),
                "scan",
                "organization",
                "Example Holdings Ltd",
                "--case",
                "1",
                "--out",
                str(out),
            ],
        )
        hosts = {call.request.url.host for call in mock.calls}
    assert result.exit_code == 0, result.output
    assert hosts == {pinned("api.gleif.org")}
    report = json.loads(out.read_text(encoding="utf-8"))
    assert {source["name"]: source["status"] for source in report["sources"]} == {"gleif": "found"}
    [finding] = report["findings"]
    assert finding["kind"] == "lei_record"
    assert finding["data"]["lei"] == LEI


def test_scan_organization_rejects_an_empty_name(tmp_path: Path) -> None:
    db = tmp_path / "cli.db"
    runner.invoke(cli.app, ["--db", str(db), "case", "create", "Org", "--purpose", "t"])
    result = runner.invoke(cli.app, ["--db", str(db), "scan", "organization", "   ", "--case", "1"])
    assert result.exit_code == 2
