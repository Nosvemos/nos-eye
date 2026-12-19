"""Phase 3 acceptance through the command line, with every source mocked.

`nos-eye scan domain example.com` returns results, and every finding has a
source and a time. When crt.sh is down, the scan still completes, the exit
code is 3, and the report shows crt.sh as `error`.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fakes import FakeClock
from scanning import scan_lookup, scan_routes, source_resolver
from typer.testing import CliRunner, Result

from nos_eye import cli
from nos_eye.connectors.registry import builtin_connectors

runner = CliRunner()


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def environment() -> cli.ScanEnvironment:
        return cli.ScanEnvironment(
            resolver=source_resolver(),
            lookup=scan_lookup(),
            clock=FakeClock(),
            connectors=builtin_connectors(),
        )

    monkeypatch.setattr(cli, "scan_environment", environment)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "cli.db"


def run(
    db_path: Path, args: Sequence[str], *, crtsh: dict[str, Any] | Exception | None = None
) -> Result:
    with respx.mock(assert_all_called=False) as mock:
        scan_routes(mock, crtsh=crtsh)
        return runner.invoke(cli.app, ["--db", str(db_path), *args])


def create_case(db_path: Path) -> int:
    result = runner.invoke(
        cli.app, ["--db", str(db_path), "case", "create", "Own domain", "--purpose", "self-audit"]
    )
    assert result.exit_code == 0, result.output
    with sqlite3.connect(db_path) as raw:
        return int(raw.execute("SELECT max(id) FROM cases").fetchone()[0])


def test_scan_returns_results_with_source_and_time(db_path: Path, tmp_path: Path) -> None:
    case_id = create_case(db_path)
    out = tmp_path / "report.json"
    result = run(
        db_path, ["scan", "domain", "example.com", "--case", str(case_id), "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert "crtsh" in result.output
    assert "completed" in result.output

    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["run"]["status"] == "completed"
    assert report["target"]["target"] == "example.com"
    assert report["findings"]
    for finding in report["findings"]:
        assert finding["source"]
        assert finding["fetched_at"]
        assert finding["entity"]
    statuses = {source["name"]: source["status"] for source in report["sources"]}
    assert statuses == {
        "asn": "found",
        "crtsh": "found",
        "dns": "found",
        "hibp-catalog": "not_found",
        # Needs a key and a domain marked authorized; skipped, never not_found.
        "hibp-domain": "skipped",
        "subdomain-guess": "skipped",
        "bucket-guess": "skipped",
        "tls-check": "skipped",
        "waf": "skipped",
        "internetdb": "found",
        "rdap": "found",
        "wayback": "found",
        # The keyless infrastructure and reputation sources know nothing about it.
        "anubis": "not_found",
        "dnsfilter": "not_found",
        "entra": "not_found",
        "ripestat": "not_found",
        "spamhaus-dbl": "not_found",
        "spamhaus-zen": "not_found",
        "spamcop": "not_found",
        "ptr": "not_found",
        "thc": "not_found",
        "tor": "not_found",
        "tranco": "not_found",
    }
    assert report["limits"]["reached"] == []
    assert report["limits"]["requests_used"] > 0


def test_crtsh_down_exits_3_and_reports_error(db_path: Path, tmp_path: Path) -> None:
    case_id = create_case(db_path)
    out = tmp_path / "report.json"
    result = run(
        db_path,
        ["scan", "domain", "example.com", "--case", str(case_id), "--out", str(out)],
        crtsh={"status_code": 502},
    )
    assert result.exit_code == 3, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["run"]["status"] == "partial"
    statuses = {source["name"]: source["status"] for source in report["sources"]}
    assert statuses["crtsh"] == "error"
    assert statuses["certspotter"] == "found"
    assert all(finding["source"] and finding["fetched_at"] for finding in report["findings"])
    assert any("crt.sh answered with status 502" in m["message"] for m in report["messages"])


def test_crtsh_unreachable_exits_3(db_path: Path, tmp_path: Path) -> None:
    case_id = create_case(db_path)
    out = tmp_path / "report.json"
    result = run(
        db_path,
        ["scan", "domain", "example.com", "--case", str(case_id), "--out", str(out)],
        crtsh=httpx.ConnectError("refused"),
    )
    assert result.exit_code == 3, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    statuses = {source["name"]: source["status"] for source in report["sources"]}
    assert statuses["crtsh"] == "error"


def test_case_is_required(db_path: Path) -> None:
    result = run(db_path, ["scan", "domain", "example.com"])
    assert result.exit_code == 2
    assert "--case" in result.output


def test_unknown_case_is_an_error(db_path: Path) -> None:
    result = run(db_path, ["scan", "domain", "example.com", "--case", "42"])
    assert result.exit_code == 1
    assert "Case 42 does not exist" in result.output


@pytest.mark.parametrize("value", ["not a domain", "http://example.com/", "192.0.2.1"])
def test_invalid_domain_is_a_usage_error(db_path: Path, value: str) -> None:
    case_id = create_case(db_path)
    result = run(db_path, ["scan", "domain", value, "--case", str(case_id)])
    assert result.exit_code == 2, result.output


def test_depth_is_bounded(db_path: Path) -> None:
    case_id = create_case(db_path)
    result = run(db_path, ["scan", "domain", "example.com", "--case", str(case_id), "--depth", "9"])
    assert result.exit_code == 2


def test_scan_ip(db_path: Path, tmp_path: Path) -> None:
    case_id = create_case(db_path)
    out = tmp_path / "ip.json"
    result = run(
        db_path, ["scan", "ip", "93.184.216.34", "--case", str(case_id), "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    statuses = {source["name"]: source["status"] for source in report["sources"]}
    assert statuses == {
        "asn": "found",
        "internetdb": "found",
        "rdap": "found",
        "ripestat": "not_found",
        "spamhaus-zen": "not_found",
        "spamcop": "not_found",
        "ptr": "not_found",
        "tor": "not_found",
    }
    kinds = {finding["kind"] for finding in report["findings"]}
    assert "asn" in kinds


def test_scan_ip_rejects_a_name(db_path: Path) -> None:
    case_id = create_case(db_path)
    result = run(db_path, ["scan", "ip", "example.com", "--case", str(case_id)])
    assert result.exit_code == 2


def test_deep_domain_scan_records_the_mode_and_limits(db_path: Path, tmp_path: Path) -> None:
    case_id = create_case(db_path)
    out = tmp_path / "deep.json"
    result = run(
        db_path,
        ["scan", "domain", "example.com", "--case", str(case_id), "--deep", "--out", str(out)],
    )
    assert result.exit_code in (0, 3), result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    names = {source["name"] for source in report["sources"]}
    assert {"dnsextra", "commoncrawl"} <= names
    with sqlite3.connect(db_path) as raw:
        options = json.loads(raw.execute("SELECT options_json FROM runs").fetchone()[0])
    assert options["deep"] is True
    assert options["depth"] == 3
    assert options["max_requests"] == 3000


def test_explicit_limits_win_over_deep_defaults(db_path: Path) -> None:
    case_id = create_case(db_path)
    run(
        db_path, ["scan", "domain", "example.com", "--case", str(case_id), "--deep", "--depth", "1"]
    )
    with sqlite3.connect(db_path) as raw:
        options = json.loads(raw.execute("SELECT options_json FROM runs").fetchone()[0])
    assert options["depth"] == 1


@pytest.mark.parametrize("command", ["domain", "ip"])
def test_help_states_the_default_limits(command: str) -> None:
    result = runner.invoke(cli.app, ["scan", command, "--help"], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    text = " ".join(result.output.split())
    assert "Default: 2, or 3 with --deep." in text
    assert "Default: 500, or 2000 with --deep." in text
    assert "Default: 1000, or 3000 with --deep." in text
    assert "HTTP requests, DNS lookups, and probes" in text
