"""Live Phase 3 check against the real sources. Run by hand: pytest -m live.

It scans example.com once and contacts the DNS resolver, crt.sh, rdap.org and
the registries it points to, data.iana.org, web.archive.org, and
internetdb.shodan.io (api.certspotter.com only if crt.sh fails).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from nos_eye.cli import app

pytestmark = pytest.mark.live


def test_scan_example_com(tmp_path: Path) -> None:
    runner = CliRunner()
    db = ["--db", str(tmp_path / "live.db")]
    created = runner.invoke(app, [*db, "case", "create", "Live check", "--purpose", "self-test"])
    assert created.exit_code == 0, created.output
    out = tmp_path / "report.json"
    result = runner.invoke(
        app, [*db, "scan", "domain", "example.com", "--case", "1", "--out", str(out)]
    )
    assert result.exit_code in (0, 3), result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["findings"]
    for finding in report["findings"]:
        assert finding["source"]
        assert finding["fetched_at"]
