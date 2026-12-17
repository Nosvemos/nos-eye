"""Live Phase 4 check. Run by hand: pytest -m live.

It scans five random usernames against every verified site and GitHub, so it
contacts (number of verified sites + 1) hosts five times each. No random
name may be reported as found.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from nos_eye.cli import app
from nos_eye.username.checker import random_username
from nos_eye.username.schema import load_sites

pytestmark = pytest.mark.live


def test_verified_site_count() -> None:
    assert len(load_sites().verified()) >= 50


def test_random_usernames_are_not_found(tmp_path: Path) -> None:
    runner = CliRunner()
    db = ["--db", str(tmp_path / "live.db")]
    created = runner.invoke(app, [*db, "case", "create", "Live check", "--purpose", "self-test"])
    assert created.exit_code == 0, created.output
    for attempt in range(5):
        out = tmp_path / f"report-{attempt}.json"
        result = runner.invoke(
            app,
            [*db, "scan", "username", random_username(), "--case", "1", "--out", str(out)],
        )
        assert result.exit_code in (0, 3), result.output
        report = json.loads(out.read_text(encoding="utf-8"))
        assert report["accounts"] == [], report["accounts"]
