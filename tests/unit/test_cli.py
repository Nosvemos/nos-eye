"""Tests for the command-line entry point."""

from __future__ import annotations

import io
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

from nos_eye import __version__, cli
from nos_eye.cli import app
from nos_eye.store import db

runner = CliRunner()


def test_version_option_prints_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"nos-eye {__version__}"


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "Usage" in result.output
    assert "--version" in result.output


def test_unknown_option_is_usage_error() -> None:
    result = runner.invoke(app, ["--no-such-option"])
    assert result.exit_code == 2


def test_installed_console_script_prints_version() -> None:
    """The `nos-eye` command installed by `pip install -e .` prints the version."""
    # Look next to the running interpreter first, so an unactivated venv works.
    scripts_dir = str(Path(sys.executable).parent)
    executable = shutil.which("nos-eye", path=scripts_dir) or shutil.which("nos-eye")
    assert executable is not None, "nos-eye is not on PATH; run pip install -e '.[dev]'"
    completed = subprocess.run(
        [executable, "--version"], capture_output=True, text=True, check=False
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == f"nos-eye {__version__}"


def test_module_entry_point_prints_version() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "nos_eye", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == f"nos-eye {__version__}"


# --- Output and database errors ---------------------------------------------------------


def test_redirected_output_is_written_as_utf8() -> None:
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252")
    cli._use_utf8(stream)
    # Characters the Windows code page cannot hold, as a report may contain.
    stream.write("caf\u00e9 \u4f8b \u2192")
    stream.flush()
    assert raw.getvalue().decode("utf-8") == "caf\u00e9 \u4f8b \u2192"


def test_a_damaged_database_is_reported_without_a_traceback(tmp_path: Path) -> None:
    path = tmp_path / "broken.db"
    db.open_database(path).close()
    size = path.stat().st_size
    with path.open("r+b") as handle:
        # Keep the header, damage every page after the first.
        handle.seek(4096)
        handle.write(b"\xff" * (size - 4096))
    result = CliRunner().invoke(cli.app, ["--db", str(path), "case", "list"])
    assert result.exit_code == 1
    assert "Error:" in result.output and "Traceback" not in result.output
    assert not isinstance(result.exception, sqlite3.Error)
