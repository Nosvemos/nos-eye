"""Shared test setup."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolated_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let a test read or write the real per-user database."""
    monkeypatch.setenv("NOS_EYE_DB", str(tmp_path / "default.db"))
