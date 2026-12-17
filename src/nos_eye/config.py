"""Settings read from the environment."""

from __future__ import annotations

from pathlib import Path

import typer

APP_NAME = "nos-eye"
DB_ENV_VAR = "NOS_EYE_DB"


def default_db_path() -> Path:
    """The per-user database file, used when neither --db nor NOS_EYE_DB is set.

    Windows: %LOCALAPPDATA%\\nos-eye\\nos-eye.db. Linux: ~/.config/nos-eye/nos-eye.db.
    """
    return Path(typer.get_app_dir(APP_NAME, roaming=False)) / f"{APP_NAME}.db"
