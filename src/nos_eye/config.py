"""Settings read from the environment."""

from __future__ import annotations

import re
from collections.abc import Collection, MutableMapping
from pathlib import Path

import typer

APP_NAME = "nos-eye"
DB_ENV_VAR = "NOS_EYE_DB"
# The file API keys are read from when the environment does not set them.
ENV_FILE_VAR = "NOS_EYE_ENV_FILE"
DEFAULT_ENV_FILE = ".env"
MAX_ENV_FILE_BYTES = 64 * 1024

_ASSIGNMENT = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


def default_db_path() -> Path:
    """The per-user database file, used when neither --db nor NOS_EYE_DB is set.

    Windows: %LOCALAPPDATA%\\nos-eye\\nos-eye.db. Linux: ~/.config/nos-eye/nos-eye.db.
    """
    return Path(typer.get_app_dir(APP_NAME, roaming=False)) / f"{APP_NAME}.db"


def parse_env_file(text: str) -> dict[str, str]:
    """Read `NAME=value` lines. Blank lines, comments, and anything else are skipped.

    A value may be wrapped in single or double quotes. An unquoted value ends at
    a ` #` comment. Nothing is expanded: no `$NAME`, no escapes.
    """
    values: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ASSIGNMENT.match(stripped)
        if match is None:
            continue
        name, value = match.group(1), match.group(2).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        values[name] = value
    return values


def load_env_file(
    path: Path, names: Collection[str], environ: MutableMapping[str, str]
) -> list[str]:
    """Set the named variables from an env file, and return the names that were set.

    Only names in `names` are read, so a file cannot change anything but the
    API keys nos-eye knows. A variable the environment already sets, even to
    an empty value, is left alone, and so is an empty value in the file.
    Raises OSError if the file cannot be read.
    """
    with path.open("rb") as handle:
        raw = handle.read(MAX_ENV_FILE_BYTES + 1)
    if len(raw) > MAX_ENV_FILE_BYTES:
        raise OSError(f"{path} is larger than {MAX_ENV_FILE_BYTES} bytes")
    loaded: list[str] = []
    for name, value in parse_env_file(raw.decode("utf-8-sig", errors="replace")).items():
        if name in names and name not in environ and value:
            environ[name] = value
            loaded.append(name)
    return loaded
