"""API keys from an env file: `.env` in the current directory, or NOS_EYE_ENV_FILE."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from nos_eye import cli
from nos_eye.config import MAX_ENV_FILE_BYTES, load_env_file, parse_env_file

runner = CliRunner()
SECRET = "nk_test_env_file_0a1b2c3d"
KEYS = ("HIBP_API_KEY", "VT_API_KEY", "GITHUB_TOKEN", "BRAVE_API_KEY")


@pytest.fixture(autouse=True)
def _clean_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start without keys, and drop whatever a test loads into the environment."""
    for name in (*KEYS, "PATH_LIKE", "NOS_EYE_DB_OTHER"):
        monkeypatch.setenv(name, "placeholder")
        monkeypatch.delenv(name)


def sources(tmp_path: Path) -> Any:
    result = runner.invoke(cli.app, ["--db", str(tmp_path / "x.db"), "sources", "--json"])
    assert result.exit_code == 0, result.output
    return {row["name"]: row for row in json.loads(result.stdout)["sources"]}


def test_parses_assignments_comments_and_quotes() -> None:
    text = "\n".join(
        [
            "# a comment",
            "",
            "PLAIN=value",
            "  SPACED = padded value  ",
            'DOUBLE="quoted # kept"',
            "SINGLE='single quoted'",
            "export EXPORTED=yes",
            "TRAILING=value # a comment",
            "EMPTY=",
            "not an assignment",
            "1BAD=name",
            "DOLLAR=$PLAIN",
        ]
    )
    assert parse_env_file(text) == {
        "PLAIN": "value",
        "SPACED": "padded value",
        "DOUBLE": "quoted # kept",
        "SINGLE": "single quoted",
        "EXPORTED": "yes",
        "TRAILING": "value",
        "EMPTY": "",
        "DOLLAR": "$PLAIN",
    }


def test_loads_only_the_named_variables(tmp_path: Path) -> None:
    path = tmp_path / "keys.env"
    path.write_text(f"HIBP_API_KEY={SECRET}\nPATH_LIKE=/somewhere\nVT_API_KEY=\n", encoding="utf-8")
    environ: dict[str, str] = {}
    loaded = load_env_file(path, {"HIBP_API_KEY", "VT_API_KEY"}, environ)
    assert loaded == ["HIBP_API_KEY"]
    assert environ == {"HIBP_API_KEY": SECRET}


def test_the_environment_wins_over_the_file(tmp_path: Path) -> None:
    path = tmp_path / "keys.env"
    path.write_text("HIBP_API_KEY=from-file\nVT_API_KEY=from-file\n", encoding="utf-8")
    environ = {"HIBP_API_KEY": "from-environment", "VT_API_KEY": ""}
    assert load_env_file(path, {"HIBP_API_KEY", "VT_API_KEY"}, environ) == []
    assert environ == {"HIBP_API_KEY": "from-environment", "VT_API_KEY": ""}


def test_reads_a_file_with_a_byte_order_mark(tmp_path: Path) -> None:
    path = tmp_path / "keys.env"
    path.write_bytes(b"\xef\xbb\xbfHIBP_API_KEY=abc\r\n")
    environ: dict[str, str] = {}
    assert load_env_file(path, {"HIBP_API_KEY"}, environ) == ["HIBP_API_KEY"]
    assert environ == {"HIBP_API_KEY": "abc"}


def test_refuses_a_huge_file(tmp_path: Path) -> None:
    path = tmp_path / "keys.env"
    path.write_bytes(b"#" * (MAX_ENV_FILE_BYTES + 1))
    with pytest.raises(OSError, match="larger than"):
        load_env_file(path, {"HIBP_API_KEY"}, {})


def test_cli_reads_dot_env_in_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_text(
        f"HIBP_API_KEY={SECRET}\nNOS_EYE_DB_OTHER=ignored\n", encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("NOS_EYE_ENV_FILE")
    listed = sources(tmp_path)
    assert listed["hibp"]["key"]["set"] is True
    assert listed["hibp"]["status"] == "ready"
    assert listed["virustotal"]["key"]["set"] is False
    assert "NOS_EYE_DB_OTHER" not in os.environ


def test_cli_never_prints_a_key_from_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_text(f"HIBP_API_KEY={SECRET}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("NOS_EYE_ENV_FILE")
    for arguments in (["sources"], ["sources", "--json"]):
        result = runner.invoke(cli.app, ["--db", str(tmp_path / "x.db"), *arguments])
        assert result.exit_code == 0, result.output
        assert SECRET not in result.output


def test_cli_works_without_an_env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("NOS_EYE_ENV_FILE")
    assert sources(tmp_path)["hibp"]["key"]["set"] is False


def test_cli_reads_the_file_the_variable_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "elsewhere" / "keys.env"
    path.parent.mkdir()
    path.write_text(f"VT_API_KEY={SECRET}\n", encoding="utf-8")
    monkeypatch.setenv("NOS_EYE_ENV_FILE", str(path))
    assert sources(tmp_path)["virustotal"]["key"]["set"] is True


def test_cli_reports_a_named_file_that_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NOS_EYE_ENV_FILE", str(tmp_path / "missing.env"))
    result = runner.invoke(cli.app, ["--db", str(tmp_path / "x.db"), "sources"])
    assert result.exit_code == 1
    assert "cannot read the env file" in result.output


def test_an_empty_variable_reads_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".env").write_text(f"HIBP_API_KEY={SECRET}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("NOS_EYE_ENV_FILE", "")
    assert sources(tmp_path)["hibp"]["key"]["set"] is False


def test_the_example_file_lists_every_key_and_nothing_else() -> None:
    example = Path(__file__).resolve().parents[2] / ".env.example"
    listed = parse_env_file_names(example.read_text(encoding="utf-8"))
    assert listed == cli.key_names()


def parse_env_file_names(text: str) -> frozenset[str]:
    """Every variable the example assigns, including the empty ones."""
    names = set()
    for line in text.splitlines():
        name, sep, _ = line.partition("=")
        if sep and not line.startswith("#"):
            names.add(name.strip())
    return frozenset(names)
