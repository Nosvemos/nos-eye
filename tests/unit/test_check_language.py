"""Tests for tools/check_language.py.

Non-ASCII letters are written as code points so that this file stays ASCII
and passes the language check itself.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "tools" / "check_language.py"

DOTLESS_I = chr(0x0131)
CAPITAL_I_WITH_DOT = chr(0x0130)
G_BREVE = chr(0x011F)
S_CEDILLA = chr(0x015F)
# Letters Turkish shares with German and French.
U_UMLAUT = chr(0x00FC)
O_UMLAUT = chr(0x00F6)
C_CEDILLA = chr(0x00E7)


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_language", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # dataclasses looks the module up in sys.modules while the file runs.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


check_language = _load_module()


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "--quiet")
    return tmp_path


def _write(repo: Path, name: str, text: str) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run_script(repo: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(repo)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        env=env,
    )


def test_fails_on_tracked_file_with_turkish_letter(repo: Path) -> None:
    _write(repo, "notes.txt", f"first line\nbad word: {DOTLESS_I}\n")
    _git(repo, "add", "notes.txt")

    completed = _run_script(repo)

    assert completed.returncode == 1
    assert "notes.txt:2:" in completed.stdout
    assert "U+0131" in completed.stdout


def test_passes_on_clean_tracked_files(repo: Path) -> None:
    _write(repo, "README.md", "Plain English text.\n")
    _write(repo, "src/module.py", "x = 1\n")
    _git(repo, "add", ".")

    completed = _run_script(repo)

    assert completed.returncode == 0, completed.stdout
    assert "2 files checked" in completed.stdout


@pytest.mark.parametrize(
    "letter",
    [DOTLESS_I, CAPITAL_I_WITH_DOT, G_BREVE, G_BREVE.upper(), S_CEDILLA, S_CEDILLA.upper()],
)
def test_detects_each_turkish_specific_letter(repo: Path, letter: str) -> None:
    _write(repo, "a.md", f"text {letter} text\n")
    _git(repo, "add", "a.md")

    problems = check_language.check_repository(repo)

    assert len(problems) == 1
    assert problems[0].path == "a.md"
    assert problems[0].line == 1
    assert problems[0].letter == letter


def test_letters_shared_with_other_languages_are_allowed(repo: Path) -> None:
    # German and French use these letters too, so they are not Turkish-specific.
    _write(repo, "a.md", f"M{U_UMLAUT}nchen, gar{C_CEDILLA}on, sch{O_UMLAUT}n\n")
    _git(repo, "add", "a.md")

    assert check_language.check_repository(repo) == []


def test_new_file_not_yet_added_is_checked(repo: Path) -> None:
    _write(repo, "draft.md", f"{S_CEDILLA}\n")

    assert len(check_language.check_repository(repo)) == 1


def test_ignored_file_is_not_checked(repo: Path) -> None:
    _write(repo, ".gitignore", "local/\n")
    _write(repo, "local/scratch.md", f"{S_CEDILLA}\n")
    _git(repo, "add", ".gitignore")

    assert check_language.check_repository(repo) == []


def test_binary_file_is_skipped(repo: Path) -> None:
    (repo / "image.bin").write_bytes(b"\x00\x01" + DOTLESS_I.encode("utf-8"))
    _git(repo, "add", "image.bin")

    assert check_language.check_repository(repo) == []


def test_tracked_file_deleted_from_disk_is_skipped(repo: Path) -> None:
    _write(repo, "gone.md", "text\n")
    _git(repo, "add", "gone.md")
    (repo / "gone.md").unlink()

    assert check_language.check_repository(repo) == []


def test_reports_every_occurrence_with_column(repo: Path) -> None:
    _write(repo, "a.md", f"ok\nab{G_BREVE}c{G_BREVE}\n")
    _git(repo, "add", "a.md")

    problems = check_language.check_repository(repo)

    assert [(p.line, p.column) for p in problems] == [(2, 3), (2, 5)]


def test_not_a_git_repository_is_an_error(tmp_path: Path) -> None:
    # Stop git from finding a repository in a parent of the temporary folder.
    env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(tmp_path.parent)}
    completed = _run_script(tmp_path, env=env)

    assert completed.returncode == 2
    assert "git" in completed.stderr.lower()


def test_this_repository_passes() -> None:
    completed = _run_script(REPO_ROOT)

    assert completed.returncode == 0, completed.stdout
