"""Fail if a repository text file contains a Turkish-specific letter.

The project is English only (see AGENTS.md). This check looks for the letters
that only Turkish (and closely related alphabets) use: dotless i, capital I
with dot, g with breve, and s with cedilla, in both cases. Letters that Turkish
shares with German or French, such as u with umlaut, are allowed.

Files checked: every file git tracks, plus new files that are not ignored and
not yet added, so a problem is caught before it is committed. Files that are
not valid UTF-8 text, or that contain a NUL byte, are treated as binary and
skipped.

Exit codes: 0 no problems, 1 problems found, 2 the check could not run.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

# Written as code points so this file stays ASCII and passes its own check.
TURKISH_SPECIFIC_LETTERS = frozenset(
    {
        chr(0x0131),  # LATIN SMALL LETTER DOTLESS I
        chr(0x0130),  # LATIN CAPITAL LETTER I WITH DOT ABOVE
        chr(0x011F),  # LATIN SMALL LETTER G WITH BREVE
        chr(0x011E),  # LATIN CAPITAL LETTER G WITH BREVE
        chr(0x015F),  # LATIN SMALL LETTER S WITH CEDILLA
        chr(0x015E),  # LATIN CAPITAL LETTER S WITH CEDILLA
    }
)


@dataclass(frozen=True)
class Problem:
    path: str
    line: int
    column: int
    letter: str

    def describe(self) -> str:
        code = f"U+{ord(self.letter):04X}"
        name = unicodedata.name(self.letter, "UNKNOWN")
        return f"{self.path}:{self.line}:{self.column}: {code} {name}"


class GitError(RuntimeError):
    """Raised when the list of files cannot be read from git."""


def list_files(root: Path) -> list[str]:
    """Return tracked files and untracked files that git does not ignore."""
    try:
        completed = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=root,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitError("git is not installed or not on PATH") from exc
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"git ls-files failed: {message}")
    names = completed.stdout.decode("utf-8").split("\0")
    return sorted({name for name in names if name})


def read_text(path: Path) -> str | None:
    """Return the file as text, or None if it is missing or binary."""
    try:
        data = path.read_bytes()
    except (FileNotFoundError, IsADirectoryError):
        return None
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def find_problems(name: str, text: str) -> list[Problem]:
    problems: list[Problem] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        for column, char in enumerate(line, start=1):
            if char in TURKISH_SPECIFIC_LETTERS:
                problems.append(Problem(name, line_number, column, char))
    return problems


def check_files(root: Path, names: list[str]) -> list[Problem]:
    problems: list[Problem] = []
    for name in names:
        text = read_text(root / name)
        if text is not None:
            problems.extend(find_problems(name, text))
    return problems


def check_repository(root: Path) -> list[Problem]:
    return check_files(root, list_files(root))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root",
        type=Path,
        default=Path.cwd(),
        help="repository to check (default: current directory)",
    )
    args = parser.parse_args(argv)
    root: Path = args.root

    try:
        files = list_files(root)
    except GitError as exc:
        print(f"check_language: {exc}", file=sys.stderr)
        return 2

    problems = check_files(root, files)
    for problem in problems:
        print(problem.describe())
    if problems:
        print(f"Language check failed: {len(problems)} Turkish-specific letter(s) found.")
        return 1
    print(f"Language check passed: {len(files)} files checked.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
