"""Command-line interface for nos-eye."""

from __future__ import annotations

from typing import Annotated

import typer

from nos_eye import __version__

app = typer.Typer(
    name="nos-eye",
    help="Evidence-based OSINT tool.",
    no_args_is_help=True,
    add_completion=False,
)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"nos-eye {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help="Print the version and exit.",
            callback=_print_version,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Evidence-based OSINT tool."""


def main() -> None:
    """Console script entry point."""
    app()
