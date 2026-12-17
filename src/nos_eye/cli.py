"""Command-line interface for nos-eye.

Exit codes: 0 success, 1 error, 2 incorrect usage, 3 partial result.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from nos_eye import __version__, service
from nos_eye.config import DB_ENV_VAR, default_db_path
from nos_eye.models import Case, EntityType
from nos_eye.normalize import NormalizationError, strip_control_characters
from nos_eye.store import db

EXIT_ERROR = 1

app = typer.Typer(
    name="nos-eye",
    help="Evidence-based OSINT tool.",
    no_args_is_help=True,
    add_completion=False,
)
case_app = typer.Typer(help="Create, list, and delete cases.", no_args_is_help=True)
scope_app = typer.Typer(help="Manage what a case may scan.", no_args_is_help=True)
app.add_typer(case_app, name="case")
app.add_typer(scope_app, name="scope")


@dataclass(frozen=True)
class State:
    db_path: Path


def _now() -> datetime:
    return datetime.now(UTC)


def _clean(text: str) -> str:
    """Make stored or external text safe to print on a terminal."""
    return strip_control_characters(text)


def _console() -> Console:
    return Console(highlight=False)


def _fail(message: str) -> NoReturn:
    typer.echo(f"Error: {_clean(message)}", err=True)
    raise typer.Exit(EXIT_ERROR)


@contextmanager
def _database(ctx: typer.Context) -> Iterator[sqlite3.Connection]:
    state = ctx.find_object(State)
    path = state.db_path if state is not None else default_db_path()
    try:
        connection = db.open_database(path)
    except (sqlite3.Error, db.SchemaError, OSError) as exc:
        _fail(f"cannot open database {path}: {exc}")
    try:
        yield connection
    except (service.InputError, NormalizationError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    except service.CaseNotFoundError as exc:
        _fail(str(exc))
    finally:
        connection.close()


def _report_expired_cases(path: Path) -> None:
    """Warn about expired cases. Does nothing if the database does not exist yet."""
    if not path.exists():
        return
    try:
        connection = db.open_database(path)
    except (sqlite3.Error, db.SchemaError, OSError):
        return  # The command itself reports the problem.
    try:
        count = len(service.expired_cases(connection, _now()))
    finally:
        connection.close()
    if count:
        noun = "case" if count == 1 else "cases"
        typer.echo(
            f"Warning: {count} expired {noun}. Delete with: nos-eye purge --expired",
            err=True,
        )


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"nos-eye {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help="Print the version and exit.",
            callback=_print_version,
            is_eager=True,
        ),
    ] = False,
    db_path: Annotated[
        Path | None,
        typer.Option(
            "--db",
            envvar=DB_ENV_VAR,
            help="Database file. Default: a nos-eye.db file in the per-user app folder.",
            dir_okay=False,
        ),
    ] = None,
) -> None:
    """Evidence-based OSINT tool."""
    path = db_path if db_path is not None else default_db_path()
    ctx.obj = State(db_path=path)
    if ctx.invoked_subcommand != "purge":
        _report_expired_cases(path)


# --- case -------------------------------------------------------------------------------


def _date(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d")


@case_app.command("create")
def case_create(
    ctx: typer.Context,
    name: Annotated[str, typer.Argument(help="A short name for the case.")],
    purpose: Annotated[
        str, typer.Option("--purpose", help="Why the data is collected, e.g. self-audit.")
    ],
    expires: Annotated[
        str, typer.Option("--expires", help="Retention period in days, e.g. 90d.")
    ] = "90d",
    authorization_note: Annotated[
        str | None,
        typer.Option("--authorization-note", help="What authorizes this assessment."),
    ] = None,
) -> None:
    """Create a case."""
    with _database(ctx) as connection:
        case = service.create_case(
            connection,
            name=name,
            purpose=purpose,
            now=_now(),
            retention=service.parse_retention(expires),
            authorization_note=authorization_note,
        )
    typer.echo(f"Created case {case.id}: {_clean(case.name)} (expires {_date(case.expires_at)})")


@case_app.command("list")
def case_list(ctx: typer.Context) -> None:
    """List cases."""
    with _database(ctx) as connection:
        cases = service.list_cases(connection)
    if not cases:
        typer.echo("No cases.")
        return
    now = _now()
    table = Table("ID", "Name", "Purpose", "Created", "Expires", "Status")
    for case in cases:
        table.add_row(
            str(case.id),
            Text(_clean(case.name)),
            Text(_clean(case.purpose)),
            _date(case.created_at),
            _date(case.expires_at),
            "expired" if case.is_expired(now) else "active",
        )
    _console().print(table)


@case_app.command("delete")
def case_delete(
    ctx: typer.Context,
    case_id: Annotated[int, typer.Argument(metavar="CASE", help="Case ID.")],
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
) -> None:
    """Delete a case and everything collected for it."""
    with _database(ctx) as connection:
        case: Case = service.require_case(connection, case_id)
        if not yes:
            typer.confirm(
                f"Delete case {case.id} ({_clean(case.name)}) and all of its data?",
                abort=True,
            )
        service.delete_case(connection, case_id)
    typer.echo(f"Deleted case {case_id}.")


# --- scope ------------------------------------------------------------------------------


@scope_app.command("add")
def scope_add(
    ctx: typer.Context,
    case_id: Annotated[int, typer.Argument(metavar="CASE", help="Case ID.")],
    kind: Annotated[EntityType, typer.Argument(help="Entity type, e.g. domain.")],
    value: Annotated[str, typer.Argument(help="The value, e.g. example.com.")],
    authorized: Annotated[
        bool,
        typer.Option(
            "--authorized",
            help="You own this target or have permission to assess it.",
        ),
    ] = False,
) -> None:
    """Add a value to a case scope."""
    with _database(ctx) as connection:
        entry = service.add_scope(connection, case_id, kind, value, authorized=authorized)
    status = "authorized" if entry.authorized else "not authorized"
    typer.echo(f"Scope of case {case_id}: {entry.kind.value} {_clean(entry.value)} ({status})")


@scope_app.command("list")
def scope_list(
    ctx: typer.Context,
    case_id: Annotated[int, typer.Argument(metavar="CASE", help="Case ID.")],
) -> None:
    """List the scope of a case."""
    with _database(ctx) as connection:
        entries = service.list_scope(connection, case_id)
    if not entries:
        typer.echo(f"Case {case_id} has an empty scope.")
        return
    table = Table("Kind", "Value", "Authorized")
    for entry in entries:
        table.add_row(
            entry.kind.value, Text(_clean(entry.value)), "yes" if entry.authorized else "no"
        )
    _console().print(table)


# --- purge ------------------------------------------------------------------------------


@app.command("purge")
def purge(
    ctx: typer.Context,
    expired: Annotated[
        bool, typer.Option("--expired", help="Delete every case past its expiry date.")
    ] = False,
) -> None:
    """Delete expired cases."""
    if not expired:
        raise typer.BadParameter("say what to purge: --expired", param_hint="--expired")
    with _database(ctx) as connection:
        deleted = service.purge_expired(connection, _now())
    noun = "case" if len(deleted) == 1 else "cases"
    typer.echo(f"Deleted {len(deleted)} expired {noun}.")
    for case in deleted:
        typer.echo(f"  {case.id}: {_clean(case.name)}")


def main() -> None:
    """Console script entry point."""
    app()
