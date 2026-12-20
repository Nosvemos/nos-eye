"""Command-line interface for nos-eye.

Exit codes: 0 success, 1 error, 2 incorrect usage, 3 partial result.
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from pydantic import JsonValue
from rich.console import Console
from rich.table import Table
from rich.text import Text

from nos_eye import __version__, browse, changes, service, sources
from nos_eye.config import (
    DB_ENV_VAR,
    DEFAULT_ENV_FILE,
    ENV_FILE_VAR,
    default_db_path,
    load_env_file,
)
from nos_eye.connectors.base import Connector
from nos_eye.connectors.email import syntax_problems
from nos_eye.connectors.registry import builtin_connectors
from nos_eye.dorks.providers import SearchProvider, builtin_providers
from nos_eye.dorks.runner import NOT_AUTHORIZED, DorkResult
from nos_eye.dorks.schema import DorkFileError, DorkSet, load_dorks
from nos_eye.engine import (
    DEEP_DEPTH,
    DEEP_MAX_ENTITIES,
    DEEP_MAX_REQUESTS,
    DEFAULT_CONCURRENCY,
    DEFAULT_DEPTH,
    DEFAULT_MAX_ENTITIES,
    DEFAULT_MAX_REQUESTS,
    ScanLimits,
    SourcePlan,
)
from nos_eye.models import Case, EntityType, Outcome
from nos_eye.net.clock import Clock, SystemClock
from nos_eye.net.dns import DnsResolver, RecordLookup, Resolver
from nos_eye.normalize import NormalizationError, normalize, strip_control_characters
from nos_eye.pivots import PIVOT_KINDS, SHARING_NOTE, pivot_links
from nos_eye.report.case import build_case_report
from nos_eye.report.dorks import dork_report, dorks_html, print_dorks
from nos_eye.report.html import case_html, compact
from nos_eye.report.scan import build_scan_report
from nos_eye.report.tables import CsvTable, case_csv
from nos_eye.report.terminal import print_scan_report
from nos_eye.store import db
from nos_eye.username.checker import site_connectors
from nos_eye.username.schema import SiteList, load_sites

EXIT_ERROR = 1
EXIT_PARTIAL = 3
MAX_DEPTH = 5
USERNAME_CONCURRENCY = 8

app = typer.Typer(
    name="nos-eye",
    help="Evidence-based OSINT tool.",
    no_args_is_help=True,
    add_completion=False,
)
case_app = typer.Typer(help="Create, list, extend, and delete cases.", no_args_is_help=True)
scope_app = typer.Typer(help="Manage what a case may scan.", no_args_is_help=True)
scan_app = typer.Typer(help="Scan a target within a case.", no_args_is_help=True)
dorks_app = typer.Typer(help="Search dorks: links or a search API.", no_args_is_help=True)
app.add_typer(case_app, name="case")
app.add_typer(scope_app, name="scope")
app.add_typer(scan_app, name="scan")
app.add_typer(dorks_app, name="dorks")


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
    except sqlite3.Error as exc:
        # A damaged, locked, or read-only file: say so instead of a traceback.
        _fail(f"database error in {path}: {exc}")
    finally:
        connection.close()


def _use_utf8(*streams: object) -> None:
    """Write redirected output as UTF-8.

    A pipe or file gets the system code page by default, which cannot hold every
    character a report may contain, so `report --format json > file` would fail.
    A terminal is left as it is.
    """
    for stream in streams:
        reconfigure = getattr(stream, "reconfigure", None)
        encoding = str(getattr(stream, "encoding", None) or "").lower().replace("-", "")
        isatty = getattr(stream, "isatty", None)
        if reconfigure is None or encoding == "utf8" or (isatty is not None and isatty()):
            continue
        try:
            reconfigure(encoding="utf-8", errors="backslashreplace")
        except (OSError, ValueError):
            continue


def _prepare_out(out: Path | None, *, suffixes: tuple[str, ...] | None = None) -> None:
    """Check an output file before the work starts, and make its folder."""
    if out is None:
        return
    if suffixes is not None and out.suffix.lower() not in suffixes:
        raise typer.BadParameter(
            f"the file name must end in {' or '.join(suffixes)}", param_hint="--out"
        )
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise typer.BadParameter(f"cannot create {out.parent}: {exc}", param_hint="--out") from exc


def _close_abandoned_runs(path: Path) -> None:
    """Close runs whose process died. Does nothing if the database does not exist yet."""
    if not path.exists():
        return
    try:
        connection = db.open_database(path)
    except (sqlite3.Error, db.SchemaError, OSError):
        return  # The command itself reports the problem.
    try:
        service.close_abandoned_runs(connection, _now())
    except sqlite3.Error:
        pass  # Another process holds the database; the next start tries again.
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
    except sqlite3.Error:
        return  # The command itself reports the problem.
    finally:
        connection.close()
    if count:
        noun = "case" if count == 1 else "cases"
        typer.echo(
            f"Warning: {count} expired {noun}. Delete with: nos-eye purge --expired",
            err=True,
        )


def key_names() -> frozenset[str]:
    """Every environment variable a source or search API reads its key from."""
    metas = [c.meta for c in builtin_connectors().values()]
    names = {meta.api_key_env for meta in metas}
    names |= {p.meta.api_key_env for p in builtin_providers().values()}
    return frozenset(name for name in names if name)


def _load_api_keys() -> None:
    """Read API keys from the env file, for the keys the environment does not set.

    The file is `.env` in the current directory, or the one NOS_EYE_ENV_FILE
    names. An empty NOS_EYE_ENV_FILE means no file is read.
    """
    named = os.environ.get(ENV_FILE_VAR)
    if named is not None and not named.strip():
        return
    path = Path(named) if named is not None else Path(DEFAULT_ENV_FILE)
    if named is None and not path.is_file():
        return
    try:
        load_env_file(path, key_names(), os.environ)
    except OSError as exc:
        _fail(f"cannot read the env file {path}: {exc}")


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
    _use_utf8(sys.stdout, sys.stderr)
    _load_api_keys()
    _close_abandoned_runs(path)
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


@case_app.command("extend")
def case_extend(
    ctx: typer.Context,
    case_id: Annotated[int, typer.Argument(metavar="CASE", help="Case ID.")],
    expires: Annotated[
        str, typer.Option("--expires", help="Keep the case this long from today, e.g. 30d.")
    ] = "30d",
) -> None:
    """Keep a case for longer. The period is counted from today and is never shortened."""
    with _database(ctx) as connection:
        case = service.extend_case(connection, case_id, service.parse_retention(expires), _now())
    typer.echo(f"Case {case.id} now expires {_date(case.expires_at)}.")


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


# --- scan -------------------------------------------------------------------------------


@dataclass(frozen=True)
class ScanEnvironment:
    """What a scan talks to. Tests replace `scan_environment` to avoid the network."""

    resolver: Resolver
    lookup: RecordLookup
    clock: Clock
    connectors: Mapping[str, Connector]
    keys: Mapping[str, str] = field(default_factory=dict)
    sites: SiteList | None = None


def api_keys(connectors: Mapping[str, Connector]) -> dict[str, str]:
    """API keys from the environment, for the connectors that name one."""
    names = {c.meta.api_key_env for c in connectors.values() if c.meta.api_key_env}
    return {name: os.environ[name] for name in sorted(names) if os.environ.get(name)}


def scan_environment() -> ScanEnvironment:
    resolver = DnsResolver()
    connectors = builtin_connectors()
    return ScanEnvironment(
        resolver=resolver,
        lookup=resolver,
        clock=SystemClock(),
        connectors=connectors,
        keys=api_keys(connectors),
    )


MaxRequests = Annotated[
    int,
    typer.Option(
        help="Send at most this many requests: HTTP requests, DNS lookups, and probes.", min=0
    ),
]
ReportOut = Annotated[
    Path | None,
    typer.Option("--out", help="Write the JSON report to this file.", dir_okay=False),
]
CaseOption = Annotated[int, typer.Option("--case", help="Case ID. Required.")]


def _run_scan(
    ctx: typer.Context,
    *,
    kind: EntityType,
    value: str,
    case_id: int,
    limits: ScanLimits,
    environment: ScanEnvironment,
    connectors: Mapping[str, Connector],
    out: Path | None,
    concurrency: int = DEFAULT_CONCURRENCY,
    options: Mapping[str, JsonValue] | None = None,
    sources: SourcePlan | None = None,
) -> None:
    _prepare_out(out)
    with _database(ctx) as connection:
        case = service.require_case(connection, case_id)
        try:
            result = asyncio.run(
                service.scan(
                    connection,
                    case_id=case.id,
                    kind=kind,
                    value=value,
                    resolver=environment.resolver,
                    lookup=environment.lookup,
                    clock=environment.clock,
                    connectors=connectors,
                    limits=limits,
                    keys=environment.keys,
                    concurrency=concurrency,
                    options=options,
                    sources=sources,
                )
            )
        except KeyboardInterrupt:
            typer.echo("Scan interrupted. The findings collected so far are kept.", err=True)
            raise typer.Exit(EXIT_PARTIAL) from None
        report = build_scan_report(connection, case, result, connectors)
    print_scan_report(_console(), report)
    if out is not None:
        try:
            out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        except OSError as exc:
            _fail(f"cannot write report {out}: {exc}")
        typer.echo(f"Report written to {_clean(str(out))}")
    if result.run.status != service.RunStatus.COMPLETED:
        raise typer.Exit(EXIT_PARTIAL)


DeepOption = Annotated[
    bool,
    typer.Option(
        "--deep",
        help=(
            "Deep scan: extra DNS records (CAA, SOA, DNSSEC, MTA-STS, TLS-RPT, BIMI, DKIM, "
            "SRV, CNAME) and the Common Crawl index, depth 3, and a larger budget."
        ),
    ),
]
DepthOption = Annotated[
    int | None,
    typer.Option(
        help=f"How many steps to follow from the target. Default: {DEFAULT_DEPTH}, "
        f"or {DEEP_DEPTH} with --deep.",
        min=0,
        max=MAX_DEPTH,
        show_default=False,
    ),
]
MaxEntitiesOption = Annotated[
    int | None,
    typer.Option(
        help=f"Stop recording new entities after this many. Default: {DEFAULT_MAX_ENTITIES}, "
        f"or {DEEP_MAX_ENTITIES} with --deep.",
        min=1,
        show_default=False,
    ),
]
NetworkMaxRequests = Annotated[
    int | None,
    typer.Option(
        help="Send at most this many requests: HTTP requests, DNS lookups, and probes. "
        f"Default: {DEFAULT_MAX_REQUESTS}, or {DEEP_MAX_REQUESTS} with --deep.",
        min=0,
        show_default=False,
    ),
]


def network_limits(
    *, deep: bool, depth: int | None, max_entities: int | None, max_requests: int | None
) -> ScanLimits:
    """Scan limits for a domain or IP scan; values given on the command line win."""
    return ScanLimits(
        depth=depth if depth is not None else (DEEP_DEPTH if deep else DEFAULT_DEPTH),
        max_entities=max_entities
        if max_entities is not None
        else (DEEP_MAX_ENTITIES if deep else DEFAULT_MAX_ENTITIES),
        max_requests=max_requests
        if max_requests is not None
        else (DEEP_MAX_REQUESTS if deep else DEFAULT_MAX_REQUESTS),
    )


@scan_app.command("domain")
def scan_domain(
    ctx: typer.Context,
    value: Annotated[str, typer.Argument(help="The domain, e.g. example.com.")],
    case_id: CaseOption,
    deep: DeepOption = False,
    depth: DepthOption = None,
    max_entities: MaxEntitiesOption = None,
    max_requests: NetworkMaxRequests = None,
    out: ReportOut = None,
) -> None:
    """Scan a domain: DNS, certificates, registration data, archived URLs, subdomain lists,
    reputation lists, and the Microsoft Entra tenant.

    The domain is added to the case scope if it is not there yet. Exit code 3
    means the scan finished, but some sources failed or a limit cut it short.
    """
    environment = scan_environment()
    _run_scan(
        ctx,
        kind=EntityType.DOMAIN,
        value=value,
        case_id=case_id,
        limits=network_limits(
            deep=deep, depth=depth, max_entities=max_entities, max_requests=max_requests
        ),
        environment=environment,
        connectors=environment.connectors,
        out=out,
        options={"deep": True} if deep else None,
        sources=SourcePlan.of(deep=deep),
    )


@scan_app.command("ip")
def scan_ip(
    ctx: typer.Context,
    value: Annotated[str, typer.Argument(help="The IPv4 or IPv6 address, e.g. 93.184.216.34.")],
    case_id: CaseOption,
    deep: DeepOption = False,
    depth: DepthOption = None,
    max_entities: MaxEntitiesOption = None,
    max_requests: NetworkMaxRequests = None,
    out: ReportOut = None,
) -> None:
    """Scan an IP address: registration data (RDAP), the announcing network (ASN and
    RIPEstat), Shodan InternetDB, Tor relays, and Spamhaus ZEN.

    Nothing is sent to the address itself. Host names found for it are
    recorded; they are scanned only if they are in the case scope. Exit code 3
    means some sources failed or a limit cut the scan short.
    """
    try:
        normalize(EntityType.IP, value)
    except NormalizationError as exc:
        raise typer.BadParameter(str(exc), param_hint="value") from None
    environment = scan_environment()
    _run_scan(
        ctx,
        kind=EntityType.IP,
        value=value,
        case_id=case_id,
        limits=network_limits(
            deep=deep, depth=depth, max_entities=max_entities, max_requests=max_requests
        ),
        environment=environment,
        connectors=environment.connectors,
        out=out,
        options={"deep": True} if deep else None,
        sources=SourcePlan.of(deep=deep),
    )


@scan_app.command("username")
def scan_username(
    ctx: typer.Context,
    value: Annotated[str, typer.Argument(help="The username, e.g. sample.")],
    case_id: CaseOption,
    all_sites: Annotated[
        bool,
        typer.Option(
            "--all-sites", help="Also check sites that are not verified (weak confidence)."
        ),
    ] = False,
    only: Annotated[
        str | None, typer.Option("--sites", help="Comma-separated site ids to check.")
    ] = None,
    deep: Annotated[
        bool, typer.Option("--deep", help="Deep scan: the same as --all-sites.")
    ] = False,
    max_requests: MaxRequests = DEFAULT_MAX_REQUESTS,
    concurrency: Annotated[
        int, typer.Option(help="How many sites to check at once.", min=1, max=32)
    ] = USERNAME_CONCURRENCY,
    out: ReportOut = None,
) -> None:
    """Check which sites have an account with this name.

    Only public profile pages and the sites' official public APIs are used. A
    found account means the name is taken there, not that it belongs to the
    same person.
    Exit code 3 means some sites could not be checked.
    """
    environment = scan_environment()
    all_sites = all_sites or deep
    try:
        site_list = environment.sites or load_sites()
    except (OSError, ValueError) as exc:
        _fail(f"cannot load the site list: {exc}")
    states = {"verified", "unverified"} if all_sites else {"verified"}
    wanted: set[str] | None = None
    if only is not None:
        wanted = {name.strip() for name in only.split(",") if name.strip()}
        unknown = sorted(
            wanted - {site.id for site in site_list.sites} - set(environment.connectors)
        )
        if unknown:
            raise typer.BadParameter(
                f"unknown site ids: {', '.join(unknown)}", param_hint="--sites"
            )
        by_id = {site.id: site for site in site_list.sites}
        usable = {
            name
            for name, connector in environment.connectors.items()
            if EntityType.USERNAME in connector.meta.accepts
        }
        failed = sorted(
            name
            for name in wanted - usable
            if name in by_id and by_id[name].health.state == "failed"
        )
        if failed:
            raise typer.BadParameter(
                f"these sites failed their last check and are not used: {', '.join(failed)}."
                " Check them again with tools/check_sites.py",
                param_hint="--sites",
            )
        other = sorted(name for name in wanted - usable if name not in by_id)
        if other:
            raise typer.BadParameter(
                f"not username sources: {', '.join(other)}", param_hint="--sites"
            )
        states = {"verified", "unverified"}
    chosen = {
        site.id: site
        for site in site_list.sites
        if site.health.state in states and (wanted is None or site.id in wanted)
    }
    connectors: dict[str, Connector] = {
        name: connector
        for name, connector in environment.connectors.items()
        if EntityType.USERNAME in connector.meta.accepts and (wanted is None or name in wanted)
    }
    connectors.update(site_connectors(chosen))
    if not connectors:
        _fail("no site to check; run tools/check_sites.py or pass --all-sites.")
    _run_scan(
        ctx,
        kind=EntityType.USERNAME,
        value=value,
        case_id=case_id,
        limits=ScanLimits(depth=1, max_requests=max_requests),
        environment=environment,
        connectors=connectors,
        out=out,
        concurrency=concurrency,
        options={"sites": len(chosen), "all_sites": all_sites},
    )


@scan_app.command("email")
def scan_email(
    ctx: typer.Context,
    value: Annotated[str, typer.Argument(help="The email address, e.g. me@example.com.")],
    case_id: CaseOption,
    max_requests: MaxRequests = DEFAULT_MAX_REQUESTS,
    out: ReportOut = None,
) -> None:
    """Check an email address: syntax, MX, SPF, DMARC, Gravatar, OpenPGP keys, and HIBP.

    No mail is sent and no site's login, sign-up, or password-reset page is
    contacted. HIBP needs HIBP_API_KEY; without it the check is skipped.
    Exit code 3 means some sources failed.
    """
    try:
        address = normalize(EntityType.EMAIL, value)
    except NormalizationError as exc:
        raise typer.BadParameter(str(exc), param_hint="value") from None
    problems = syntax_problems(address)
    if problems:
        raise typer.BadParameter("; ".join(problems), param_hint="value")
    environment = scan_environment()
    connectors = {
        name: connector
        for name, connector in environment.connectors.items()
        if EntityType.EMAIL in connector.meta.accepts
    }
    _run_scan(
        ctx,
        kind=EntityType.EMAIL,
        value=value,
        case_id=case_id,
        limits=ScanLimits(depth=1, max_requests=max_requests),
        environment=environment,
        connectors=connectors,
        out=out,
    )


@scan_app.command("organization")
def scan_organization(
    ctx: typer.Context,
    value: Annotated[str, typer.Argument(help='The legal name, e.g. "Example Holdings Ltd".')],
    case_id: CaseOption,
    max_requests: MaxRequests = DEFAULT_MAX_REQUESTS,
    out: ReportOut = None,
) -> None:
    """Look an organization up by its legal name in the Global LEI Index (GLEIF).

    A match means the legal name is the same, not that it is the same company:
    check the country and jurisdiction. Exit code 3 means some sources failed.
    """
    try:
        normalize(EntityType.ORGANIZATION, value)
    except NormalizationError as exc:
        raise typer.BadParameter(str(exc), param_hint="value") from None
    environment = scan_environment()
    connectors = {
        name: connector
        for name, connector in environment.connectors.items()
        if EntityType.ORGANIZATION in connector.meta.accepts
    }
    _run_scan(
        ctx,
        kind=EntityType.ORGANIZATION,
        value=value,
        case_id=case_id,
        limits=ScanLimits(depth=1, max_requests=max_requests),
        environment=environment,
        connectors=connectors,
        out=out,
    )


# --- dorks ------------------------------------------------------------------------------


class DorkMode(StrEnum):
    links = "links"
    api = "api"


DORK_MAX_REQUESTS = 50


@dataclass(frozen=True)
class DorkEnvironment:
    """What `dorks --mode api` talks to. Tests replace `dork_environment`."""

    resolver: Resolver
    clock: Clock
    providers: Mapping[str, SearchProvider]
    keys: Mapping[str, str]


def dork_environment() -> DorkEnvironment:
    providers = builtin_providers()
    names = {p.meta.api_key_env for p in providers.values() if p.meta.api_key_env}
    keys = {name: os.environ[name] for name in names if os.environ.get(name)}
    return DorkEnvironment(
        resolver=DnsResolver(), clock=SystemClock(), providers=providers, keys=keys
    )


def _load_dork_set() -> DorkSet:
    try:
        return load_dorks()
    except DorkFileError as exc:
        _fail(str(exc))


def _write_dork_output(
    out: Path,
    results: list[DorkResult],
    report: dict[str, JsonValue],
    *,
    provider: str | None,
    keep_results: bool,
) -> None:
    try:
        if out.suffix.lower() in (".html", ".htm"):
            page = dorks_html(
                results, target=str(report["target"]), provider=provider, keep_results=keep_results
            )
            out.write_text(page, encoding="utf-8")
        else:
            out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError as exc:
        _fail(f"cannot write {out}: {exc}")
    typer.echo(f"Written to {_clean(str(out))}")


def _run_dorks(
    ctx: typer.Context,
    *,
    target_kind: str,
    values: dict[str, str],
    case_id: int,
    mode: DorkMode,
    provider_name: str | None,
    categories: list[str] | None,
    max_requests: int,
    save: bool,
    out: Path | None,
) -> None:
    dork_set = _load_dork_set()
    if categories:
        unknown = sorted(set(categories) - set(dork_set.categories()))
        if unknown:
            raise typer.BadParameter(
                f"unknown categories: {', '.join(unknown)}."
                f" Choose from: {', '.join(sorted(dork_set.categories()))}",
                param_hint="--category",
            )
    if mode is DorkMode.links and (provider_name or save):
        raise typer.BadParameter("--provider and --save need --mode api", param_hint="--mode")
    _prepare_out(out, suffixes=(".html", ".htm", ".json"))
    with _database(ctx) as connection:
        if mode is DorkMode.links:
            results = service.plan_dorks(
                connection,
                case_id=case_id,
                values=values,
                dorks=dork_set.dorks,
                categories=categories,
            )
            provider = None
        else:
            environment = dork_environment()
            name = provider_name or "brave"
            provider = environment.providers.get(name)
            if provider is None:
                raise typer.BadParameter(
                    f"unknown provider {name}; choose {', '.join(environment.providers)}",
                    param_hint="--provider",
                )
            env = provider.meta.api_key_env
            dork_run = asyncio.run(
                service.run_dorks_api(
                    connection,
                    case_id=case_id,
                    target_kind=target_kind,
                    values=values,
                    dorks=dork_set.dorks,
                    provider=provider,
                    api_key=environment.keys.get(env) if env else None,
                    resolver=environment.resolver,
                    clock=environment.clock,
                    max_requests=max_requests,
                    categories=categories,
                    save=save,
                )
            )
            results = dork_run.results
    if not results:
        typer.echo("No dork applies to this target.")
        return
    print_dorks(_console(), results)
    skipped = [result for result in results if result.query is None]
    runnable = len(results) - len(skipped)
    summary = f"{len(results)} dorks: {runnable} ready, {len(skipped)} skipped"
    if mode is DorkMode.links:
        summary += ". No search requests were sent."
    typer.echo(summary)
    if any(result.reason == NOT_AUTHORIZED for result in skipped):
        typer.echo(
            f"To run the skipped exposure dorks on your own domain: "
            f"nos-eye scope add {case_id} domain <domain> --authorized"
        )
    if provider is not None:
        typer.echo(provider.storage_note)
        if save:
            typer.echo(f"Saved {dork_run.saved} results to case {case_id}.")
    if out is not None:
        # A results file is storage too: hits go into it only where they may be kept.
        keep_results = provider is None or (save and provider.results_storable)
        used = None if provider is None else provider.meta.name
        report = dork_report(
            results,
            mode=mode.value,
            target=values[target_kind],
            provider=used,
            keep_results=keep_results,
        )
        _write_dork_output(out, results, report, provider=used, keep_results=keep_results)
    if mode is DorkMode.api and any(
        result.query is not None and result.outcome not in (Outcome.FOUND, Outcome.NOT_FOUND)
        for result in results
    ):
        raise typer.Exit(EXIT_PARTIAL)


ModeOption = Annotated[
    DorkMode,
    typer.Option(help="links: build search links and send nothing. api: use a search API."),
]
ProviderOption = Annotated[
    str | None, typer.Option("--provider", help="Search API for --mode api: brave or mojeek.")
]
CategoryOption = Annotated[
    list[str] | None, typer.Option("--category", help="Only this category. Repeatable.")
]
DorkRequests = Annotated[int, typer.Option(help="Send at most this many API requests.", min=0)]
SaveOption = Annotated[
    bool,
    typer.Option("--save", help="Store API results in the case (Mojeek with storage rights only)."),
]
DorkOut = Annotated[
    Path | None,
    typer.Option("--out", help="Write .html (clickable links) or .json.", dir_okay=False),
]


@dorks_app.command("domain")
def dorks_domain(
    ctx: typer.Context,
    value: Annotated[str, typer.Argument(help="The domain, e.g. example.com.")],
    case_id: CaseOption,
    org: Annotated[
        str | None, typer.Option("--org", help="Organization name for organization dorks.")
    ] = None,
    mode: ModeOption = DorkMode.links,
    provider: ProviderOption = None,
    category: CategoryOption = None,
    max_requests: DorkRequests = DORK_MAX_REQUESTS,
    save: SaveOption = False,
    out: DorkOut = None,
) -> None:
    """Search dorks for a domain. Exposure dorks need an authorized scope entry."""
    values = {"domain": value}
    if org is not None:
        values["organization"] = org
    _run_dorks(
        ctx,
        target_kind="domain",
        values=values,
        case_id=case_id,
        mode=mode,
        provider_name=provider,
        categories=category,
        max_requests=max_requests,
        save=save,
        out=out,
    )


def _single_dorks(kind: str, help_text: str) -> None:
    @dorks_app.command(kind, help=help_text)
    def command(
        ctx: typer.Context,
        value: Annotated[str, typer.Argument(help="The value to search for.")],
        case_id: CaseOption,
        mode: ModeOption = DorkMode.links,
        provider: ProviderOption = None,
        category: CategoryOption = None,
        max_requests: DorkRequests = DORK_MAX_REQUESTS,
        save: SaveOption = False,
        out: DorkOut = None,
    ) -> None:
        _run_dorks(
            ctx,
            target_kind=kind,
            values={kind: value},
            case_id=case_id,
            mode=mode,
            provider_name=provider,
            categories=category,
            max_requests=max_requests,
            save=save,
            out=out,
        )


_single_dorks("username", "Search dorks for a username.")
_single_dorks("email", "Search dorks for an email address.")
_single_dorks("organization", "Search dorks for an organization name.")


@dorks_app.command("list")
def dorks_list() -> None:
    """List every dork."""
    dork_set = _load_dork_set()
    console = _console()
    for category in dork_set.categories():
        console.print(Text(category, style="bold underline"))
        for dork in dork_set.dorks:
            if dork.category != category:
                continue
            line = Text(f"  {dork.id}", style="bold")
            line.append(f"  needs {', '.join(dork.requires)}", style="dim")
            if dork.scope == "authorized":
                line.append("  authorized only", style="yellow")
            console.print(line)
            console.print(Text(f"    {dork.query}"))
    typer.echo(f"{len(dork_set.dorks)} dorks in {len(dork_set.categories())} categories.")


# --- report -----------------------------------------------------------------------------


class ReportFormat(StrEnum):
    HTML = "html"
    CSV = "csv"
    JSON = "json"


def write_text(out: Path, text: str) -> None:
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="")
    except OSError as exc:
        _fail(f"cannot write {out}: {exc}")


@app.command("report")
def report(
    ctx: typer.Context,
    case_id: Annotated[int, typer.Argument(help="Case ID.")],
    format_: Annotated[
        ReportFormat, typer.Option("--format", help="html, csv, or json.")
    ] = ReportFormat.HTML,
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            help="Write the report to this file instead of standard output.",
            dir_okay=False,
        ),
    ] = None,
    table: Annotated[
        CsvTable, typer.Option("--table", help="For CSV: findings, relations, or not-checked.")
    ] = CsvTable.FINDINGS,
) -> None:
    """Report everything a case holds: findings, relations, unchecked sources, and method."""
    with _database(ctx) as connection:
        case = service.require_case(connection, case_id)
        data = build_case_report(connection, case, builtin_connectors(), _now())
    if format_ is ReportFormat.HTML:
        text = case_html(data)
    elif format_ is ReportFormat.CSV:
        text = case_csv(data, table)
    else:
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if out is None:
        typer.echo(text, nl=False)
        return
    write_text(out, text)
    summary = data["summary"]
    assert isinstance(summary, dict)
    typer.echo(
        f"Wrote the {format_.value} report of case {case.id} to {out}: "
        f"{summary['findings']} findings, {summary['relations']} relations, "
        f"{summary['inferred_relations']} inferred, "
        f"{summary['sources_not_checked']} sources not checked."
    )


# --- changes ----------------------------------------------------------------------------


def _changes_table(title: str, rows: list[JsonValue], extra: str | None = None) -> Table:
    table = Table(title=title, title_justify="left")
    table.add_column("Entity", overflow="fold")
    table.add_column("Source", no_wrap=True)
    table.add_column("Kind", no_wrap=True)
    table.add_column("Data", overflow="fold")
    if extra is not None:
        table.add_column(extra, overflow="fold")
    for row in rows:
        assert isinstance(row, dict)
        cells = [
            str(row["entity"]),
            str(row["source"]),
            str(row["kind"]),
            json.dumps(row["data"], ensure_ascii=False, sort_keys=True),
        ]
        if extra is not None:
            cells.append(str(row["why"]))
        table.add_row(*(Text(_clean(cell)) for cell in cells))
    return table


@app.command("changes")
def changes_command(
    ctx: typer.Context,
    case_id: Annotated[int, typer.Argument(help="Case ID.")],
    from_run: Annotated[
        int | None, typer.Option("--from", help="The older run. Default: the run before --to.")
    ] = None,
    to_run: Annotated[
        int | None, typer.Option("--to", help="The newer run. Default: the newest run.")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON instead of tables.")] = False,
) -> None:
    """Show what changed between two runs of the same target.

    By default the newest finished run is compared with the run of the same
    target before it. A finding the newer run did not produce again is "gone"
    only if its source answered without failures; otherwise it is listed as
    not rechecked, with the reason.
    """
    with _database(ctx) as connection:
        old, new = changes.pick_runs(connection, case_id, from_run=from_run, to_run=to_run)
        report = changes.run_changes(connection, case_id, old, new)
    if as_json:
        typer.echo(json.dumps(report, indent=2, ensure_ascii=False))
        return
    summary = report["summary"]
    assert isinstance(summary, dict)
    console = _console()
    console.print(
        Text(
            _clean(
                f"Changes in case {case_id}: run {old.id} -> run {new.id} "
                f"({new.options.get('kind', '')} {new.options.get('target', '')})"
            ),
            style="bold",
        )
    )
    console.print(
        f"{summary['added']} added, {summary['gone']} gone, "
        f"{summary['not_rechecked']} not rechecked, {summary['unchanged']} unchanged, "
        f"{summary['confidence_changed']} with a new confidence.",
        markup=False,
    )
    for title, key, extra in (
        ("Added", "added", None),
        ("Gone (the source answered and did not report it again)", "gone", None),
        (
            "Not rechecked (the newer run could not confirm or rule these out)",
            "not_rechecked",
            "Why",
        ),
    ):
        rows = report[key]
        assert isinstance(rows, list)
        if rows:
            console.print(_changes_table(title, rows, extra))
    moved = report["confidence_changed"]
    assert isinstance(moved, list)
    if moved:
        table = Table(title="Confidence changed", title_justify="left")
        for column in ("Entity", "Source", "Kind", "From", "To"):
            table.add_column(column, overflow="fold")
        for row in moved:
            assert isinstance(row, dict)
            table.add_row(
                *(Text(_clean(str(row[k]))) for k in ("entity", "source", "kind", "from", "to"))
            )
        console.print(table)


# --- sources ----------------------------------------------------------------------------

DEFAULT_RECENT_DAYS = 7


def _outcome_text(counts: Mapping[str, JsonValue]) -> str:
    return ", ".join(f"{count} {outcome}" for outcome, count in counts.items()) or "-"


@app.command("sources")
def sources_command(
    ctx: typer.Context,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON instead of a table.")] = False,
    days: Annotated[
        int, typer.Option(help="Count the outcomes of the last DAYS days.", min=1, max=3650)
    ] = DEFAULT_RECENT_DAYS,
) -> None:
    """List every source: status, API key (set or not), rate limit, and terms.

    Key values are never shown. Recent outcomes are counted over all cases in
    the database; nothing is sent to any source.
    """
    state = ctx.find_object(State)
    path = state.db_path if state is not None else default_db_path()
    recent: dict[str, dict[str, int]] = {}
    if path.exists():
        with _database(ctx) as connection:
            recent = sources.recent_outcomes(connection, _now() - timedelta(days=days))
    environ = dict(os.environ)
    rows = [
        sources.source_row(connector.meta, kind="scan", environ=environ, recent=recent)
        for connector in builtin_connectors().values()
    ] + [
        sources.source_row(provider.meta, kind="search", environ=environ, recent=recent)
        for provider in builtin_providers().values()
    ]
    try:
        sites = sources.site_summary(load_sites(), recent)
    except (OSError, ValueError) as exc:
        _fail(f"cannot load the site list: {exc}")
    if as_json:
        report = {"days": days, "sources": rows, "username_sites": sites}
        typer.echo(json.dumps(report, indent=2, ensure_ascii=False))
        return
    table = Table(title=f"Sources (outcomes of the last {days} days)", show_lines=False)
    table.add_column("Source", no_wrap=True)
    for column in ("Used for", "Status", "API key", "Rate", "Storage", "Commercial", "Recent"):
        table.add_column(column, overflow="fold")
    for row in rows:
        key = row["key"]
        assert isinstance(key, dict)
        if key["env"] is None:
            key_text = "-"
        else:
            setting = "set" if key["set"] else "not set"
            need = "required" if key["required"] else "optional"
            key_text = f"{key['env']} ({setting}, {need})"
        accepts = row["accepts"]
        assert isinstance(accepts, list)
        recent_counts = row["recent"]
        assert isinstance(recent_counts, dict)
        status_text = Text(str(row["status"]))
        status_text.stylize("green" if row["status"] == sources.READY else "yellow")
        table.add_row(
            str(row["name"]),
            (", ".join(str(item) for item in accepts) or str(row["kind"]))
            + (" (authorized only)" if row.get("needs_authorization") else ""),
            status_text,
            key_text,
            str(row["rate"]),
            str(row["storage"]),
            str(row["commercial_use"]),
            _outcome_text(recent_counts),
        )
    console = _console()
    console.print(table)
    site_recent = sites["recent"]
    assert isinstance(site_recent, dict)
    console.print(
        f"Username site list: {sites['total']} sites, {sites['verified']} verified, "
        f"{sites['unverified']} unverified, {sites['failed']} failed. "
        f"Recent: {_outcome_text(site_recent)}. List them by id with `nos-eye sites`.",
        markup=False,
        highlight=False,
    )
    console.print(
        "Terms and limits for each source: docs/sources.md.", markup=False, highlight=False
    )


class SiteState(StrEnum):
    verified = "verified"
    unverified = "unverified"
    failed = "failed"


@app.command("sites")
def sites_command(
    ctx: typer.Context,
    state: Annotated[
        SiteState | None, typer.Option(help="Show only the sites in this health state.")
    ] = None,
    search: Annotated[
        str | None, typer.Option(help="Show only sites whose id or name contains this text.")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON instead of a table.")] = False,
    days: Annotated[
        int, typer.Option(help="Count the outcomes of the last DAYS days.", min=1, max=3650)
    ] = DEFAULT_RECENT_DAYS,
) -> None:
    """List the username sites by id, for `scan username --sites`.

    Verified sites are checked in every username scan. Unverified sites are
    checked only when named with --sites, or with --all-sites or --deep.
    Failed sites are never checked.
    Nothing is sent to any site.
    """
    state_db = ctx.find_object(State)
    path = state_db.db_path if state_db is not None else default_db_path()
    recent: dict[str, dict[str, int]] = {}
    if path.exists():
        with _database(ctx) as connection:
            recent = sources.recent_outcomes(connection, _now() - timedelta(days=days))
    try:
        site_list = load_sites()
    except (OSError, ValueError) as exc:
        _fail(f"cannot load the site list: {exc}")
    rows = sources.site_rows(site_list, recent, state=None if state is None else state.value)
    if search:
        needle = search.strip().lower()
        rows = [
            row for row in rows if needle in str(row["id"]) or needle in str(row["name"]).lower()
        ]
    if as_json:
        typer.echo(json.dumps({"days": days, "sites": rows}, indent=2, ensure_ascii=False))
        return
    table = Table(title=f"Username sites ({len(rows)} shown, outcomes of the last {days} days)")
    table.add_column("Id", no_wrap=True)
    for column in ("Name", "Category", "State", "Checked", "Recent"):
        table.add_column(column, overflow="fold")
    for row in rows:
        recent_counts = row["recent"]
        assert isinstance(recent_counts, dict)
        state_text = Text(str(row["state"]))
        state_text.stylize(
            {"verified": "green", "unverified": "yellow", "failed": "red"}[str(row["state"])]
        )
        checked = row["checked_at"]
        table.add_row(
            Text(str(row["id"])),
            Text(str(row["name"])),
            Text(str(row["category"])),
            state_text,
            Text(str(checked)[:10] if checked else "-"),
            Text(_outcome_text(recent_counts)),
        )
    console = _console()
    console.print(table)
    console.print(
        "Name sites with `nos-eye scan username NAME --sites id1,id2`.",
        markup=False,
        highlight=False,
    )


# --- pivots -----------------------------------------------------------------------------


@app.command("pivots")
def pivots_command(
    kind: Annotated[
        str,
        typer.Argument(
            help="What the value is: " + ", ".join(PIVOT_KINDS) + ".",
            show_default=False,
        ),
    ],
    value: Annotated[str, typer.Argument(help="The value, e.g. example.com.")],
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON instead of a table.")] = False,
) -> None:
    """Print links that open a value in public OSINT indexes (crt.sh, Shodan, VirusTotal, ...).

    Nothing is sent anywhere: the links are for you to open. Opening one sends
    the value to that site.
    """
    entity_type = PIVOT_KINDS.get(kind.strip().lower())
    if entity_type is None:
        raise typer.BadParameter(f"choose one of: {', '.join(PIVOT_KINDS)}", param_hint="kind")
    try:
        links = pivot_links(entity_type, value)
    except NormalizationError as exc:
        raise typer.BadParameter(str(exc), param_hint="value") from None
    if as_json:
        payload = {
            "kind": entity_type.value,
            "value": normalize(entity_type, value),
            "note": SHARING_NOTE,
            "links": [
                {"name": link.name, "category": link.category, "url": link.url} for link in links
            ],
        }
        typer.echo(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    console = _console()
    table = Table(title=Text(f"Pivot links for {_clean(value)}"))
    table.add_column("Category", no_wrap=True)
    table.add_column("Site", no_wrap=True)
    table.add_column("Link", overflow="fold")
    for link in links:
        table.add_row(
            Text(link.category), Text(link.name), Text(link.url, style=f"link {link.url}")
        )
    console.print(table)
    console.print(SHARING_NOTE, markup=False, highlight=False)


# --- search -------------------------------------------------------------------------------


@app.command("search")
def search_command(
    ctx: typer.Context,
    text: Annotated[str, typer.Argument(help="Text to look for, e.g. a domain or a site name.")],
    case_id: Annotated[
        int | None, typer.Option("--case", help="Search only this case.", show_default=False)
    ] = None,
    limit: Annotated[
        int, typer.Option(help="Most entities and findings to show of each.", min=1, max=5000)
    ] = browse.SEARCH_LIMIT,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON instead of tables.")] = False,
) -> None:
    """Search what earlier scans stored, in every case or one. Sends nothing anywhere."""
    with _database(ctx) as connection:
        if case_id is not None:
            service.require_case(connection, case_id)
        try:
            hits = browse.search(connection, text, case_id=case_id, limit=limit)
        except browse.QueryError as exc:
            raise typer.BadParameter(str(exc), param_hint="text") from None
    if as_json:
        payload = {
            "query": hits.query,
            "truncated": hits.truncated,
            "entities": [
                {
                    "case": e.case_id,
                    "id": e.id,
                    "type": e.type.value,
                    "value": e.value,
                    "last_seen": e.last_seen.isoformat(),
                }
                for e in hits.entities
            ],
            "findings": [
                {
                    "case": f.case_id,
                    "id": f.id,
                    "entity": (
                        f"{hits.finding_entities[f.entity_id].type.value}:"
                        f"{hits.finding_entities[f.entity_id].normalized}"
                        if f.entity_id in hits.finding_entities
                        else None
                    ),
                    "source": f.source,
                    "kind": f.kind,
                    "confidence": f.confidence.value,
                    "data": dict(f.data),
                }
                for f in hits.findings
            ],
        }
        typer.echo(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    console = _console()
    entities = Table(title=Text(f"Entities containing {_clean(hits.query)}"))
    for column in ("Case", "Type", "Value"):
        entities.add_column(column, overflow="fold")
    for e in hits.entities:
        entities.add_row(Text(str(e.case_id)), Text(e.type.value), Text(_clean(e.value)))
    findings = Table(title=Text(f"Findings containing {_clean(hits.query)}"))
    for column in ("Case", "ID", "Entity", "Source", "Kind", "Data"):
        findings.add_column(column, overflow="fold")
    for f in hits.findings:
        entity = hits.finding_entities.get(f.entity_id)
        findings.add_row(
            Text(str(f.case_id)),
            Text(str(f.id)),
            Text(_clean(f"{entity.type.value}:{entity.normalized}") if entity else ""),
            Text(f.source),
            Text(f.kind),
            Text(compact(f.data)),
        )
    console.print(entities)
    console.print(findings)
    if hits.truncated:
        console.print(
            f"Only the first {hits.limit} of each are shown; use --limit or longer text.",
            markup=False,
            highlight=False,
        )


# --- web --------------------------------------------------------------------------------

DEFAULT_WEB_PORT = 8000


@app.command("web")
def web(
    ctx: typer.Context,
    port: Annotated[
        int, typer.Option(help="Port on 127.0.0.1 to listen on.", min=1024, max=65535)
    ] = DEFAULT_WEB_PORT,
) -> None:
    """Open the local web UI on http://127.0.0.1:PORT.

    It listens only on 127.0.0.1, so other machines cannot reach it. There is
    no option to change that. Press Ctrl+C to stop; a running scan is then
    marked interrupted and its findings are kept.
    """
    from nos_eye.web.app import LOCALHOST, create_app, serve

    state: State = ctx.obj
    try:
        application = create_app(state.db_path, port=port, environment=lambda: scan_environment())
    except (sqlite3.Error, db.SchemaError, OSError) as exc:
        _fail(f"cannot open the database {state.db_path}: {exc}")
    typer.echo(f"nos-eye web UI: http://{LOCALHOST}:{port}/  (Ctrl+C to stop)")
    try:
        serve(application, port)
    except OSError as exc:
        _fail(f"cannot listen on {LOCALHOST}:{port}: {exc}")


# --- purge ------------------------------------------------------------------------------


@app.command("purge")
def purge(
    ctx: typer.Context,
    expired: Annotated[
        bool, typer.Option("--expired", help="Delete every case past its expiry date.")
    ] = False,
) -> None:
    """Delete expired cases, and findings whose source allows keeping them only for a time."""
    if not expired:
        raise typer.BadParameter("say what to purge: --expired", param_hint="--expired")
    with _database(ctx) as connection:
        now = _now()
        deleted = service.purge_expired(connection, now)
        findings = service.purge_expired_findings(connection, now)
    noun = "case" if len(deleted) == 1 else "cases"
    typer.echo(f"Deleted {len(deleted)} expired {noun}.")
    for case in deleted:
        typer.echo(f"  {case.id}: {_clean(case.name)}")
    if findings:
        finding_noun = "finding" if findings == 1 else "findings"
        typer.echo(f"Deleted {findings} expired {finding_noun} from cases that are kept.")


def main() -> None:
    """Console script entry point."""
    app()
