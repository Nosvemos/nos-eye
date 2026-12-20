"""The local web UI (PLAN.md Phase 8): a JSON API and the app that uses it.

The app is built from ``frontend/`` (React, Tailwind, shadcn/ui components)
and the built files ship inside the package, so running the UI needs no Node.

Rules (PLAN.md section 12):

- It listens only on 127.0.0.1. There is no option to listen elsewhere.
- Every request must carry a Host header naming that address and port, which
  stops DNS rebinding from another site.
- Every request that changes something must be JSON, carry the session's CSRF
  token in a header, and come from the same origin, so another site cannot
  make the browser start a scan.
- The Content Security Policy allows only the app's own scripts, styles, and
  fonts. Nothing is loaded from another site.

One scan runs at a time, so the per-source rate limits of the gateway hold.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterator, Mapping, Sequence
from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import JsonValue

from nos_eye import __version__, browse, changes, service, sources
from nos_eye.connectors.base import Connector
from nos_eye.connectors.email import syntax_problems
from nos_eye.connectors.registry import builtin_connectors
from nos_eye.dorks.providers import builtin_providers
from nos_eye.dorks.render import SEARCH_ENGINES
from nos_eye.dorks.runner import NOT_AUTHORIZED, DorkResult
from nos_eye.dorks.schema import DorkFileError, load_dorks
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
from nos_eye.models import EntityType, Outcome
from nos_eye.normalize import NormalizationError, normalize
from nos_eye.pivots import PIVOT_KINDS, SHARING_NOTE, pivot_links
from nos_eye.report.case import build_case_report
from nos_eye.report.dorks import dork_report, dorks_html
from nos_eye.report.graph import Graph, layout, legend
from nos_eye.report.html import case_html
from nos_eye.report.tables import CsvTable, case_csv
from nos_eye.store import db
from nos_eye.username.checker import site_connectors
from nos_eye.username.schema import load_sites

if TYPE_CHECKING:
    from nos_eye.cli import DorkEnvironment, ScanEnvironment

# Outcomes that leave a question open: never shown as "nothing found".
NOT_ANSWERED = frozenset({Outcome.BLOCKED, Outcome.UNKNOWN, Outcome.ERROR})
logger = logging.getLogger(__name__)

LOCALHOST = "127.0.0.1"
MAX_BODY_BYTES = 64 * 1024
RECENT_RUNS = 8
RUN_FINDINGS = 20
MAX_DEPTH = 5
USERNAME_CONCURRENCY = 8
MAX_USERNAME_CONCURRENCY = 32
DORK_MAX_REQUESTS = 50
DORK_MODES = ("links", "api")
SCAN_KINDS = {
    "domain": EntityType.DOMAIN,
    "ip": EntityType.IP,
    "username": EntityType.USERNAME,
    "email": EntityType.EMAIL,
    "organization": EntityType.ORGANIZATION,
}
SCOPE_KINDS = tuple(kind.value for kind in EntityType)

CSRF_HEADER = "x-csrf-token"


def content_security_policy(nonce: str | None = None) -> str:
    """Only the app's own files. Style elements need the page's nonce.

    Some components add a small style element at run time, for example to stop
    the page scrolling behind a dialog; the nonce lets those through and nothing else.
    """
    styles = "'self'" if nonce is None else f"'self' 'nonce-{nonce}'"
    return (
        "default-src 'none'; script-src 'self'; "
        f"style-src {styles}; img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )


CSP = content_security_policy()
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class CsrfError(Exception):
    """A state-changing request without a valid token or from another origin."""


class ScanBusyError(Exception):
    def __init__(self, case_id: int, run_id: int) -> None:
        super().__init__("A scan is already running.")
        self.case_id = case_id
        self.run_id = run_id


@dataclass(frozen=True)
class ScanPlan:
    kind: EntityType
    value: str
    connectors: Mapping[str, Connector]
    limits: ScanLimits
    concurrency: int
    options: dict[str, JsonValue]
    sources: SourcePlan = field(default_factory=SourcePlan)


@dataclass
class WebState:
    db_path: Path
    port: int
    environment: Callable[[], ScanEnvironment]
    dork_environment: Callable[[], DorkEnvironment]
    token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    task: asyncio.Task[Any] | None = None
    running: tuple[int, int] | None = None  # (case id, run id)

    @property
    def allowed_hosts(self) -> frozenset[str]:
        return frozenset({f"{LOCALHOST}:{self.port}", f"localhost:{self.port}"})

    @property
    def allowed_origins(self) -> frozenset[str]:
        return frozenset(f"http://{host}" for host in self.allowed_hosts)

    def busy(self) -> tuple[int, int] | None:
        if self.task is not None and not self.task.done():
            return self.running
        return None


# --- Helpers ---------------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(UTC)


def _same_origin(request: Request, state: WebState) -> bool:
    origin = request.headers.get("origin")
    if origin is not None:
        return origin in state.allowed_origins
    referer = request.headers.get("referer")
    if referer is not None:
        parts = urlsplit(referer)
        return f"{parts.scheme}://{parts.netloc}" in state.allowed_origins
    fetch_site = request.headers.get("sec-fetch-site")
    return fetch_site in (None, "same-origin", "none")


async def read_json(request: Request, state: WebState) -> dict[str, Any]:
    """A JSON object from the app, after the CSRF checks."""
    if not _same_origin(request, state):
        raise CsrfError("The request came from another site.")
    # Compared as bytes: a header may hold characters a text comparison refuses.
    sent = request.headers.get(CSRF_HEADER, "").encode("utf-8")
    if not hmac.compare_digest(sent, state.token.encode("utf-8")):
        raise CsrfError("The session token is missing or wrong. Reload the page and try again.")
    media = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media != "application/json":
        raise CsrfError("Requests that change something must be JSON.")
    declared = request.headers.get("content-length", "")
    # More digits than the limit has cannot be a smaller number.
    if (
        declared.isascii()
        and declared.isdigit()
        and (len(declared) > len(str(MAX_BODY_BYTES)) or int(declared) > MAX_BODY_BYTES)
    ):
        raise service.InputError("The request is too large.")
    # Read piece by piece, so a missing or wrong length cannot make the server
    # hold more than the limit.
    received = bytearray()
    async for piece in request.stream():
        received += piece
        if len(received) > MAX_BODY_BYTES:
            raise service.InputError("The request is too large.")
    body = bytes(received)
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise service.InputError("The request is not valid JSON.") from None
    if not isinstance(data, dict):
        raise service.InputError("The request must be a JSON object.")
    return data


def _text(data: Mapping[str, Any], name: str) -> str:
    value = data.get(name)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise service.InputError(f"{name} must be text.")
    return value


def _flag(data: Mapping[str, Any], name: str) -> bool:
    return data.get(name) is True


def _int(data: Mapping[str, Any], name: str, default: int, low: int, high: int) -> int:
    raw = data.get(name)
    if raw is None or raw == "":
        return default
    if isinstance(raw, bool):
        raise service.InputError(f"{name} must be a whole number.")
    try:
        value = int(raw)
    except (TypeError, ValueError, OverflowError):
        raise service.InputError(f"{name} must be a whole number.") from None
    if not low <= value <= high:
        raise service.InputError(f"{name} must be between {low} and {high}.")
    return value


def plan_scan(
    environment: ScanEnvironment,
    *,
    kind: str,
    value: str,
    depth: int,
    max_requests: int,
    all_sites: bool,
    deep: bool = False,
    max_entities: int = DEFAULT_MAX_ENTITIES,
    sites: str = "",
    concurrency: int = USERNAME_CONCURRENCY,
) -> ScanPlan:
    """Which connectors and limits a scan uses; the same choices as the CLI makes.

    A deep scan raises the depth, entity limit and request budget to at least
    the deep defaults, adds the deep sources, and checks every username site.
    `sites` names the username sites to check, as `--sites` does.
    """
    entity_type = SCAN_KINDS.get(kind)
    if entity_type is None:
        raise service.InputError(f"Choose one of: {', '.join(SCAN_KINDS)}.")
    if not value.strip():
        raise service.InputError("Enter a value to scan.")
    options: dict[str, JsonValue] = {"started_from": "web"}
    if deep:
        options["deep"] = True
    if entity_type in (EntityType.DOMAIN, EntityType.IP):
        if entity_type is EntityType.IP:
            try:
                normalize(EntityType.IP, value)
            except NormalizationError as exc:
                raise service.InputError(str(exc)) from None
        limits = (
            ScanLimits(
                depth=max(depth, DEEP_DEPTH),
                max_entities=max(max_entities, DEEP_MAX_ENTITIES),
                max_requests=max(max_requests, DEEP_MAX_REQUESTS),
            )
            if deep
            else ScanLimits(depth=depth, max_entities=max_entities, max_requests=max_requests)
        )
        return ScanPlan(
            entity_type,
            value,
            environment.connectors,
            limits,
            DEFAULT_CONCURRENCY,
            options,
            SourcePlan.of(deep=deep),
        )
    all_sites = all_sites or deep
    if entity_type in (EntityType.EMAIL, EntityType.ORGANIZATION):
        try:
            normalized = normalize(entity_type, value)
        except NormalizationError as exc:
            raise service.InputError(str(exc)) from None
        if entity_type is EntityType.EMAIL:
            problems = syntax_problems(normalized)
            if problems:
                raise service.InputError("; ".join(problems))
        connectors = {
            name: connector
            for name, connector in environment.connectors.items()
            if entity_type in connector.meta.accepts
        }
        return ScanPlan(
            entity_type,
            value,
            connectors,
            ScanLimits(depth=1, max_requests=max_requests),
            DEFAULT_CONCURRENCY,
            options,
        )
    try:
        site_list = environment.sites or load_sites()
    except (OSError, ValueError) as exc:
        raise service.InputError(f"Cannot load the site list: {exc}") from None
    states = {"verified", "unverified"} if all_sites else {"verified"}
    wanted: set[str] | None = None
    if sites.strip():
        wanted = {name.strip() for name in sites.split(",") if name.strip()}
        unknown = sorted(
            wanted - {site.id for site in site_list.sites} - set(environment.connectors)
        )
        if unknown:
            raise service.InputError(f"Unknown site ids: {', '.join(unknown)}.")
        states = {"verified", "unverified"}
    chosen = {
        site.id: site
        for site in site_list.sites
        if site.health.state in states and (wanted is None or site.id in wanted)
    }
    connectors = {
        name: connector
        for name, connector in environment.connectors.items()
        if EntityType.USERNAME in connector.meta.accepts and (wanted is None or name in wanted)
    }
    connectors.update(site_connectors(chosen))
    if not connectors:
        raise service.InputError("No site to check. Turn on unverified sites or name the sites.")
    options.update({"sites": len(chosen), "all_sites": all_sites})
    return ScanPlan(
        entity_type,
        value,
        connectors,
        ScanLimits(depth=1, max_requests=max_requests),
        concurrency,
        options,
    )


async def start_scan(state: WebState, case_id: int, plan: ScanPlan) -> int:
    """Start a scan in the background and return its run id once the run exists."""
    busy = state.busy()
    if busy is not None:
        raise ScanBusyError(*busy)
    environment = state.environment()
    loop = asyncio.get_running_loop()
    started: asyncio.Future[int] = loop.create_future()

    def on_start(run: Any) -> None:
        state.running = (case_id, run.id)
        if not started.done():
            started.set_result(run.id)

    async def job() -> None:
        connection = db.connect(state.db_path)
        try:
            await service.scan(
                connection,
                case_id=case_id,
                kind=plan.kind,
                value=plan.value,
                resolver=environment.resolver,
                lookup=environment.lookup,
                clock=environment.clock,
                connectors=plan.connectors,
                limits=plan.limits,
                keys=environment.keys,
                concurrency=plan.concurrency,
                options=plan.options,
                on_start=on_start,
                sources=plan.sources,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not started.done():
                started.set_exception(exc)
            else:
                logger.exception("The scan of case %s failed", case_id)
        finally:
            connection.close()
            if state.running is not None and state.running[0] == case_id:
                state.running = None

    # Claim the slot before the task starts: until the run exists its id is 0, and a
    # second scan or a delete of this case is refused in the meantime.
    state.running = (case_id, 0)
    state.task = asyncio.create_task(job())
    return await started


# --- Serving the built app -----------------------------------------------------------------

APP_PACKAGE = "nos_eye.web"
APP_DIR = "static/app"
ASSET_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
ASSET_TYPES = {
    ".js": "text/javascript",
    ".css": "text/css",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".svg": "image/svg+xml",
    ".png": "image/png",
}
CSRF_PLACEHOLDER = "__NOS_EYE_CSRF__"
NONCE_PLACEHOLDER = "__NOS_EYE_NONCE__"
NOT_BUILT = (
    "<!DOCTYPE html><html lang=en><meta charset=utf-8><title>nos-eye</title>"
    "<p>The web UI has not been built. Run <code>npm ci</code> and <code>npm run build</code> "
    "in <code>frontend/</code>, or install a released package.</p></html>"
)


def _app_file(*parts: str) -> bytes | None:
    entry = resources.files(APP_PACKAGE).joinpath(APP_DIR, *parts)
    try:
        return entry.read_bytes()
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
        return None


def _json(value: object, status: int = 200) -> JSONResponse:
    return JSONResponse(value, status_code=status)


def _record(model: Any) -> dict[str, JsonValue]:
    dumped: dict[str, JsonValue] = model.model_dump(mode="json")
    return dumped


def _label(entity: Any) -> str:
    return f"{entity.type.value}:{entity.normalized}"


def _dork_values(data: Mapping[str, Any]) -> tuple[str, dict[str, str]]:
    """The dork target kind and the values its templates may use."""
    kind = _text(data, "kind")
    if kind not in service.DORK_KINDS:
        raise service.InputError("Choose domain, username, email, or organization.")
    value = _text(data, "value").strip()
    if not value:
        raise service.InputError("Enter a value to build the dorks for.")
    values = {kind: value}
    organization = _text(data, "organization").strip()
    if kind == "domain" and organization:
        values["organization"] = organization
    return kind, values


def _categories(data: Mapping[str, Any], known: Sequence[str]) -> list[str] | None:
    raw = data.get("categories")
    if raw is None or raw == []:
        return None
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise service.InputError("categories must be a list of names.")
    unknown = sorted(set(raw) - set(known))
    if unknown:
        raise service.InputError(f"Unknown categories: {', '.join(unknown)}.")
    return list(raw)


def dork_answer(
    results: Sequence[DorkResult],
    *,
    mode: str,
    target: str,
    provider: Any | None,
    save: bool,
    saved: int,
    run_id: int | None,
) -> dict[str, JsonValue]:
    """What the dorks page shows, and the files it offers, as `--out` writes them.

    The page shows the results once, as the CLI prints them. The files keep
    them only where they may be kept: links mode, or `--save` on a provider
    whose terms allow storage. Elsewhere the files get only result counts.
    """
    name = None if provider is None else provider.meta.name
    keep = provider is None or (save and provider.results_storable)
    shown = dork_report(results, mode=mode, target=target, provider=name)
    skipped = [result for result in results if result.query is None]
    return {
        **shown,
        "run": run_id,
        "saved": saved,
        "storage_note": None if provider is None else provider.storage_note,
        "counts": {
            "total": len(results),
            "ready": len(results) - len(skipped),
            "skipped": len(skipped),
            "not_authorized": sum(1 for r in skipped if r.reason == NOT_AUTHORIZED),
        },
        "files": {
            "json": json.dumps(
                dork_report(results, mode=mode, target=target, provider=name, keep_results=keep),
                indent=2,
                ensure_ascii=False,
            ),
            "html": dorks_html(results, target=target, provider=name, keep_results=keep),
        },
    }


# --- The application ----------------------------------------------------------------------


def create_app(
    db_path: Path,
    *,
    port: int,
    environment: Callable[[], ScanEnvironment],
    dork_environment: Callable[[], DorkEnvironment] | None = None,
) -> FastAPI:
    # Create or migrate the database once, before the first request, and close the
    # runs a killed process left behind, so no page waits on a scan that is gone.
    opened = db.open_database(db_path)
    try:
        service.close_abandoned_runs(opened, _now())
    finally:
        opened.close()
    if dork_environment is None:

        def dork_environment() -> DorkEnvironment:
            from nos_eye import cli

            return cli.dork_environment()

    state = WebState(
        db_path=db_path, port=port, environment=environment, dork_environment=dork_environment
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        task = state.task
        if task is not None and not task.done():
            # The run is marked interrupted; findings stored so far are kept.
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(
        title="nos-eye",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.web = state

    @contextmanager
    def connection() -> Iterator[sqlite3.Connection]:
        conn = db.connect(state.db_path)
        try:
            yield conn
        finally:
            conn.close()

    def problem(status: int, title: str, message: str, **extra: JsonValue) -> JSONResponse:
        return _json({"error": title, "message": message, **extra}, status)

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Any]) -> Response:
        host = request.headers.get("host", "").lower()
        if host not in state.allowed_hosts:
            response: Response = PlainTextResponse(
                "Unexpected Host header. nos-eye answers only on its local address.",
                status_code=400,
            )
        else:
            try:
                response = await call_next(request)
            except CsrfError as exc:
                response = problem(403, "Request refused", str(exc))
            except service.CaseNotFoundError as exc:
                response = problem(404, "No such case", str(exc))
            except (service.InputError, NormalizationError, ValueError) as exc:
                response = problem(400, "Check the input", str(exc))
            except OverflowError:
                # A number no row can have, such as an ID beyond what SQLite stores.
                response = problem(404, "Not found", "There is no such record.")
            except ScanBusyError as exc:
                response = problem(
                    409,
                    "A scan is already running",
                    "Only one scan runs at a time, so source rate limits hold.",
                    case=exc.case_id,
                    run=exc.run_id,
                )
            except Exception:
                # The UI expects JSON; the details stay in the log, never in the page.
                logger.exception("Request %s %s failed", request.method, request.url.path)
                response = problem(
                    500, "Something went wrong", "The request failed. See the nos-eye log."
                )
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_: Request, exc: RequestValidationError) -> JSONResponse:
        """A path or query value of the wrong type, in the shape the app shows."""
        errors = exc.errors()
        if any(error.get("loc", ("",))[0] == "path" for error in errors):
            return problem(404, "Not found", "There is no such page or record.")
        names = sorted({str(error.get("loc", ("", "value"))[-1]) for error in errors})
        return problem(400, "Check the input", f"Not a valid value: {', '.join(names)}.")

    # --- Reading -----------------------------------------------------------------------

    @app.get("/api/session")
    async def session() -> JSONResponse:
        busy = state.busy()
        return _json(
            {
                "version": __version__,
                "busy": None if busy is None else {"case": busy[0], "run": busy[1] or None},
                "scan_kinds": list(SCAN_KINDS),
                "scope_kinds": list(SCOPE_KINDS),
                "pivot_kinds": list(PIVOT_KINDS),
                "defaults": {
                    "depth": DEFAULT_DEPTH,
                    "max_depth": MAX_DEPTH,
                    "max_requests": DEFAULT_MAX_REQUESTS,
                    "max_entities": DEFAULT_MAX_ENTITIES,
                    "deep_max_entities": DEEP_MAX_ENTITIES,
                    "username_concurrency": USERNAME_CONCURRENCY,
                    "max_username_concurrency": MAX_USERNAME_CONCURRENCY,
                    "retention_days": 90,
                },
            }
        )

    @app.get("/api/dashboard")
    async def dashboard() -> JSONResponse:
        now = _now()
        with connection() as conn:
            cases = service.list_cases(conn)
            counts = db.count_findings_by_case(conn)
            totals = db.count_rows(conn)
            recent_runs = db.list_recent_runs(conn, RECENT_RUNS)
            last_runs = db.last_run_per_case(conn)
            recent = sources.recent_outcomes(conn, now - timedelta(days=7))
        outcomes: Counter[str] = Counter()
        for per_source in recent.values():
            outcomes.update(per_source)
        names = {case.id: case.name for case in cases}
        return _json(
            {
                "cases": [
                    {
                        **_record(case),
                        "findings": int(counts.get(case.id, 0)),
                        "expired": case.expires_at <= now,
                        "last_run": _record(last_runs[case.id]) if case.id in last_runs else None,
                    }
                    for case in cases
                ],
                "totals": totals,
                "recent_runs": [
                    {**_record(run), "case_name": names.get(run.case_id)} for run in recent_runs
                ],
                "outcomes": dict(sorted(outcomes.items())),
            }
        )

    def case_report(case_id: int) -> tuple[Any, dict[str, JsonValue]]:
        with connection() as conn:
            case = service.require_case(conn, case_id)
            report = build_case_report(conn, case, builtin_connectors(), _now())
        return case, report

    @app.get("/api/cases/{case_id}")
    async def case_detail(case_id: int) -> JSONResponse:
        _, report = case_report(case_id)
        with connection() as conn:
            scope = service.list_scope(conn, case_id)
            entity_ids = {_label(e): e.id for e in db.list_case_entities(conn, case_id)}
        report.pop("graph", None)
        outcomes: Counter[str] = Counter()
        for item in report.get("sources") or []:  # type: ignore[union-attr]
            if isinstance(item, dict) and isinstance(item.get("outcomes"), dict):
                for outcome, count in item["outcomes"].items():  # type: ignore[union-attr]
                    if isinstance(count, int):
                        outcomes[outcome] += count
        busy = state.busy()
        return _json(
            {
                **report,
                "scope": [_record(entry) for entry in scope],
                "outcomes": dict(sorted(outcomes.items())),
                "entity_ids": entity_ids,
                "running_run": busy[1] or None if busy is not None and busy[0] == case_id else None,
            }
        )

    @app.get("/api/cases/{case_id}/runs/{run_id}")
    async def run_progress(case_id: int, run_id: int) -> JSONResponse:
        with connection() as conn:
            case = service.require_case(conn, case_id)
            run = db.get_run(conn, run_id)
            if run is None or run.case_id != case_id:
                return problem(404, "No such run", f"Case {case_id} has no run {run_id}.")
            calls = db.list_run_source_calls(conn, run_id)
            messages = db.list_run_source_messages(conn, run_id)
            findings = db.list_run_findings(conn, run_id)
            latest = findings[-RUN_FINDINGS:][::-1]
            entities = {e.id: e for e in db.get_entities(conn, {f.entity_id for f in latest})}
        outcomes = Counter(call.outcome.value for call in calls)
        busy = state.busy()
        return _json(
            {
                "run": _record(run),
                "case_name": case.name,
                "running": run.status == service.RunStatus.RUNNING,
                # Whether this server is running the scan now. A run left "running"
                # by the CLI, or by a server that stopped, is not live here.
                "live": busy is not None and busy[1] == run_id,
                "calls": len(calls),
                "sources": len({call.source for call in calls}),
                "outcomes": dict(sorted(outcomes.items())),
                "messages": [_record(m) for m in messages if m.outcome is not Outcome.FOUND],
                "finding_count": len(findings),
                "findings": [
                    {
                        **_record(f),
                        "entity": _label(entities[f.entity_id])
                        if f.entity_id in entities
                        else None,
                    }
                    for f in latest
                ],
            }
        )

    @app.get("/api/cases/{case_id}/changes")
    async def run_changes(
        case_id: int, from_run: int | None = None, to_run: int | None = None
    ) -> JSONResponse:
        with connection() as conn:
            case = service.require_case(conn, case_id)
            runs = db.list_case_runs(conn, case_id)
            old, new = changes.pick_runs(conn, case_id, from_run=from_run, to_run=to_run)
            report = changes.run_changes(conn, case_id, old, new)
        return _json({**report, "case_name": case.name, "runs": [_record(run) for run in runs]})

    @app.get("/api/cases/{case_id}/entities")
    async def entity_list(case_id: int) -> JSONResponse:
        with connection() as conn:
            service.require_case(conn, case_id)
            entities = db.list_case_entities(conn, case_id)
            counts = db.count_findings_by_entity(conn, case_id)
        entities.sort(key=lambda e: (e.type.value, e.normalized))
        return _json(
            {
                "entities": [
                    {**_record(e), "findings": int(counts.get(e.id, 0))} for e in entities
                ],
            }
        )

    @app.get("/api/cases/{case_id}/entities/{entity_id}")
    async def entity_detail(case_id: int, entity_id: int) -> JSONResponse:
        with connection() as conn:
            case = service.require_case(conn, case_id)
            view = browse.entity_view(conn, case_id, entity_id)
            messages = db.list_case_source_messages(conn, case_id)
        if view is None:
            return problem(404, "No such entity", f"Case {case_id} has no entity {entity_id}.")
        # Checks of this entity that got no usable answer: without them the page
        # would read as fully checked. Only a source's newest run counts, and not
        # when the source has given a finding about the entity since.
        unanswered = [
            message
            for message in messages
            if message.entity == view.entity.normalized and message.outcome in NOT_ANSWERED
        ]
        newest: dict[str, int] = {}
        for message in unanswered:
            newest[message.source] = max(newest.get(message.source, 0), message.run_id)
        answered: dict[str, int] = {}
        for finding in view.findings:
            if finding.run_id is not None:
                answered[finding.source] = max(answered.get(finding.source, 0), finding.run_id)
        problems: dict[tuple[str, str], dict[str, JsonValue]] = {}
        for message in unanswered:
            if message.run_id != newest[message.source]:
                continue
            if answered.get(message.source, 0) > message.run_id:
                continue
            problems[(message.source, message.message)] = {
                "source": message.source,
                "outcome": message.outcome.value,
                "message": message.message,
                "run": message.run_id,
            }
        return _json(
            {
                "entity": _record(view.entity),
                "case_name": case.name,
                "findings": [
                    {
                        **_record(f),
                        "times_seen": view.seen.get(f.id, 1),
                        "first_fetched_at": view.first_fetched.get(f.id, f.fetched_at).isoformat(),
                    }
                    for f in view.findings
                ],
                "links": [
                    {
                        "direction": link.direction,
                        "type": link.type,
                        "other": _record(link.other),
                        "finding": link.finding_id,
                    }
                    for link in view.links
                ],
                "pivots": [
                    {"name": p.name, "category": p.category, "url": p.url} for p in view.pivots
                ],
                "sources": view.sources,
                "problems": list[JsonValue](problems.values()),
                "sharing_note": SHARING_NOTE,
            }
        )

    @app.get("/api/cases/{case_id}/graph")
    async def graph(case_id: int) -> JSONResponse:
        _, report = case_report(case_id)
        drawn = Graph.from_json(report.get("graph"))
        position = layout(drawn) if drawn.nodes else {}
        with connection() as conn:
            entity_ids = {_label(e): e.id for e in db.list_case_entities(conn, case_id)}
        return _json(
            {
                "nodes": [
                    {
                        "id": node,
                        "type": node.partition(":")[0],
                        "value": node.partition(":")[2],
                        "x": round(position[node][0], 1),
                        "y": round(position[node][1], 1),
                        "entity": entity_ids.get(node),
                    }
                    for node in drawn.nodes
                ],
                "edges": [
                    {"from": e.src, "to": e.dst, "type": e.type, "inferred": e.inferred}
                    for e in drawn.edges
                ],
                "dropped": drawn.dropped,
                "legend": [{"type": kind, "color": color} for kind, color in legend()],
            }
        )

    @app.get("/api/cases/{case_id}/report")
    async def download(case_id: int, format: str = "html", table: str = "findings") -> Response:
        case, report = case_report(case_id)
        stem = f"nos-eye-case-{case.id}"
        if format == "html":
            body, media, name = case_html(report), "text/html", f"{stem}.html"
        elif format == "csv":
            try:
                chosen = CsvTable(table)
            except ValueError:
                raise service.InputError(
                    "table must be findings, relations, or not-checked."
                ) from None
            body, media = case_csv(report, chosen), "text/csv"
            name = f"{stem}-{chosen.value}.csv"
        elif format == "json":
            body = json.dumps(report, indent=2, ensure_ascii=False)
            media, name = "application/json", f"{stem}.json"
        else:
            raise service.InputError("format must be html, csv, or json.")
        return Response(
            body,
            media_type=f"{media}; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    @app.get("/api/search")
    async def search(q: str = "", case: int | None = None) -> JSONResponse:
        if not q.strip():
            return _json({"query": "", "entities": [], "findings": [], "cases": {}})
        try:
            with connection() as conn:
                if case is not None:
                    service.require_case(conn, case)
                hits = browse.search(conn, q, case_id=case)
        except browse.QueryError as exc:
            return problem(400, "Check the search", str(exc))
        return _json(
            {
                "query": hits.query,
                "entities": [_record(e) for e in hits.entities],
                "findings": [
                    {
                        **_record(f),
                        "entity": _label(hits.finding_entities[f.entity_id])
                        if f.entity_id in hits.finding_entities
                        else None,
                    }
                    for f in hits.findings
                ],
                "cases": {str(k): v.name for k, v in hits.cases.items()},
                "truncated": hits.truncated,
                "limit": hits.limit,
            }
        )

    @app.get("/api/pivots")
    async def pivots(kind: str = "domain", value: str = "") -> JSONResponse:
        entity_type = PIVOT_KINDS.get(kind)
        if entity_type is None:
            raise service.InputError("Choose a value type from the list.")
        links = pivot_links(entity_type, value) if value.strip() else []
        return _json(
            {
                "links": [{"name": p.name, "category": p.category, "url": p.url} for p in links],
                "sharing_note": SHARING_NOTE,
            }
        )

    def dork_set() -> Any:
        try:
            return load_dorks()
        except DorkFileError as exc:
            raise service.InputError(str(exc)) from None

    @app.get("/api/dorks")
    async def dork_catalog() -> JSONResponse:
        """Every dork and search API, as `nos-eye dorks list` and `--provider` know them."""
        catalog = dork_set()
        environment = state.dork_environment()
        return _json(
            {
                "kinds": list(service.DORK_KINDS),
                "categories": catalog.categories(),
                "dorks": [
                    {
                        "id": dork.id,
                        "title": dork.title,
                        "category": dork.category,
                        "requires": list(dork.requires),
                        "query": dork.query,
                        "scope": dork.scope,
                        "why": dork.why,
                    }
                    for dork in catalog.dorks
                ],
                "engines": list(SEARCH_ENGINES),
                "providers": [
                    {
                        "name": provider.meta.name,
                        "key_env": provider.meta.api_key_env,
                        "has_key": not provider.meta.api_key_env
                        or provider.meta.api_key_env in environment.keys,
                        "results_storable": provider.results_storable,
                        "storage_note": provider.storage_note,
                    }
                    for provider in environment.providers.values()
                ],
                "max_requests": DORK_MAX_REQUESTS,
            }
        )

    @app.get("/api/sources")
    async def source_list(days: int = 7) -> JSONResponse:
        days = min(max(days, 1), 3650)
        with connection() as conn:
            recent = sources.recent_outcomes(conn, _now() - timedelta(days=days))
        environ = dict(os.environ)
        rows = [
            sources.source_row(c.meta, kind="scan", environ=environ, recent=recent)
            for c in builtin_connectors().values()
        ] + [
            sources.source_row(p.meta, kind="search", environ=environ, recent=recent)
            for p in builtin_providers().values()
        ]
        try:
            sites = sources.site_summary(load_sites(), recent)
        except (OSError, ValueError) as exc:
            raise service.InputError(f"Cannot load the site list: {exc}") from None
        return _json({"rows": rows, "sites": sites, "days": days})

    @app.get("/api/sites")
    async def site_list(days: int = 7) -> JSONResponse:
        """The username sites by id, as `nos-eye sites --json` lists them."""
        days = min(max(days, 1), 3650)
        with connection() as conn:
            recent = sources.recent_outcomes(conn, _now() - timedelta(days=days))
        try:
            rows = sources.site_rows(load_sites(), recent)
        except (OSError, ValueError) as exc:
            raise service.InputError(f"Cannot load the site list: {exc}") from None
        return _json({"sites": rows, "days": days})

    # --- Changing ----------------------------------------------------------------------

    @app.post("/api/cases")
    async def create_case(request: Request) -> JSONResponse:
        data = await read_json(request, state)
        days = _int(data, "days", 90, 1, 3650)
        with connection() as conn:
            case = service.create_case(
                conn,
                name=_text(data, "name"),
                purpose=_text(data, "purpose"),
                now=_now(),
                retention=service.parse_retention(f"{days}d"),
                authorization_note=_text(data, "authorization_note") or None,
            )
        return _json(_record(case), 201)

    @app.post("/api/cases/{case_id}/scope")
    async def add_scope(case_id: int, request: Request) -> JSONResponse:
        data = await read_json(request, state)
        kind = _text(data, "kind")
        if kind not in SCOPE_KINDS:
            raise service.InputError("Choose a scope kind from the list.")
        with connection() as conn:
            entry = service.add_scope(
                conn,
                case_id,
                EntityType(kind),
                _text(data, "value"),
                authorized=_flag(data, "authorized"),
            )
        return _json(_record(entry), 201)

    @app.post("/api/cases/{case_id}/scans")
    async def scan(case_id: int, request: Request) -> JSONResponse:
        data = await read_json(request, state)
        with connection() as conn:
            service.require_case(conn, case_id)
        plan = plan_scan(
            state.environment(),
            kind=_text(data, "kind"),
            value=_text(data, "value"),
            depth=_int(data, "depth", DEFAULT_DEPTH, 0, MAX_DEPTH),
            max_requests=_int(data, "max_requests", DEFAULT_MAX_REQUESTS, 0, 100_000),
            all_sites=_flag(data, "all_sites"),
            deep=_flag(data, "deep"),
            max_entities=_int(data, "max_entities", DEFAULT_MAX_ENTITIES, 1, 1_000_000),
            sites=_text(data, "sites"),
            concurrency=_int(
                data, "concurrency", USERNAME_CONCURRENCY, 1, MAX_USERNAME_CONCURRENCY
            ),
        )
        run_id = await start_scan(state, case_id, plan)
        return _json({"case": case_id, "run": run_id}, 202)

    @app.post("/api/cases/{case_id}/dorks")
    async def run_dorks(case_id: int, request: Request) -> JSONResponse:
        """Dorks for a target, as `nos-eye dorks KIND VALUE --case ID` makes them.

        links mode builds search links and sends nothing. api mode sends the
        queries to a search API; like a scan, only one runs at a time.
        """
        data = await read_json(request, state)
        kind, values = _dork_values(data)
        mode = _text(data, "mode") or "links"
        if mode not in DORK_MODES:
            raise service.InputError("mode must be links or api.")
        catalog = dork_set()
        categories = _categories(data, catalog.categories())
        save = _flag(data, "save")
        provider_name = _text(data, "provider")
        if mode == "links":
            if provider_name or save:
                raise service.InputError("A search API and saving need api mode.")
            with connection() as conn:
                results = service.plan_dorks(
                    conn,
                    case_id=case_id,
                    values=values,
                    dorks=catalog.dorks,
                    categories=categories,
                )
            return _json(
                dork_answer(
                    results,
                    mode=mode,
                    target=values[kind],
                    provider=None,
                    save=False,
                    saved=0,
                    run_id=None,
                )
            )
        environment = state.dork_environment()
        name = provider_name or "brave"
        provider = environment.providers.get(name)
        if provider is None:
            raise service.InputError(
                f"Unknown search API {name}; choose {', '.join(environment.providers)}."
            )
        max_requests = _int(data, "max_requests", DORK_MAX_REQUESTS, 0, 1000)
        busy = state.busy()
        if busy is not None:
            raise ScanBusyError(*busy)
        env = provider.meta.api_key_env

        def on_start(run: Any) -> None:
            # The run the other pages link to while the searches are being sent.
            state.running = (case_id, run.id)

        async def job() -> service.DorkRun:
            conn = db.connect(state.db_path)
            try:
                return await service.run_dorks_api(
                    conn,
                    case_id=case_id,
                    target_kind=kind,
                    values=values,
                    dorks=catalog.dorks,
                    provider=provider,
                    api_key=environment.keys.get(env) if env else None,
                    resolver=environment.resolver,
                    clock=environment.clock,
                    max_requests=max_requests,
                    categories=categories,
                    save=save,
                    on_start=on_start,
                )
            finally:
                conn.close()

        # Claim the scan slot, so dork requests and scans never share a rate limit.
        state.running = (case_id, 0)
        task = asyncio.create_task(job())
        state.task = task
        try:
            dork_run = await task
        finally:
            if state.running is not None and state.running[0] == case_id:
                state.running = None
        return _json(
            dork_answer(
                dork_run.results,
                mode=mode,
                target=values[kind],
                provider=provider,
                save=save,
                saved=dork_run.saved,
                run_id=None if dork_run.run is None else dork_run.run.id,
            )
        )

    @app.post("/api/cases/{case_id}/extend")
    async def extend(case_id: int, request: Request) -> JSONResponse:
        data = await read_json(request, state)
        days = _int(data, "days", 30, 1, service.MAX_RETENTION_DAYS)
        with connection() as conn:
            case = service.extend_case(conn, case_id, timedelta(days=days), _now())
        return _json(_record(case))

    @app.post("/api/cases/{case_id}/delete")
    async def delete(case_id: int, request: Request) -> JSONResponse:
        data = await read_json(request, state)
        if not _flag(data, "confirm"):
            raise service.InputError("Confirm that the case should be deleted.")
        busy = state.busy()
        if busy is not None and busy[0] == case_id:
            raise service.InputError("Wait for the running scan of this case to finish.")
        with connection() as conn:
            service.delete_case(conn, case_id)
        return _json({"deleted": case_id})

    @app.post("/api/purge")
    async def purge(request: Request) -> JSONResponse:
        """Delete every expired case, as `nos-eye purge --expired` does."""
        data = await read_json(request, state)
        if not _flag(data, "confirm"):
            raise service.InputError("Confirm that the expired cases should be deleted.")
        now = _now()
        with connection() as conn:
            busy = state.busy()
            if busy is not None and any(
                case.id == busy[0] for case in service.expired_cases(conn, now)
            ):
                raise service.InputError(
                    "A scan of an expired case is still running. Wait for it to finish."
                )
            deleted = service.purge_expired(conn, now)
            findings = service.purge_expired_findings(conn, now)
        return _json(
            {
                "deleted": [{"id": case.id, "name": case.name} for case in deleted],
                "expired_findings": findings,
            }
        )

    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def no_such_api(rest: str) -> JSONResponse:
        return problem(404, "Not found", f"There is no API at /api/{rest}.")

    # --- The app's files ---------------------------------------------------------------

    @app.get("/assets/{name}")
    async def asset(name: str) -> Response:
        suffix = Path(name).suffix.lower()
        body = _app_file("assets", name) if ASSET_NAME.match(name) else None
        if body is None or suffix not in ASSET_TYPES:
            return PlainTextResponse("Not found.", status_code=404)
        # Built file names carry a content hash, so they never change.
        return Response(
            body,
            media_type=ASSET_TYPES[suffix],
            headers={"Cache-Control": "public, max-age=31536000, immutable"},
        )

    @app.get("/favicon.svg")
    async def favicon() -> Response:
        body = _app_file("favicon.svg")
        if body is None:
            return PlainTextResponse("Not found.", status_code=404)
        return Response(body, media_type="image/svg+xml")

    @app.get("/LICENSES.txt")
    async def licenses() -> Response:
        """The licenses of the packages bundled into the built UI."""
        body = _app_file("LICENSES.txt")
        if body is None:
            return PlainTextResponse("Not found.", status_code=404)
        return Response(body, media_type="text/plain; charset=utf-8")

    @app.get("/{path:path}")
    async def page(path: str) -> Response:
        if path.startswith("assets/"):
            # A missing or odd asset address is not a page of the app.
            return PlainTextResponse("Not found.", status_code=404)
        # Every other address is a page of the app, which picks it by the path.
        nonce = secrets.token_urlsafe(16)
        # Read on each request, so a rebuilt app is served without a restart.
        index_html = (_app_file("index.html") or NOT_BUILT.encode()).decode("utf-8")
        html = index_html.replace(CSRF_PLACEHOLDER, state.token).replace(NONCE_PLACEHOLDER, nonce)
        return HTMLResponse(
            html, headers={"Content-Security-Policy": content_security_policy(nonce)}
        )

    return app


def serve(app: FastAPI, port: int) -> None:
    """Run the UI on 127.0.0.1 only. Imported here so the CLI starts fast."""
    import uvicorn

    uvicorn.run(
        app,
        host=LOCALHOST,
        port=port,
        log_level="warning",
        server_header=False,
        proxy_headers=False,
        access_log=False,
    )
