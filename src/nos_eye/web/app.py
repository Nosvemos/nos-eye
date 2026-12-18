"""The local web UI (PLAN.md Phase 8).

Rules (PLAN.md section 12):

- It listens only on 127.0.0.1. There is no option to listen elsewhere.
- Every request must carry a Host header naming that address and port, which
  stops DNS rebinding from another site.
- Every form carries a CSRF token, and a request from another origin is
  refused, so another site cannot make the browser start a scan.
- Pages run no script: the Content Security Policy blocks all of it. Live
  progress refreshes the page; filters are plain forms. Everything works with
  the keyboard alone.

One scan runs at a time, so the per-source rate limits of the gateway hold.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import secrets
import sqlite3
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlencode, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape
from markupsafe import Markup
from pydantic import JsonValue

from nos_eye import __version__, browse, changes, service, sources
from nos_eye.connectors.base import Connector
from nos_eye.connectors.email import syntax_problems
from nos_eye.connectors.registry import builtin_connectors
from nos_eye.correlate import label
from nos_eye.dorks.providers import builtin_providers
from nos_eye.engine import (
    DEEP_DEPTH,
    DEEP_MAX_ENTITIES,
    DEEP_MAX_REQUESTS,
    DEFAULT_CONCURRENCY,
    DEFAULT_DEPTH,
    DEFAULT_MAX_REQUESTS,
    ScanLimits,
    SourcePlan,
)
from nos_eye.models import EntityType, Outcome
from nos_eye.normalize import NormalizationError, normalize, strip_control_characters
from nos_eye.pivots import PIVOT_KINDS, SHARING_NOTE, pivot_links
from nos_eye.report.case import build_case_report
from nos_eye.report.graph import Graph, legend, render_svg
from nos_eye.report.html import case_html, compact, link
from nos_eye.report.tables import CsvTable, case_csv
from nos_eye.store import db
from nos_eye.username.checker import site_connectors
from nos_eye.username.schema import load_sites

if TYPE_CHECKING:
    from nos_eye.cli import ScanEnvironment

logger = logging.getLogger(__name__)

LOCALHOST = "127.0.0.1"
MAX_FORM_BYTES = 64 * 1024
PAGE_SIZE = 100
REFRESH_SECONDS = 2
RECENT_RUNS = 8
MAX_DEPTH = 5
USERNAME_CONCURRENCY = 8
SCAN_KINDS = {
    "domain": EntityType.DOMAIN,
    "ip": EntityType.IP,
    "username": EntityType.USERNAME,
    "email": EntityType.EMAIL,
}
SCOPE_KINDS = tuple(kind.value for kind in EntityType)

CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)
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
    token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    task: asyncio.Task[None] | None = None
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


def _templates() -> Environment:
    environment = Environment(
        loader=PackageLoader("nos_eye.web", "templates"),
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        finalize=lambda value: (
            strip_control_characters(value)
            if isinstance(value, str) and not isinstance(value, Markup)
            else value
        ),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.filters["link"] = link
    environment.filters["compact"] = compact
    environment.filters["date"] = lambda moment: moment.strftime("%Y-%m-%d %H:%M UTC")
    environment.filters["when"] = when
    return environment


def when(value: object) -> str:
    """A stored time, given as a datetime or as ISO 8601 text, in the page format."""
    if value is None or value == "":
        return ""
    if isinstance(value, datetime):
        moment = value
    else:
        try:
            moment = datetime.fromisoformat(str(value))
        except ValueError:
            return str(value)
    if moment.tzinfo is not None:
        moment = moment.astimezone(UTC)
    return moment.strftime("%Y-%m-%d %H:%M UTC")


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


async def read_form(request: Request, state: WebState) -> dict[str, str]:
    """A URL-encoded form, after the CSRF checks."""
    if not _same_origin(request, state):
        raise CsrfError("The request came from another site.")
    body = await request.body()
    if len(body) > MAX_FORM_BYTES:
        raise service.InputError("The form is too large.")
    try:
        parsed = parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=False)
    except UnicodeDecodeError:
        raise service.InputError("The form is not valid UTF-8.") from None
    form = {key: values[-1] for key, values in parsed.items()}
    if not hmac.compare_digest(form.get("csrf", ""), state.token):
        raise CsrfError("The form token is missing or wrong. Reload the page and try again.")
    return form


def _int(form: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    raw = form.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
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
) -> ScanPlan:
    """Which connectors and limits a scan uses; the same choices as the CLI makes.

    A deep scan raises the depth and request budget to at least the deep
    defaults, adds the deep sources, and checks every username site.
    """
    entity_type = SCAN_KINDS.get(kind)
    if entity_type is None:
        raise service.InputError("Choose domain, IP address, username, or email.")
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
                max_entities=DEEP_MAX_ENTITIES,
                max_requests=max(max_requests, DEEP_MAX_REQUESTS),
            )
            if deep
            else ScanLimits(depth=depth, max_requests=max_requests)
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
    if entity_type is EntityType.EMAIL:
        problems = syntax_problems(normalize(EntityType.EMAIL, value))
        if problems:
            raise service.InputError("; ".join(problems))
        connectors = {
            name: connector
            for name, connector in environment.connectors.items()
            if EntityType.EMAIL in connector.meta.accepts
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
    chosen = {site.id: site for site in site_list.sites if site.health.state in states}
    connectors = {
        name: connector
        for name, connector in environment.connectors.items()
        if EntityType.USERNAME in connector.meta.accepts
    }
    connectors.update(site_connectors(chosen))
    options.update({"sites": len(chosen), "all_sites": all_sites})
    return ScanPlan(
        entity_type,
        value,
        connectors,
        ScanLimits(depth=1, max_requests=max_requests),
        USERNAME_CONCURRENCY,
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

    state.task = asyncio.create_task(job())
    return await started


# --- The application ----------------------------------------------------------------------


def create_app(
    db_path: Path,
    *,
    port: int,
    environment: Callable[[], ScanEnvironment],
) -> FastAPI:
    # Create or migrate the database once, before the first request.
    db.open_database(db_path).close()
    state = WebState(db_path=db_path, port=port, environment=environment)
    templates = _templates()
    css = resources.files("nos_eye.web").joinpath("static/app.css").read_text(encoding="utf-8")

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

    def render(name: str, status: int = 200, **context: object) -> HTMLResponse:
        context.setdefault("section", "")
        html = templates.get_template(name).render(
            csrf=state.token, busy=state.busy(), version=__version__, **context
        )
        return HTMLResponse(html, status_code=status)

    def error(status: int, title: str, message: str) -> HTMLResponse:
        return render("error.html.j2", status, title=title, message=message)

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
                response = error(403, "Request refused", str(exc))
            except service.CaseNotFoundError as exc:
                response = error(404, "No such case", str(exc))
            except (service.InputError, NormalizationError, ValueError) as exc:
                response = error(400, "Check the input", str(exc))
            except ScanBusyError as exc:
                response = render(
                    "error.html.j2",
                    409,
                    title="A scan is already running",
                    message="Only one scan runs at a time, so source rate limits hold.",
                    run_link=f"/cases/{exc.case_id}/runs/{exc.run_id}",
                )
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    @app.get("/static/app.css")
    async def stylesheet() -> Response:
        return Response(css, media_type="text/css")

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        now = _now()
        with connection() as conn:
            cases = service.list_cases(conn)
            counts = dict(
                conn.execute("SELECT case_id, COUNT(*) FROM findings GROUP BY case_id").fetchall()
            )
            totals = db.count_rows(conn)
            recent_runs = db.list_recent_runs(conn, RECENT_RUNS)
            recent = sources.recent_outcomes(conn, now - timedelta(days=7))
        outcomes: Counter[str] = Counter()
        for per_source in recent.values():
            outcomes.update(per_source)
        return render(
            "index.html.j2",
            section="cases",
            cases=cases,
            counts=counts,
            now=now,
            totals=totals,
            recent_runs=recent_runs,
            case_names={case.id: case.name for case in cases},
            outcomes=dict(outcomes),
        )

    @app.get("/search", response_class=HTMLResponse)
    async def search_page(q: str = "", case: int | None = None) -> HTMLResponse:
        hits = None
        problem = None
        if q.strip():
            try:
                with connection() as conn:
                    if case is not None:
                        service.require_case(conn, case)
                    hits = browse.search(conn, q, case_id=case)
            except browse.QueryError as exc:
                problem = str(exc)
        return render(
            "search.html.j2",
            section="search",
            q=q,
            case_filter=case,
            hits=hits,
            problem=problem,
        )

    @app.get("/pivots", response_class=HTMLResponse)
    async def pivots_page(kind: str = "domain", value: str = "") -> HTMLResponse:
        entity_type = PIVOT_KINDS.get(kind)
        if entity_type is None:
            raise service.InputError("Choose a value type from the list.")
        links = pivot_links(entity_type, value) if value.strip() else []
        return render(
            "pivots.html.j2",
            section="pivots",
            kinds=list(PIVOT_KINDS),
            kind=kind,
            value=value,
            links=links,
            sharing_note=SHARING_NOTE,
        )

    @app.get("/sources", response_class=HTMLResponse)
    async def sources_page(days: int = 7) -> HTMLResponse:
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
        return render("sources.html.j2", section="sources", rows=rows, sites=sites, days=days)

    @app.post("/cases")
    async def create_case(request: Request) -> Response:
        form = await read_form(request, state)
        days = _int(form, "days", 90, 1, 3650)
        with connection() as conn:
            case = service.create_case(
                conn,
                name=form.get("name", ""),
                purpose=form.get("purpose", ""),
                now=_now(),
                retention=service.parse_retention(f"{days}d"),
                authorization_note=form.get("authorization_note") or None,
            )
        return RedirectResponse(f"/cases/{case.id}", status_code=303)

    def case_data(case_id: int) -> tuple[Any, dict[str, JsonValue]]:
        with connection() as conn:
            case = service.require_case(conn, case_id)
            report = build_case_report(conn, case, builtin_connectors(), _now())
            scope = service.list_scope(conn, case_id)
        return case, {**report, "scope": [entry.model_dump(mode="json") for entry in scope]}

    @app.get("/cases/{case_id}", response_class=HTMLResponse)
    async def case_page(case_id: int) -> HTMLResponse:
        case, report = case_data(case_id)
        outcomes: Counter[str] = Counter()
        for item in report.get("sources") or []:  # type: ignore[union-attr]
            if isinstance(item, dict) and isinstance(item.get("outcomes"), dict):
                for outcome, count in item["outcomes"].items():  # type: ignore[union-attr]
                    if isinstance(count, int):
                        outcomes[outcome] += count
        return render(
            "case.html.j2",
            case=case,
            r=report,
            outcomes=dict(outcomes),
            scope_kinds=SCOPE_KINDS,
            default_depth=DEFAULT_DEPTH,
            max_depth=MAX_DEPTH,
            default_requests=DEFAULT_MAX_REQUESTS,
        )

    @app.post("/cases/{case_id}/scope")
    async def add_scope(case_id: int, request: Request) -> Response:
        form = await read_form(request, state)
        kind = form.get("kind", "")
        if kind not in SCOPE_KINDS:
            raise service.InputError("Choose a scope kind from the list.")
        with connection() as conn:
            service.add_scope(
                conn,
                case_id,
                EntityType(kind),
                form.get("value", ""),
                authorized=form.get("authorized") == "on",
            )
        return RedirectResponse(f"/cases/{case_id}#scope", status_code=303)

    @app.post("/cases/{case_id}/scans")
    async def scan(case_id: int, request: Request) -> Response:
        form = await read_form(request, state)
        with connection() as conn:
            service.require_case(conn, case_id)
        plan = plan_scan(
            state.environment(),
            kind=form.get("kind", ""),
            value=form.get("value", ""),
            depth=_int(form, "depth", DEFAULT_DEPTH, 0, MAX_DEPTH),
            max_requests=_int(form, "max_requests", DEFAULT_MAX_REQUESTS, 0, 100_000),
            all_sites=form.get("all_sites") == "on",
            deep=form.get("deep") == "on",
        )
        run_id = await start_scan(state, case_id, plan)
        return RedirectResponse(f"/cases/{case_id}/runs/{run_id}", status_code=303)

    @app.get("/cases/{case_id}/runs/{run_id}", response_class=HTMLResponse)
    async def run_page(case_id: int, run_id: int, refresh: int = 1) -> HTMLResponse:
        with connection() as conn:
            case = service.require_case(conn, case_id)
            run = db.get_run(conn, run_id)
            if run is None or run.case_id != case_id:
                return error(404, "No such run", f"Case {case_id} has no run {run_id}.")
            calls = db.list_run_source_calls(conn, run_id)
            messages = db.list_run_source_messages(conn, run_id)
            findings = db.list_run_findings(conn, run_id)
            entities = {e.id: e for e in db.get_entities(conn, {f.entity_id for f in findings})}
        outcomes = Counter(call.outcome.value for call in calls)
        sources = Counter(call.source for call in calls)
        running = run.status == service.RunStatus.RUNNING
        return render(
            "run.html.j2",
            case=case,
            run=run,
            calls=len(calls),
            outcomes=dict(sorted(outcomes.items())),
            sources=len(sources),
            messages=[m for m in messages if m.outcome is not Outcome.FOUND],
            findings=findings[-20:][::-1],
            finding_count=len(findings),
            entities=entities,
            refresh=REFRESH_SECONDS if running and refresh else 0,
            running=running,
        )

    @app.get("/cases/{case_id}/changes", response_class=HTMLResponse)
    async def changes_page(
        case_id: int, from_run: int | None = None, to_run: int | None = None
    ) -> HTMLResponse:
        with connection() as conn:
            case = service.require_case(conn, case_id)
            old, new = changes.pick_runs(conn, case_id, from_run=from_run, to_run=to_run)
            report = changes.run_changes(conn, case_id, old, new)
        return render("changes.html.j2", case=case, c=report)

    @app.get("/cases/{case_id}/findings", response_class=HTMLResponse)
    async def findings_page(
        case_id: int,
        source: str = "",
        kind: str = "",
        confidence: str = "",
        entity_type: str = "",
        q: str = "",
        page: int = 1,
    ) -> HTMLResponse:
        case, report = case_data(case_id)
        with connection() as conn:
            entity_ids = {label(e): e.id for e in db.list_case_entities(conn, case_id)}
        items = [f for f in report["findings"] if isinstance(f, dict)]  # type: ignore[union-attr]
        choices = {
            name: sorted({str(f.get(name)) for f in items if f.get(name) is not None})
            for name in ("source", "kind", "confidence", "entity_type")
        }
        wanted = {"source": source, "kind": kind, "confidence": confidence}
        wanted["entity_type"] = entity_type
        needle = q.strip().lower()
        shown = [
            f
            for f in items
            if all(not value or f.get(name) == value for name, value in wanted.items())
            and (
                not needle
                or needle in str(f.get("entity", "")).lower()
                or needle in compact(f.get("data")).lower()
                or needle in str(f.get("evidence_url") or "").lower()
            )
        ]
        pages = max(1, -(-len(shown) // PAGE_SIZE))
        page = min(max(page, 1), pages)
        query = {k: v for k, v in {**wanted, "q": q}.items() if v}
        return render(
            "findings.html.j2",
            case=case,
            entity_ids=entity_ids,
            run_count=len(report.get("runs") or []),  # type: ignore[arg-type]
            findings=shown[(page - 1) * PAGE_SIZE : page * PAGE_SIZE],
            total=len(items),
            matched=len(shown),
            choices=choices,
            wanted={**wanted, "q": q},
            page=page,
            pages=pages,
            query=lambda n: "?" + urlencode({**query, "page": n}),
        )

    @app.get("/cases/{case_id}/entities", response_class=HTMLResponse)
    async def entities_page(case_id: int, type: str = "") -> HTMLResponse:
        with connection() as conn:
            case = service.require_case(conn, case_id)
            entities = db.list_case_entities(conn, case_id)
            counts = dict(
                conn.execute(
                    "SELECT entity_id, COUNT(*) FROM findings WHERE case_id = ? GROUP BY entity_id",
                    (case_id,),
                ).fetchall()
            )
            run_count = len(db.list_case_runs(conn, case_id))
        types = Counter(entity.type.value for entity in entities)
        shown = [e for e in entities if not type or e.type.value == type]
        shown.sort(key=lambda e: (e.type.value, e.normalized))
        return render(
            "entities.html.j2",
            case=case,
            entities=shown,
            total=len(entities),
            types=dict(sorted(types.items())),
            type_filter=type,
            counts=counts,
            run_count=run_count,
        )

    @app.get("/cases/{case_id}/entities/{entity_id}", response_class=HTMLResponse)
    async def entity_page(case_id: int, entity_id: int) -> HTMLResponse:
        with connection() as conn:
            case = service.require_case(conn, case_id)
            view = browse.entity_view(conn, case_id, entity_id)
            run_count = len(db.list_case_runs(conn, case_id))
        if view is None:
            return error(404, "No such entity", f"Case {case_id} has no entity {entity_id}.")
        return render(
            "entity.html.j2",
            case=case,
            v=view,
            sharing_note=SHARING_NOTE,
            run_count=run_count,
        )

    @app.get("/cases/{case_id}/graph", response_class=HTMLResponse)
    async def graph_page(case_id: int) -> HTMLResponse:
        case, report = case_data(case_id)
        graph = Graph.from_json(report.get("graph"))
        return render(
            "graph.html.j2",
            case=case,
            r=report,
            graph=graph,
            svg=Markup(render_svg(graph)),
            legend=legend(),
        )

    @app.get("/cases/{case_id}/report")
    async def download(case_id: int, format: str = "html", table: str = "findings") -> Response:
        case, report = case_data(case_id)
        report.pop("scope", None)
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

    @app.post("/cases/{case_id}/delete")
    async def delete(case_id: int, request: Request) -> Response:
        form = await read_form(request, state)
        if form.get("confirm") != "on":
            raise service.InputError("Tick the box to confirm that the case should be deleted.")
        busy = state.busy()
        if busy is not None and busy[0] == case_id:
            raise service.InputError("Wait for the running scan of this case to finish.")
        with connection() as conn:
            service.delete_case(conn, case_id)
        return RedirectResponse("/?deleted=1", status_code=303)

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
