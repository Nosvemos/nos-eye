"""Edge cases of the command line: files that cannot be written, damaged data, bad options.

Every error ends in an exit code and one message, never in a traceback.
"""

from __future__ import annotations

import asyncio
import errno
import io
import signal
import sqlite3
import sys
import threading
from collections.abc import AsyncIterator, Mapping
from contextlib import closing
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fakes import FakeClock, FakeResolver
from scanning import scan_lookup, source_resolver
from sites import make_site
from typer.testing import CliRunner, Result

from nos_eye import __version__, cli, service
from nos_eye.connectors.base import Connector, ConnectorMeta, Context
from nos_eye.connectors.base import Result as SourceResult
from nos_eye.connectors.registry import builtin_connectors
from nos_eye.dorks.providers import builtin_providers
from nos_eye.dorks.schema import load_dorks
from nos_eye.models import Confidence, Entity, EntityType, Outcome, Run
from nos_eye.net.limiter import Rate
from nos_eye.store import db
from nos_eye.username.schema import SiteList, load_sites
from nos_eye.web import app as web_app

runner = CliRunner()
# Taken before any test replaces it with a stand-in.
REAL_DORK_ENVIRONMENT = cli.dork_environment
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)

SOCIAL = make_site()
DRAFT = make_site(
    id="draft",
    name="Draft",
    profile_url="https://social.example/draft/{username}",
    health={"state": "unverified"},
)


def use_scan_environment(
    monkeypatch: pytest.MonkeyPatch,
    *,
    connectors: Mapping[str, Connector] | None = None,
    sites: SiteList | None = None,
) -> None:
    """Make scans talk to test doubles. Without `connectors`, only the DNS source runs."""

    def environment() -> cli.ScanEnvironment:
        return cli.ScanEnvironment(
            resolver=source_resolver(),
            lookup=scan_lookup(),
            clock=FakeClock(),
            connectors={"dns": builtin_connectors()["dns"]} if connectors is None else connectors,
            sites=sites,
        )

    monkeypatch.setattr(cli, "scan_environment", environment)


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    use_scan_environment(monkeypatch)

    def dork_environment() -> cli.DorkEnvironment:
        return cli.DorkEnvironment(
            resolver=source_resolver(),
            clock=FakeClock(),
            providers=builtin_providers(),
            keys={"BRAVE_API_KEY": "test-brave-key"},
        )

    monkeypatch.setattr(cli, "dork_environment", dork_environment)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "cli.db"


def invoke(db_path: Path, *args: str) -> Result:
    # A wide terminal keeps a usage error on one line.
    return runner.invoke(cli.app, ["--db", str(db_path), *args], env={"COLUMNS": "200"})


def create_case(db_path: Path) -> int:
    result = invoke(db_path, "case", "create", "Own domain", "--purpose", "self-audit")
    assert result.exit_code == 0, result.output
    with closing(db.open_database(db_path)) as connection:
        [case] = db.list_cases(connection)
    return case.id


def stored_runs(db_path: Path) -> list[Run]:
    with closing(db.open_database(db_path)) as connection:
        return db.list_recent_runs(connection, 10)


def fail_writes_to(monkeypatch: pytest.MonkeyPatch, target: Path) -> None:
    """Writing `target` fails as on a full disk; every other file is written as usual."""
    real_write_text = Path.write_text

    def write_text(self: Path, *args: Any, **kwargs: Any) -> int:
        if self == target:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_write_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", write_text)


def below_a_file(tmp_path: Path, name: str) -> Path:
    """A path whose folder cannot be made, because a file has the folder's name."""
    blocker = tmp_path / "blocker"
    blocker.write_text("not a folder", encoding="utf-8")
    return blocker / name


# --- Database problems ------------------------------------------------------------------


def test_a_database_that_lost_a_table_is_reported_in_one_message(db_path: Path) -> None:
    db.open_database(db_path).close()
    with closing(sqlite3.connect(db_path)) as raw:
        raw.execute("DROP TABLE cases")
        raw.commit()
    result = invoke(db_path, "case", "list")
    assert result.exit_code == 1
    assert "Error: database error in" in result.output
    assert "no such table: cases" in result.output
    # The start-up check for expired cases met the same problem and stayed silent.
    assert result.output.count("Error:") == 1
    assert "Warning" not in result.output and "Traceback" not in result.output
    assert not isinstance(result.exception, sqlite3.Error)


def test_a_database_locked_at_start_does_not_stop_the_command(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    create_case(db_path)

    def locked(connection: sqlite3.Connection, now: object) -> int:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(service, "close_abandoned_runs", locked)
    result = invoke(db_path, "case", "list")
    assert result.exit_code == 0, result.output
    assert "Own domain" in result.output
    assert "locked" not in result.output


# --- Output streams ---------------------------------------------------------------------


def test_a_stream_that_cannot_be_switched_to_utf8_does_not_stop_the_others() -> None:
    class Stubborn:
        encoding = "cp1252"

        def isatty(self) -> bool:
            return False

        def reconfigure(self, **options: object) -> None:
            raise ValueError("underlying buffer has been detached")

    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252")
    cli._use_utf8(Stubborn(), stream)
    stream.write("caf\u00e9 \u4f8b")
    stream.flush()
    assert raw.getvalue().decode("utf-8") == "caf\u00e9 \u4f8b"


# --- scope ------------------------------------------------------------------------------


def test_scope_list_says_when_the_scope_is_empty(db_path: Path) -> None:
    case_id = create_case(db_path)
    result = invoke(db_path, "scope", "list", str(case_id))
    assert result.exit_code == 0, result.output
    assert result.output.strip() == f"Case {case_id} has an empty scope."


# --- scan -------------------------------------------------------------------------------


def test_scan_out_in_a_folder_that_cannot_be_made_is_refused_before_scanning(
    db_path: Path, tmp_path: Path
) -> None:
    case_id = create_case(db_path)
    out = below_a_file(tmp_path, "report.json")
    result = invoke(
        db_path, "scan", "domain", "example.com", "--case", str(case_id), "--out", str(out)
    )
    assert result.exit_code == 2
    assert "--out" in result.output and "cannot create" in result.output
    assert stored_runs(db_path) == []


def test_a_scan_report_that_cannot_be_written_is_an_error_and_the_scan_is_kept(
    db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = create_case(db_path)
    out = tmp_path / "report.json"
    fail_writes_to(monkeypatch, out)
    result = invoke(
        db_path, "scan", "domain", "example.com", "--case", str(case_id), "--out", str(out)
    )
    assert result.exit_code == 1
    assert "Error: cannot write report" in result.output
    assert "No space left on device" in result.output
    assert "Report written" not in result.output and "Traceback" not in result.output
    [run] = stored_runs(db_path)
    assert run.status == service.RunStatus.COMPLETED
    with closing(db.open_database(db_path)) as connection:
        assert db.list_run_findings(connection, run.id)


@dataclass
class PressesCtrlC:
    """A source during which the user presses Ctrl+C, after the others had time to answer."""

    meta: ConnectorMeta = field(
        default_factory=lambda: ConnectorMeta(
            name="wayback",
            accepts=frozenset({EntityType.DOMAIN}),
            produces=frozenset(),
            hosts=frozenset(),
            rate=Rate(1, per_seconds=1),
            api_key_env=None,
            key_required=False,
            storage="transient",
            commercial_use="unverified",
            terms_url=None,
            terms_checked_on=date(2026, 12, 20),
        )
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[SourceResult]:
        for _ in range(50):
            await asyncio.sleep(0)
        signal.raise_signal(signal.SIGINT)
        await asyncio.Event().wait()
        yield SourceResult(Outcome.NOT_FOUND)


def test_ctrl_c_during_a_scan_exits_3_and_keeps_what_was_found(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if (
        threading.current_thread() is not threading.main_thread()
        or signal.getsignal(signal.SIGINT) is not signal.default_int_handler
    ):
        pytest.skip("Ctrl+C reaches a scan only on the main thread with Python's own handler.")
    case_id = create_case(db_path)
    use_scan_environment(
        monkeypatch,
        connectors={"dns": builtin_connectors()["dns"], "wayback": PressesCtrlC()},
    )
    result = invoke(db_path, "scan", "domain", "example.com", "--case", str(case_id))
    assert result.exit_code == 3
    assert "Scan interrupted. The findings collected so far are kept." in result.output
    assert "Traceback" not in result.output
    [run] = stored_runs(db_path)
    assert run.status == service.RunStatus.INTERRUPTED
    assert run.finished_at is not None
    with closing(db.open_database(db_path)) as connection:
        assert db.list_run_findings(connection, run.id)


# --- scan username ----------------------------------------------------------------------


def test_a_source_that_does_not_take_usernames_is_refused_by_name(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = create_case(db_path)
    use_scan_environment(
        monkeypatch,
        connectors=builtin_connectors(),
        sites=SiteList(attribution="test", sites=(SOCIAL,)),
    )
    result = invoke(
        db_path, "scan", "username", "sample", "--case", str(case_id), "--sites", "social,crtsh"
    )
    assert result.exit_code == 2
    assert "not username sources: crtsh" in result.output
    assert stored_runs(db_path) == []


def test_a_username_scan_with_no_site_to_check_is_an_error(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = create_case(db_path)
    # No username source, and the only site in the list is not verified.
    use_scan_environment(
        monkeypatch, connectors={}, sites=SiteList(attribution="test", sites=(DRAFT,))
    )
    result = invoke(db_path, "scan", "username", "sample", "--case", str(case_id))
    assert result.exit_code == 1
    assert "Error: no site to check" in result.output
    assert "--all-sites" in result.output
    assert stored_runs(db_path) == []


@pytest.mark.parametrize("content", ["{not json", None], ids=["damaged", "missing"])
@pytest.mark.parametrize(
    "args",
    [["scan", "username", "sample", "--case", "1"], ["sources"], ["sites"]],
    ids=["scan-username", "sources", "sites"],
)
def test_a_site_list_that_cannot_be_loaded_is_an_error_without_a_traceback(
    db_path: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    content: str | None,
) -> None:
    path = tmp_path / "sites.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    monkeypatch.setattr(cli, "load_sites", lambda: load_sites(path))
    result = invoke(db_path, *args)
    assert result.exit_code == 1
    assert "Error: cannot load the site list" in result.output
    assert "Traceback" not in result.output
    assert not isinstance(result.exception, (OSError, ValueError))


# --- dorks ------------------------------------------------------------------------------


def test_search_api_keys_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "DnsResolver", FakeResolver)
    monkeypatch.setenv("BRAVE_API_KEY", "test-brave-key")
    monkeypatch.setenv("MOJEEK_API_KEY", "")
    environment = REAL_DORK_ENVIRONMENT()
    # A blank key counts as not set.
    assert environment.keys == {"BRAVE_API_KEY": "test-brave-key"}
    assert set(environment.providers) == set(builtin_providers())
    assert isinstance(environment.resolver, FakeResolver)


@pytest.mark.parametrize(
    "args", [["dorks", "list"], ["dorks", "domain", "example.com", "--case", "1"]]
)
def test_a_dork_file_that_cannot_be_read_is_an_error_without_a_traceback(
    db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]
) -> None:
    missing = tmp_path / "dorks.yaml"
    monkeypatch.setattr(cli, "load_dorks", lambda: load_dorks([missing]))
    result = invoke(db_path, *args)
    assert result.exit_code == 1
    assert "Error: cannot read" in result.output and "dorks.yaml" in result.output
    assert "Traceback" not in result.output


def test_an_unknown_dork_category_is_refused_and_the_real_ones_are_named(db_path: Path) -> None:
    case_id = create_case(db_path)
    result = invoke(
        db_path,
        *("dorks", "domain", "example.com", "--case", str(case_id)),
        *("--category", "documents", "--category", "nonsense"),
    )
    assert result.exit_code == 2
    assert "unknown categories: nonsense" in result.output
    assert "Choose from:" in result.output and "subdomains" in result.output


@pytest.mark.parametrize("option", [["--provider", "brave"], ["--save"]])
def test_api_only_options_are_refused_in_links_mode(db_path: Path, option: list[str]) -> None:
    case_id = create_case(db_path)
    result = invoke(db_path, "dorks", "domain", "example.com", "--case", str(case_id), *option)
    assert result.exit_code == 2
    assert "--provider and --save need --mode api" in result.output


def test_an_unknown_search_provider_is_refused_before_anything_is_sent(db_path: Path) -> None:
    case_id = create_case(db_path)
    result = invoke(
        db_path,
        *("dorks", "domain", "example.com", "--case", str(case_id)),
        *("--mode", "api", "--provider", "nowhere"),
    )
    assert result.exit_code == 2
    assert "unknown provider nowhere; choose brave, mojeek" in result.output
    assert stored_runs(db_path) == []


def test_dorks_say_when_none_applies_to_the_target(db_path: Path, tmp_path: Path) -> None:
    case_id = create_case(db_path)
    out = tmp_path / "links.html"
    # Every dork in the documents category needs a domain; a username has none.
    result = invoke(
        db_path,
        *("dorks", "username", "sample", "--case", str(case_id)),
        *("--category", "documents", "--out", str(out)),
    )
    assert result.exit_code == 0, result.output
    assert result.output.strip() == "No dork applies to this target."
    assert not out.exists()


@pytest.mark.parametrize("name", ["links.html", "links.json"])
def test_a_dork_file_that_cannot_be_written_is_an_error(
    db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    case_id = create_case(db_path)
    out = tmp_path / name
    fail_writes_to(monkeypatch, out)
    result = invoke(
        db_path, "dorks", "domain", "example.com", "--case", str(case_id), "--out", str(out)
    )
    assert result.exit_code == 1
    assert "Error: cannot write" in result.output and name in result.output
    assert "Written to" not in result.output and "Traceback" not in result.output


# --- report -----------------------------------------------------------------------------


def test_a_case_report_that_cannot_be_written_is_an_error(db_path: Path, tmp_path: Path) -> None:
    case_id = create_case(db_path)
    out = below_a_file(tmp_path, "report.html")
    result = invoke(db_path, "report", str(case_id), "--out", str(out))
    assert result.exit_code == 1
    assert "Error: cannot write" in result.output and "report.html" in result.output
    assert "Wrote the" not in result.output and "Traceback" not in result.output


# --- search -----------------------------------------------------------------------------


def stored_case(db_path: Path) -> int:
    """A case with two domains and one certificate finding, as an earlier scan left them."""
    with closing(db.open_database(db_path)) as connection:
        case = db.insert_case(
            connection,
            name="Own domain",
            purpose="self-audit",
            authorization_note=None,
            created_at=NOW,
            expires_at=NOW + timedelta(days=3650),
        )
        domain = db.upsert_entity(connection, case.id, EntityType.DOMAIN, "example.com", NOW)
        db.upsert_entity(connection, case.id, EntityType.DOMAIN, "example.org", NOW)
        db.insert_finding(
            connection,
            case_id=case.id,
            entity_id=domain.id,
            run_id=None,
            source="crtsh",
            kind="certificate",
            data={"issuer": "Invented Test CA"},
            evidence_url=None,
            fetched_at=NOW,
            confidence=Confidence.CONFIRMED,
            confidence_reason="Logged certificate.",
        )
    return case.id


def test_search_lists_a_matching_finding_with_its_entity_and_source(db_path: Path) -> None:
    case_id = stored_case(db_path)
    result = invoke(db_path, "search", "invented test")
    assert result.exit_code == 0, result.output
    [row] = [line for line in result.output.splitlines() if "Invented Test CA" in line]
    # One row names the case, the entity the finding is about, its source, and its kind.
    assert row.split()[1] == str(case_id)
    assert all(text in row for text in ("domain:example.com", "crtsh", "certificate"))
    assert "Only the first" not in result.output


def test_search_says_when_the_limit_cut_the_list(db_path: Path) -> None:
    stored_case(db_path)
    result = invoke(db_path, "search", "example", "--limit", "1")
    assert result.exit_code == 0, result.output
    assert "example.com" in result.output and "example.org" not in result.output
    assert "Only the first 1 of each are shown; use --limit or longer text." in result.output

    everything = invoke(db_path, "search", "example")
    assert "example.com" in everything.output and "example.org" in everything.output
    assert "Only the first" not in everything.output


# --- web --------------------------------------------------------------------------------


def test_web_does_not_start_on_a_database_it_cannot_open(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with closing(sqlite3.connect(db_path)) as raw:
        raw.execute(f"PRAGMA user_version = {db.latest_version() + 1}")
    served: list[int] = []
    monkeypatch.setattr(web_app, "serve", lambda application, port: served.append(port))
    result = invoke(db_path, "web", "--port", "8123")
    assert result.exit_code == 1
    assert "Error: cannot open the database" in result.output
    assert "newer than this nos-eye supports" in result.output
    assert served == [] and "http://" not in result.output
    assert "Traceback" not in result.output


def test_web_reports_a_port_it_cannot_listen_on(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def port_in_use(application: object, port: int) -> None:
        raise OSError(errno.EADDRINUSE, "Address already in use")

    monkeypatch.setattr(web_app, "serve", port_in_use)
    result = invoke(db_path, "web", "--port", "8123")
    assert result.exit_code == 1
    assert "Error: cannot listen on 127.0.0.1:8123" in result.output
    assert "Address already in use" in result.output
    assert "Traceback" not in result.output


# --- purge ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("names", "message"),
    [
        (
            ["Invented Breach", "Another Invented Breach"],
            "Deleted 2 expired findings from cases that are kept.",
        ),
        (["Invented Breach"], "Deleted 1 expired finding from cases that are kept."),
    ],
)
def test_purge_deletes_findings_past_their_own_expiry_and_keeps_the_case(
    db_path: Path, names: list[str], message: str
) -> None:
    case_id = stored_case(db_path)
    with closing(db.open_database(db_path)) as connection:
        [domain, _] = db.list_case_entities(connection, case_id)
        for name in names:
            db.insert_finding(
                connection,
                case_id=case_id,
                entity_id=domain.id,
                run_id=None,
                source="hibp",
                kind="breach",
                data={"name": name},
                evidence_url=None,
                fetched_at=NOW - timedelta(days=3650),
                confidence=Confidence.CONFIRMED,
                confidence_reason="Listed by the breach-notification service.",
                expires_at=NOW - timedelta(days=3000),
            )
    result = invoke(db_path, "purge", "--expired")
    assert result.exit_code == 0, result.output
    assert "Deleted 0 expired cases." in result.output
    assert message in result.output
    with closing(db.open_database(db_path)) as connection:
        assert [case.id for case in db.list_cases(connection)] == [case_id]
        # The finding without an expiry date of its own lives as long as its case.
        assert [f.kind for f in db.list_case_findings(connection, case_id)] == ["certificate"]


# --- Entry point ------------------------------------------------------------------------


def test_the_console_entry_point_runs_the_app(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["nos-eye", "--version"])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 0
    assert capsys.readouterr().out.strip() == f"nos-eye {__version__}"
