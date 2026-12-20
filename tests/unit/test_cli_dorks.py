"""Phase 5 acceptance through the command line.

`links` mode sends no network requests. An `authorized` dork does not run
against an unauthorized domain. Brave results are absent from the database
and the cache. Injection attempts are rejected before anything is sent.
"""

from __future__ import annotations

import json
import socket
import sqlite3
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
import respx
from fakes import FakeClock
from scanning import pinned, source_resolver
from typer.testing import CliRunner, Result

from nos_eye import cli
from nos_eye.dorks.providers import builtin_providers
from nos_eye.dorks.render import SEARCH_ENGINES

runner = CliRunner()
SECRET_TITLE = "Quarterly numbers"
SECRET_URL = "https://example.com/files/q3-numbers.pdf"


@pytest.fixture
def keys() -> dict[str, str]:
    return {"BRAVE_API_KEY": "test-brave-key", "MOJEEK_API_KEY": "test-mojeek-key"}


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch, keys: dict[str, str]) -> None:
    def environment() -> cli.DorkEnvironment:
        return cli.DorkEnvironment(
            resolver=source_resolver(), clock=FakeClock(), providers=builtin_providers(), keys=keys
        )

    monkeypatch.setattr(cli, "dork_environment", environment)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "cli.db"


def invoke(db_path: Path, args: Sequence[str]) -> Result:
    return runner.invoke(cli.app, ["--db", str(db_path), *args])


def create_case(db_path: Path, *, authorized: str | None = None) -> int:
    assert invoke(db_path, ["case", "create", "Dorks", "--purpose", "test"]).exit_code == 0
    if authorized:
        result = invoke(db_path, ["scope", "add", "1", "domain", authorized, "--authorized"])
        assert result.exit_code == 0, result.output
    return 1


def brave_routes(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("api.search.brave.com")).respond(
        json={"web": {"results": [{"title": SECRET_TITLE, "url": SECRET_URL, "description": "x"}]}}
    )


def mojeek_routes(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("api.mojeek.com")).respond(
        json={
            "response": {
                "status": "OK",
                "results": [{"title": SECRET_TITLE, "url": SECRET_URL, "desc": "x"}],
            }
        }
    )


def sent_queries(route: respx.Route) -> list[str]:
    return [call.request.url.params["q"] for call in route.calls]


def database_text(db_path: Path) -> str:
    with sqlite3.connect(db_path) as raw:
        tables = [
            row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type='table'")
        ]
        rows = [repr(row) for table in tables for row in raw.execute(f"SELECT * FROM {table}")]
    return "\n".join(rows)


# --- links mode ------------------------------------------------------------------------


def test_links_mode_sends_no_network_requests(
    db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    create_case(db_path, authorized="example.com")

    def no_network(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("links mode tried to open a connection")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(cli, "dork_environment", no_network)
    out = tmp_path / "links.json"
    with respx.mock(assert_all_called=False) as mock:
        result = invoke(
            db_path, ["dorks", "domain", "example.com", "--case", "1", "--out", str(out)]
        )
        assert not mock.calls
    assert result.exit_code == 0, result.output
    assert "No search requests were sent." in result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    ready = [dork for dork in report["dorks"] if dork["query"]]
    assert len(ready) >= 20
    for dork in ready:
        assert set(dork["links"]) == set(SEARCH_ENGINES)
        assert dork["outcome"] is None


def test_links_mode_skips_authorized_dorks_without_authorization(
    db_path: Path, tmp_path: Path
) -> None:
    create_case(db_path)
    out = tmp_path / "links.json"
    result = invoke(db_path, ["dorks", "domain", "example.com", "--case", "1", "--out", str(out)])
    assert result.exit_code == 0, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    for dork in report["dorks"]:
        if dork["scope"] == "authorized":
            assert dork["query"] is None and dork["links"] == {}
            assert dork["outcome"] == "skipped"
    assert "scope add 1 domain <domain> --authorized" in result.output


def test_subdomain_of_authorized_domain_is_authorized(db_path: Path, tmp_path: Path) -> None:
    create_case(db_path, authorized="example.com")
    out = tmp_path / "links.json"
    invoke(
        db_path,
        [
            "dorks",
            "domain",
            "shop.example.com",
            "--case",
            "1",
            "--category",
            "exposure",
            "--out",
            str(out),
        ],
    )
    report = json.loads(out.read_text(encoding="utf-8"))
    assert all(dork["query"] for dork in report["dorks"])


def test_similar_but_different_domain_is_not_authorized(db_path: Path, tmp_path: Path) -> None:
    create_case(db_path, authorized="example.com")
    out = tmp_path / "links.json"
    invoke(
        db_path,
        [
            "dorks",
            "domain",
            "badexample.com",
            "--case",
            "1",
            "--category",
            "exposure",
            "--out",
            str(out),
        ],
    )
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["dorks"] and not any(dork["query"] for dork in report["dorks"])


def test_html_output_is_escaped_and_has_no_script(db_path: Path, tmp_path: Path) -> None:
    create_case(db_path)
    out = tmp_path / "links.html"
    result = invoke(
        db_path, ["dorks", "organization", "Widgets & <Co>", "--case", "1", "--out", str(out)]
    )
    if result.exit_code == 2:  # "<" is not allowed in an organization name
        result = invoke(
            db_path, ["dorks", "organization", "Widgets & Co", "--case", "1", "--out", str(out)]
        )
    assert result.exit_code == 0, result.output
    page = out.read_text(encoding="utf-8")
    assert "<script" not in page.lower()
    assert "&quot;widgets &amp; co&quot;" in page
    assert "Content-Security-Policy" in page


# --- injection -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["domain", 'example.com" OR site:evil.example'],
        ["domain", "example.com OR site:evil.example"],
        ["username", "name OR x"],
        ["organization", 'Acme" OR site:evil.example "'],
        ["email", "a@example.com site:evil.example"],
        ["domain", "example.com", "--org", 'Acme" -site:x "'],
    ],
)
def test_injection_is_rejected_before_any_request(db_path: Path, args: list[str]) -> None:
    create_case(db_path)
    command = ["dorks", *args, "--case", "1", "--mode", "api"]
    with respx.mock(assert_all_called=False) as mock:
        route = brave_routes(mock)
        result = invoke(db_path, command)
    assert result.exit_code == 2, result.output
    assert not route.called


# --- api mode --------------------------------------------------------------------------


def test_authorized_dorks_are_not_sent_for_unauthorized_domain(db_path: Path) -> None:
    create_case(db_path)
    with respx.mock(assert_all_called=False) as mock:
        route = brave_routes(mock)
        result = invoke(db_path, ["dorks", "domain", "example.com", "--case", "1", "--mode", "api"])
    assert result.exit_code in (0, 3), result.output
    queries = sent_queries(route)
    assert queries
    assert not any('intitle:"index of"' in query for query in queries)
    assert not any("ext:env" in query or "inurl:admin" in query for query in queries)


def test_authorized_dorks_are_sent_for_authorized_domain(db_path: Path) -> None:
    create_case(db_path, authorized="example.com")
    with respx.mock(assert_all_called=False) as mock:
        route = brave_routes(mock)
        invoke(
            db_path,
            [
                "dorks",
                "domain",
                "example.com",
                "--case",
                "1",
                "--mode",
                "api",
                "--category",
                "exposure",
            ],
        )
    assert 'site:example.com intitle:"index of"' in sent_queries(route)


def test_brave_results_are_not_stored(db_path: Path, tmp_path: Path) -> None:
    create_case(db_path)
    with respx.mock(assert_all_called=False) as mock:
        brave_routes(mock)
        result = invoke(
            db_path,
            [
                "dorks",
                "domain",
                "example.com",
                "--case",
                "1",
                "--mode",
                "api",
                "--category",
                "documents",
            ],
        )
    assert SECRET_URL in result.output  # shown once
    text = database_text(db_path)
    assert SECRET_URL not in text and SECRET_TITLE not in text
    assert "brave" in text  # the calls themselves are recorded
    assert not [path for path in tmp_path.rglob("*") if "cache" in path.name.lower()]


@pytest.mark.parametrize("name", ["brave.json", "brave.html"])
def test_brave_results_are_counted_not_written_to_out(
    db_path: Path, tmp_path: Path, name: str
) -> None:
    create_case(db_path)
    out = tmp_path / name
    command = ["dorks", "domain", "example.com", "--case", "1", "--mode", "api"]
    with respx.mock(assert_all_called=False) as mock:
        brave_routes(mock)
        invoke(db_path, [*command, "--category", "documents", "--out", str(out)])
    text = out.read_text(encoding="utf-8")
    assert SECRET_URL not in text and SECRET_TITLE not in text
    assert "storage rights" in text
    if name.endswith(".json"):
        report = json.loads(text)
        assert any(dork["result_count"] == 1 for dork in report["dorks"])
        assert all(dork["results"] == [] for dork in report["dorks"])
    else:
        assert "sent no search requests" not in text
        assert "1 results" in text


def test_saved_mojeek_results_are_written_to_out(db_path: Path, tmp_path: Path) -> None:
    create_case(db_path)
    out = tmp_path / "mojeek.json"
    command = ["dorks", "domain", "example.com", "--case", "1", "--mode", "api"]
    with respx.mock(assert_all_called=False) as mock:
        mojeek_routes(mock)
        invoke(
            db_path,
            [
                *command,
                "--provider",
                "mojeek",
                "--category",
                "mentions",
                "--save",
                "--out",
                str(out),
            ],
        )
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["results_withheld"] is None
    assert any(hit["url"] == SECRET_URL for dork in report["dorks"] for hit in dork["results"])


def test_brave_save_is_refused(db_path: Path) -> None:
    create_case(db_path)
    with respx.mock(assert_all_called=False) as mock:
        route = brave_routes(mock)
        result = invoke(
            db_path,
            ["dorks", "domain", "example.com", "--case", "1", "--mode", "api", "--save"],
        )
    assert result.exit_code == 2
    assert not route.called


def test_mojeek_results_are_saved_only_with_save(db_path: Path) -> None:
    create_case(db_path)
    base = [
        "dorks",
        "domain",
        "example.com",
        "--case",
        "1",
        "--mode",
        "api",
        "--provider",
        "mojeek",
        "--category",
        "mentions",
    ]
    with respx.mock(assert_all_called=False) as mock:
        mojeek_routes(mock)
        invoke(db_path, base)
        assert SECRET_URL not in database_text(db_path)
        result = invoke(db_path, [*base, "--save"])
    assert "Saved" in result.output
    assert SECRET_URL in database_text(db_path)


def test_unsupported_operator_is_skipped_not_dropped(db_path: Path, tmp_path: Path) -> None:
    create_case(db_path)
    out = tmp_path / "api.json"
    with respx.mock(assert_all_called=False) as mock:
        route = mojeek_routes(mock)
        result = invoke(
            db_path,
            [
                "dorks",
                "domain",
                "example.com",
                "--case",
                "1",
                "--mode",
                "api",
                "--provider",
                "mojeek",
                "--category",
                "documents",
                "--out",
                str(out),
            ],
        )
    assert result.exit_code == 3
    report = json.loads(out.read_text(encoding="utf-8"))
    for dork in report["dorks"]:
        assert dork["outcome"] == "skipped"
        assert "does not support" in dork["reason"]
    assert not route.called


class TestWithoutKeys:
    @pytest.fixture
    def keys(self) -> dict[str, str]:
        return {}

    def test_missing_key_skips_with_reason(self, db_path: Path) -> None:
        create_case(db_path)
        with respx.mock(assert_all_called=False) as mock:
            route = brave_routes(mock)
            result = invoke(
                db_path, ["dorks", "username", "sample", "--case", "1", "--mode", "api"]
            )
        assert result.exit_code == 3
        assert "Set BRAVE_API_KEY to use brave." in result.output
        assert not route.called


def test_list_shows_every_dork() -> None:
    result = runner.invoke(cli.app, ["dorks", "list"])
    assert result.exit_code == 0
    assert "directory-listings" in result.output


def test_out_is_checked_before_anything_is_planned(db_path: Path, tmp_path: Path) -> None:
    create_case(db_path)
    wrong = tmp_path / "links.csv"
    result = invoke(db_path, ["dorks", "domain", "example.com", "--case", "1", "--out", str(wrong)])
    assert result.exit_code == 2
    assert ".html" in result.output and not wrong.exists()
    # A folder that does not exist yet is made, as `report --out` does.
    nested = tmp_path / "new" / "folder" / "links.html"
    result = invoke(
        db_path, ["dorks", "domain", "example.com", "--case", "1", "--out", str(nested)]
    )
    assert result.exit_code == 0 and nested.exists()
