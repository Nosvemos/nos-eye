"""Dorks and the remaining scan options in the web UI, the same as in the CLI.

- links mode builds search links and sends nothing.
- An exposure dork stays skipped until the case scope has the domain marked authorized.
- Brave results are shown once: they never reach the database or the files the page offers.
- Mojeek results reach the case and the files only when they are saved.
- A username scan can be limited to named sites, and a domain scan to an entity count.
"""

from __future__ import annotations

import json
import socket
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fakes import FakeClock
from fastapi.testclient import TestClient
from scanning import pinned, source_resolver

from nos_eye import cli, service
from nos_eye.dorks.providers import builtin_providers
from nos_eye.engine import DEFAULT_MAX_ENTITIES
from nos_eye.username.schema import load_sites
from nos_eye.web import app as web

PORT = 8123
BASE = f"http://127.0.0.1:{PORT}"
SECRET_TITLE = "Quarterly numbers"
SECRET_URL = "https://example.com/files/q3-numbers.pdf"
KEYS = {"BRAVE_API_KEY": "test-brave-key", "MOJEEK_API_KEY": "test-mojeek-key"}


def scan_environment() -> cli.ScanEnvironment:
    from scanning import FakeLookup

    from nos_eye.connectors.registry import builtin_connectors

    return cli.ScanEnvironment(
        resolver=source_resolver(),
        lookup=FakeLookup({}),
        clock=FakeClock(),
        connectors=builtin_connectors(),
        keys={},
    )


def dork_environment(keys: dict[str, str] | None = None) -> cli.DorkEnvironment:
    return cli.DorkEnvironment(
        resolver=source_resolver(),
        clock=FakeClock(),
        providers=builtin_providers(),
        keys=KEYS if keys is None else keys,
    )


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "web.db"


def make_client(db_path: Path, keys: dict[str, str] | None = None) -> TestClient:
    application = web.create_app(
        db_path,
        port=PORT,
        environment=scan_environment,
        dork_environment=lambda: dork_environment(keys),
    )
    return TestClient(application, base_url=BASE, follow_redirects=False)


@pytest.fixture
def client(db_path: Path) -> Iterator[TestClient]:
    with make_client(db_path) as test_client:
        yield test_client


def send(client: TestClient, url: str, data: object) -> Any:
    return client.post(
        url,
        content=json.dumps(data),
        headers={
            "Origin": BASE,
            "Content-Type": "application/json",
            "X-CSRF-Token": client.app.state.web.token,  # type: ignore[attr-defined]
        },
    )


def new_case(client: TestClient) -> int:
    created = send(client, "/api/cases", {"name": "Dorks", "purpose": "test"})
    assert created.status_code == 201, created.text
    return int(created.json()["id"])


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


def database_text(db_path: Path) -> str:
    with sqlite3.connect(db_path) as raw:
        tables = [
            row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type='table'")
        ]
        rows = [repr(row) for table in tables for row in raw.execute(f"SELECT * FROM {table}")]
    return "\n".join(rows)


def by_id(answer: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {dork["id"]: dork for dork in answer["dorks"]}


# --- The catalog ------------------------------------------------------------------------


def test_catalog_lists_every_dork_and_search_api(client: TestClient) -> None:
    catalog = client.get("/api/dorks").json()
    assert set(catalog["kinds"]) == {"domain", "username", "email", "organization"}
    assert "exposure" in catalog["categories"]
    assert any(dork["scope"] == "authorized" for dork in catalog["dorks"])
    providers = {p["name"]: p for p in catalog["providers"]}
    assert providers["brave"]["has_key"] and not providers["brave"]["results_storable"]
    assert providers["mojeek"]["results_storable"]
    assert "test-brave-key" not in json.dumps(catalog)


def test_catalog_says_when_a_key_is_missing(db_path: Path) -> None:
    with make_client(db_path, keys={}) as test_client:
        providers = test_client.get("/api/dorks").json()["providers"]
    assert not any(provider["has_key"] for provider in providers)


# --- links mode -------------------------------------------------------------------------


def test_links_mode_sends_nothing_and_needs_an_authorized_domain(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = new_case(client)

    def no_network(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("links mode tried to open a connection")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    body = {"kind": "domain", "value": "example.com", "organization": "Example Org"}
    answer = send(client, f"/api/cases/{case_id}/dorks", body).json()
    exposure = by_id(answer)["config-files"]
    assert exposure["query"] is None
    assert answer["counts"]["not_authorized"] >= 1
    assert answer["mode"] == "links" and answer["run"] is None
    ready = [dork for dork in answer["dorks"] if dork["query"] is not None]
    assert ready and all(dork["links"] for dork in ready)
    assert any("example org" in (dork["query"] or "").lower() for dork in answer["dorks"])

    send(
        client,
        f"/api/cases/{case_id}/scope",
        {"kind": "domain", "value": "example.com", "authorized": True},
    )
    again = send(client, f"/api/cases/{case_id}/dorks", body).json()
    assert by_id(again)["config-files"]["query"] is not None
    assert again["counts"]["not_authorized"] == 0


def test_links_mode_filters_categories_and_offers_files(client: TestClient) -> None:
    case_id = new_case(client)
    answer = send(
        client,
        f"/api/cases/{case_id}/dorks",
        {"kind": "username", "value": "example_user", "categories": ["username"]},
    ).json()
    assert {dork["category"] for dork in answer["dorks"]} == {"username"}
    assert json.loads(answer["files"]["json"])["target"] == "example_user"
    assert answer["files"]["html"].startswith("<!DOCTYPE html>")


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ({"kind": "ip", "value": "93.184.216.34"}, "Choose domain"),
        ({"kind": "domain", "value": " "}, "Enter a value"),
        ({"kind": "domain", "value": "example.com", "categories": ["nope"]}, "nope"),
        ({"kind": "domain", "value": "example.com", "save": True}, "api mode"),
        ({"kind": "domain", "value": "example.com", "mode": "scrape"}, "links or api"),
        ({"kind": "domain", "value": 'example.com" OR site:evil.example'}, ""),
    ],
)
def test_bad_dork_requests_are_refused(
    client: TestClient, body: dict[str, Any], message: str
) -> None:
    case_id = new_case(client)
    response = send(client, f"/api/cases/{case_id}/dorks", body)
    assert response.status_code == 400, response.text
    assert message in response.json()["message"]


def test_dorks_need_an_existing_case(client: TestClient) -> None:
    response = send(client, "/api/cases/99/dorks", {"kind": "domain", "value": "example.com"})
    assert response.status_code == 404


def test_dorks_need_the_session_token(client: TestClient) -> None:
    case_id = new_case(client)
    response = client.post(
        f"/api/cases/{case_id}/dorks",
        content=json.dumps({"kind": "domain", "value": "example.com"}),
        headers={"Origin": BASE, "Content-Type": "application/json"},
    )
    assert response.status_code == 403


# --- api mode ---------------------------------------------------------------------------


def test_brave_results_are_shown_but_never_kept(client: TestClient, db_path: Path) -> None:
    case_id = new_case(client)
    with respx.mock(assert_all_called=False) as mock:
        route = brave_routes(mock)
        answer = send(
            client,
            f"/api/cases/{case_id}/dorks",
            {"kind": "domain", "value": "example.com", "mode": "api", "categories": ["mentions"]},
        ).json()
    assert route.called
    shown = [hit["url"] for dork in answer["dorks"] for hit in dork["results"]]
    assert SECRET_URL in shown
    assert answer["provider"] == "brave" and answer["run"] is not None
    assert answer["saved"] == 0 and answer["storage_note"]
    assert SECRET_URL not in answer["files"]["json"]
    assert SECRET_URL not in answer["files"]["html"]
    assert json.loads(answer["files"]["json"])["results_withheld"]
    assert SECRET_URL not in database_text(db_path)
    assert SECRET_TITLE not in database_text(db_path)


def test_a_running_search_names_its_run(client: TestClient) -> None:
    # Other pages link to the run that is busy, so it must be a run that exists.
    case_id = new_case(client)
    seen: list[tuple[int, int] | None] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(client.app.state.web.running)  # type: ignore[attr-defined]
        return httpx.Response(200, json={"web": {"results": []}})

    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("api.search.brave.com")).mock(side_effect=answer)
        result = send(
            client,
            f"/api/cases/{case_id}/dorks",
            {"kind": "domain", "value": "example.com", "mode": "api", "categories": ["mentions"]},
        ).json()
    assert seen and all(busy == (case_id, result["run"]) for busy in seen)
    assert client.get("/api/session").json()["busy"] is None


def test_brave_save_is_refused(client: TestClient) -> None:
    case_id = new_case(client)
    with respx.mock(assert_all_called=False) as mock:
        route = brave_routes(mock)
        response = send(
            client,
            f"/api/cases/{case_id}/dorks",
            {"kind": "domain", "value": "example.com", "mode": "api", "save": True},
        )
    assert response.status_code == 400
    assert not route.called


def test_saved_mojeek_results_reach_the_case_and_the_files(
    client: TestClient, db_path: Path
) -> None:
    case_id = new_case(client)
    body = {
        "kind": "domain",
        "value": "example.com",
        "mode": "api",
        "provider": "mojeek",
        "categories": ["mentions"],
    }
    with respx.mock(assert_all_called=False) as mock:
        mojeek_routes(mock)
        unsaved = send(client, f"/api/cases/{case_id}/dorks", body).json()
        assert SECRET_URL not in unsaved["files"]["json"]
        assert SECRET_URL not in database_text(db_path)
        saved = send(client, f"/api/cases/{case_id}/dorks", {**body, "save": True}).json()
    assert saved["saved"] >= 1
    assert SECRET_URL in saved["files"]["json"]
    assert SECRET_URL in database_text(db_path)
    findings = client.get(f"/api/cases/{case_id}").json()["findings"]
    assert any(finding["kind"] == "search_result" for finding in findings)


def test_api_mode_without_a_key_is_not_shown_as_nothing_found(db_path: Path) -> None:
    with make_client(db_path, keys={}) as test_client:
        case_id = new_case(test_client)
        with respx.mock(assert_all_called=False) as mock:
            route = brave_routes(mock)
            answer = send(
                test_client,
                f"/api/cases/{case_id}/dorks",
                {"kind": "domain", "value": "example.com", "mode": "api"},
            ).json()
    assert not route.called
    ran = [dork for dork in answer["dorks"] if dork["query"] is not None]
    assert ran and all(dork["outcome"] != "not_found" for dork in ran)


def test_api_mode_waits_for_a_running_scan(client: TestClient) -> None:
    case_id = new_case(client)
    state = client.app.state.web  # type: ignore[attr-defined]
    state.running = (case_id, 7)

    class Running:
        def done(self) -> bool:
            return False

    state.task = Running()
    try:
        response = send(
            client,
            f"/api/cases/{case_id}/dorks",
            {"kind": "domain", "value": "example.com", "mode": "api"},
        )
    finally:
        state.task = None
        state.running = None
    assert response.status_code == 409


def test_api_mode_refuses_an_expired_case(client: TestClient, db_path: Path) -> None:
    case_id = new_case(client)
    with sqlite3.connect(db_path) as raw:
        raw.execute("UPDATE cases SET expires_at = '2000-01-01T00:00:00+00:00'")
    with respx.mock(assert_all_called=False) as mock:
        route = brave_routes(mock)
        response = send(
            client,
            f"/api/cases/{case_id}/dorks",
            {"kind": "domain", "value": "example.com", "mode": "api"},
        )
    assert response.status_code == 400
    assert "expired" in response.json()["message"]
    assert not route.called


# --- Scan options the CLI has -------------------------------------------------------------


def test_a_username_scan_can_name_its_sites() -> None:
    site = load_sites().verified()[0]
    plan = web.plan_scan(
        scan_environment(),
        kind="username",
        value="example_user",
        depth=1,
        max_requests=50,
        all_sites=False,
        sites=site.id,
        concurrency=3,
    )
    assert plan.options["sites"] == 1
    assert plan.concurrency == 3
    assert f"site:{site.id}" in plan.connectors


def test_unknown_site_ids_are_refused() -> None:
    with pytest.raises(service.InputError, match="no-such-site"):
        web.plan_scan(
            scan_environment(),
            kind="username",
            value="example_user",
            depth=1,
            max_requests=50,
            all_sites=False,
            sites="no-such-site",
        )


def test_a_domain_scan_takes_an_entity_limit() -> None:
    plan = web.plan_scan(
        scan_environment(),
        kind="domain",
        value="example.com",
        depth=1,
        max_requests=50,
        all_sites=False,
        max_entities=7,
    )
    assert plan.limits.max_entities == 7
    standard = web.plan_scan(
        scan_environment(),
        kind="domain",
        value="example.com",
        depth=1,
        max_requests=50,
        all_sites=False,
    )
    assert standard.limits.max_entities == DEFAULT_MAX_ENTITIES


def test_scan_options_are_checked(client: TestClient) -> None:
    case_id = new_case(client)
    response = send(
        client,
        f"/api/cases/{case_id}/scans",
        {"kind": "username", "value": "example_user", "concurrency": 99},
    )
    assert response.status_code == 400
    assert "concurrency" in response.json()["message"]
