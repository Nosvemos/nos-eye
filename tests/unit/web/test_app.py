"""The local web UI: a JSON API and the built single-page app that uses it.

- A case created in the CLI shows the same data through the API.
- The UI cannot be reached from another machine: it binds to 127.0.0.1 only and
  refuses any other Host header; changes need the session token, JSON, and the
  same origin.
- The page is served with a strict Content-Security-Policy whose style nonce is
  fresh for every response.
"""

from __future__ import annotations

import json
import re
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import respx
from fakes import FakeClock
from fastapi.testclient import TestClient
from scanning import FakeLookup, pinned, source_resolver
from typer.testing import CliRunner

from nos_eye import cli, service
from nos_eye.connectors.registry import builtin_connectors
from nos_eye.models import EntityType, Outcome
from nos_eye.store import db
from nos_eye.web import app as web

runner = CliRunner()
PORT = 8123
BASE = f"http://127.0.0.1:{PORT}"
RECORDS = {
    ("example.com", "MX"): ["10 mail.example.com."],
    ("example.com", "TXT"): ["v=spf1 -all"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"],
}
GRAVATAR = {"profile_url": "https://gravatar.com/invented", "verified_accounts": []}
BREACHES = [{"Name": "ExampleShop", "BreachDate": "2019-05-01", "DataClasses": ["Passwords"]}]


def environment() -> cli.ScanEnvironment:
    return cli.ScanEnvironment(
        resolver=source_resolver(),
        lookup=FakeLookup(RECORDS),
        clock=FakeClock(),
        connectors=builtin_connectors(),
        keys={"HIBP_API_KEY": "0" * 32},
    )


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "scan_environment", environment)


@pytest.fixture
def mocked() -> Any:
    with respx.mock(assert_all_called=False) as mock:
        mock.get(scheme="https", host=pinned("api.gravatar.com")).respond(json=GRAVATAR)
        mock.get(scheme="https", host=pinned("haveibeenpwned.com")).respond(json=BREACHES)
        yield mock


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "web.db"


@pytest.fixture
def client(db_path: Path) -> Any:
    application = web.create_app(db_path, port=PORT, environment=environment)
    with TestClient(application, base_url=BASE, follow_redirects=False) as test_client:
        yield test_client


def invoke(db_path: Path, *args: str) -> Any:
    result = runner.invoke(cli.app, ["--db", str(db_path), *args])
    assert result.exit_code in (0, 3), result.output
    return result


def token(client: TestClient) -> str:
    return client.app.state.web.token  # type: ignore[attr-defined,no-any-return]


def send(client: TestClient, url: str, data: object, **headers: str) -> Any:
    """A change request as the app sends it: JSON, the token, and the page's origin."""
    return client.post(
        url,
        content=json.dumps(data),
        headers={
            "Origin": BASE,
            "Content-Type": "application/json",
            "X-CSRF-Token": token(client),
            **headers,
        },
    )


def new_case(client: TestClient, name: str = "Web") -> int:
    created = send(client, "/api/cases", {"name": name, "purpose": "test"})
    assert created.status_code == 201, created.text
    return int(created.json()["id"])


def wait_for_run(client: TestClient, case_id: int, run_id: int) -> dict[str, Any]:
    for _ in range(400):
        progress: dict[str, Any] = client.get(f"/api/cases/{case_id}/runs/{run_id}").json()
        if not progress["running"]:
            return progress
        time.sleep(0.05)
    raise AssertionError("the scan did not finish")


def scan_email(client: TestClient, case_id: int) -> int:
    started = send(
        client, f"/api/cases/{case_id}/scans", {"kind": "email", "value": "someone@example.com"}
    )
    assert started.status_code == 202, started.text
    run_id = int(started.json()["run"])
    wait_for_run(client, case_id, run_id)
    return run_id


# --- The same data as the CLI --------------------------------------------------------------


def test_a_case_created_in_the_cli_shows_the_same_data(
    db_path: Path, client: TestClient, mocked: Any
) -> None:
    invoke(db_path, "case", "create", "Mail audit", "--purpose", "self-audit")
    invoke(db_path, "scan", "email", "someone@example.com", "--case", "1")
    cli_report = json.loads(invoke(db_path, "report", "1", "--format", "json").stdout)

    dashboard = client.get("/api/dashboard").json()
    assert [case["name"] for case in dashboard["cases"]] == ["Mail audit"]
    assert dashboard["cases"][0]["findings"] == len(cli_report["findings"])
    assert dashboard["recent_runs"][0]["case_name"] == "Mail audit"

    detail = client.get("/api/cases/1").json()
    for key in ("findings", "relations", "inferred", "not_checked", "sources", "case", "summary"):
        assert detail[key] == cli_report[key], key
    assert "graph" not in detail
    for finding in detail["findings"]:
        assert finding["entity"] in detail["entity_ids"]

    download = client.get("/api/cases/1/report?format=json")
    assert download.status_code == 200
    web_report = download.json()
    for key in ("findings", "relations", "inferred", "not_checked", "sources", "case"):
        assert web_report[key] == cli_report[key], key


def test_a_missing_case_is_a_json_404(client: TestClient) -> None:
    response = client.get("/api/cases/99")
    assert response.status_code == 404
    assert response.json()["error"] == "No such case"
    assert client.get("/api/cases/99/graph").status_code == 404
    assert client.get("/api/cases/99/entities").status_code == 404


def test_an_unknown_api_address_is_a_json_404(client: TestClient) -> None:
    response = client.get("/api/nothing/here")
    assert response.status_code == 404
    assert response.json()["error"] == "Not found"


# --- Scans ---------------------------------------------------------------------------------


def test_start_a_scan_and_follow_its_progress(client: TestClient, mocked: Any) -> None:
    case_id = new_case(client)
    started = send(
        client, f"/api/cases/{case_id}/scans", {"kind": "email", "value": "someone@example.com"}
    )
    assert started.status_code == 202
    assert started.json() == {"case": case_id, "run": 1}

    final = wait_for_run(client, case_id, 1)
    assert final["run"]["status"] in ("completed", "partial")
    assert final["calls"] > 0
    assert final["finding_count"] >= len(final["findings"]) > 0
    assert any(f["kind"] == "breach" for f in final["findings"])
    assert all(f["entity"] for f in final["findings"])
    assert sum(final["outcomes"].values()) == final["calls"]

    detail = client.get(f"/api/cases/{case_id}").json()
    assert "email:someone@example.com" in detail["entity_ids"]
    assert detail["running_run"] is None
    assert client.get("/api/session").json()["busy"] is None


def test_an_organization_scan_asks_gleif_only(client: TestClient, mocked: Any) -> None:
    mocked.get(scheme="https", host=pinned("api.gleif.org")).respond(json={"data": []})
    case_id = new_case(client)
    started = send(
        client,
        f"/api/cases/{case_id}/scans",
        {"kind": "organization", "value": "Example Holdings Ltd", "deep": True},
    )
    assert started.status_code == 202, started.text
    final = wait_for_run(client, case_id, int(started.json()["run"]))
    assert final["run"]["status"] == "completed"
    assert final["outcomes"] == {"not_found": 1}
    hosts = {call.request.url.host for call in mocked.calls}
    assert hosts == {pinned("api.gleif.org")}


def test_an_empty_organization_name_is_refused(client: TestClient) -> None:
    case_id = new_case(client)
    response = send(client, f"/api/cases/{case_id}/scans", {"kind": "organization", "value": "  "})
    assert response.status_code == 400


def test_each_case_lists_its_own_last_run(client: TestClient, mocked: Any) -> None:
    scanned = new_case(client, "Scanned")
    idle = new_case(client, "Idle")
    send(client, f"/api/cases/{scanned}/scans", {"kind": "email", "value": "someone@example.com"})
    wait_for_run(client, scanned, 1)

    cases = {item["id"]: item for item in client.get("/api/dashboard").json()["cases"]}
    assert cases[scanned]["last_run"]["id"] == 1
    assert cases[idle]["last_run"] is None


def test_a_run_of_another_case_is_not_shown(client: TestClient, mocked: Any) -> None:
    first = new_case(client, "One")
    second = new_case(client, "Two")
    run_id = scan_email(client, first)
    response = client.get(f"/api/cases/{second}/runs/{run_id}")
    assert response.status_code == 404
    assert response.json()["error"] == "No such run"


def test_a_running_scan_is_reported(client: TestClient, db_path: Path) -> None:
    case_id = new_case(client)
    with closing(db.open_database(db_path)) as connection:
        db.insert_run(connection, case_id, started_at=web._now(), options={}, status="running")
    progress = client.get(f"/api/cases/{case_id}/runs/1").json()
    assert progress["running"] is True
    # Nothing in this server is running it, for example a CLI scan.
    assert progress["live"] is False
    assert progress["findings"] == []


def test_a_failed_run_explains_itself(client: TestClient, db_path: Path) -> None:
    case_id = new_case(client)
    with closing(db.open_database(db_path)) as connection:
        run = db.insert_run(
            connection, case_id, started_at=web._now(), options={}, status="running"
        )
        db.finish_run(
            connection,
            run.id,
            finished_at=web._now(),
            status="failed",
            summary={"error": "OSError: disk full", "requests_used": 3},
        )
    progress = client.get(f"/api/cases/{case_id}/runs/{run.id}").json()
    assert progress["run"]["summary"]["error"] == "OSError: disk full"


def test_the_slot_is_held_before_the_run_exists(client: TestClient) -> None:
    case_id = new_case(client)
    state = client.app.state.web  # type: ignore[attr-defined]
    state.task = SimpleNamespace(done=lambda: False)
    state.running = (case_id, 0)
    try:
        assert client.get("/api/session").json()["busy"] == {"case": case_id, "run": None}
        refused = send(
            client, f"/api/cases/{case_id}/scans", {"kind": "domain", "value": "example.com"}
        )
        assert refused.status_code == 409
    finally:
        state.task = None
        state.running = None


def test_only_one_scan_runs_at_a_time(client: TestClient) -> None:
    case_id = new_case(client)
    state = client.app.state.web  # type: ignore[attr-defined]
    state.task = SimpleNamespace(done=lambda: False)
    state.running = (case_id, 7)
    try:
        session = client.get("/api/session").json()
        assert session["busy"] == {"case": case_id, "run": 7}
        assert client.get(f"/api/cases/{case_id}").json()["running_run"] == 7
        refused = send(
            client, f"/api/cases/{case_id}/scans", {"kind": "domain", "value": "example.com"}
        )
        assert refused.status_code == 409
        assert refused.json()["case"] == case_id
        assert refused.json()["run"] == 7
        busy_delete = send(client, f"/api/cases/{case_id}/delete", {"confirm": True})
        assert busy_delete.status_code == 400
    finally:
        state.task = None


@pytest.mark.parametrize(
    "data",
    [
        {"kind": "email", "value": "no"},
        {"kind": "phone", "value": "1"},
        {"kind": "domain", "value": "example.com", "depth": 99},
        {"kind": "domain", "value": "example.com", "depth": "deep"},
        {"kind": "domain", "value": "example.com", "max_requests": True},
        {"kind": 7, "value": "example.com"},
    ],
)
def test_a_bad_scan_is_refused_with_a_message(client: TestClient, data: dict[str, Any]) -> None:
    case_id = new_case(client)
    bad = send(client, f"/api/cases/{case_id}/scans", data)
    assert bad.status_code == 400
    assert bad.json()["error"] == "Check the input"
    assert bad.json()["message"]


def test_scanning_a_missing_case_is_refused(client: TestClient) -> None:
    response = send(client, "/api/cases/5/scans", {"kind": "domain", "value": "example.com"})
    assert response.status_code == 404


# --- Not reachable from another machine ----------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "evil.example:8123",
        "192.168.1.20:8123",
        "0.0.0.0:8123",
        "127.0.0.1:9999",
        "",
    ],
)
def test_other_host_headers_are_refused(client: TestClient, host: str) -> None:
    for path in ("/", "/api/dashboard", "/api/session"):
        response = client.get(path, headers={"Host": host})
        assert response.status_code == 400
        assert token(client) not in response.text


@pytest.mark.parametrize("host", ["127.0.0.1:8123", "localhost:8123", "LOCALHOST:8123"])
def test_local_host_headers_are_accepted(client: TestClient, host: str) -> None:
    assert client.get("/api/session", headers={"Host": host}).status_code == 200


def test_the_server_binds_to_127_0_0_1_only(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> None:
    seen: dict[str, Any] = {}

    def fake_run(app: Any, **options: Any) -> None:
        seen.update(options)

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", fake_run)
    result = runner.invoke(cli.app, ["--db", str(db_path), "web", "--port", str(PORT)])
    assert result.exit_code == 0, result.output
    assert seen["host"] == "127.0.0.1"
    assert seen["port"] == PORT
    assert seen["proxy_headers"] is False
    assert f"http://127.0.0.1:{PORT}/" in result.output


def test_there_is_no_option_to_listen_elsewhere(db_path: Path) -> None:
    result = runner.invoke(cli.app, ["--db", str(db_path), "web", "--host", "0.0.0.0"])
    assert result.exit_code == 2


def test_changes_need_the_session_token(client: TestClient) -> None:
    missing = send(client, "/api/cases", {"name": "X", "purpose": "t"}, **{"X-CSRF-Token": ""})
    assert missing.status_code == 403
    wrong = send(client, "/api/cases", {"name": "X", "purpose": "t"}, **{"X-CSRF-Token": "abc"})
    assert wrong.status_code == 403
    assert wrong.json()["error"] == "Request refused"
    assert client.get("/api/dashboard").json()["cases"] == []


def test_changes_must_be_json(client: TestClient) -> None:
    form = client.post(
        "/api/cases",
        data={"name": "X", "purpose": "t"},
        headers={"Origin": BASE, "X-CSRF-Token": token(client)},
    )
    assert form.status_code == 403
    text = send(client, "/api/cases", "x", **{"Content-Type": "text/plain"})
    assert text.status_code == 403
    assert client.get("/api/dashboard").json()["cases"] == []


@pytest.mark.parametrize("body", ["[1, 2]", "not json", '"text"'])
def test_changes_must_be_a_json_object(client: TestClient, body: str) -> None:
    response = client.post(
        "/api/cases",
        content=body,
        headers={
            "Origin": BASE,
            "Content-Type": "application/json",
            "X-CSRF-Token": token(client),
        },
    )
    assert response.status_code == 400


def test_a_large_change_is_refused(client: TestClient) -> None:
    response = send(client, "/api/cases", {"name": "X", "purpose": "p" * web.MAX_BODY_BYTES})
    assert response.status_code == 400
    assert "too large" in response.json()["message"]


def test_a_change_that_declares_a_large_body_is_refused_before_it_is_read(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def not_read(self: Any) -> Any:
        raise AssertionError("the body was read")
        yield b""

    monkeypatch.setattr("starlette.requests.Request.stream", not_read)
    response = send(
        client,
        "/api/cases",
        {"name": "X", "purpose": "p"},
        **{"Content-Length": str(web.MAX_BODY_BYTES + 1)},
    )
    assert response.status_code == 400
    assert "too large" in response.json()["message"]


@pytest.mark.parametrize("declared", ["9" * 5000, "\u00b2", "-1", "many"])
def test_an_unreadable_declared_length_is_not_a_server_error(
    client: TestClient, declared: str
) -> None:
    response = client.post(
        "/api/cases",
        content=json.dumps({"name": "X", "purpose": "p"}).encode(),
        headers={
            "Origin": BASE,
            "Content-Type": "application/json",
            "X-CSRF-Token": token(client),
            "Content-Length": declared.encode("utf-8"),
        },
    )
    assert response.status_code in (201, 400)


def test_a_large_body_without_a_declared_length_is_refused(client: TestClient) -> None:
    def pieces() -> Any:
        for _ in range(8):
            yield b"x" * (web.MAX_BODY_BYTES // 4)

    response = client.post(
        "/api/cases",
        content=pieces(),
        headers={
            "Origin": BASE,
            "Content-Type": "application/json",
            "X-CSRF-Token": token(client),
        },
    )
    assert response.status_code == 400
    assert "too large" in response.json()["message"]


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "http://evil.example"},
        {"Origin": "null"},
        {"Origin": "http://127.0.0.1:9999"},
    ],
)
def test_changes_from_another_origin_are_refused(
    client: TestClient, headers: dict[str, str]
) -> None:
    response = send(client, "/api/cases", {"name": "X", "purpose": "t"}, **headers)
    assert response.status_code == 403


def test_a_cross_site_request_without_origin_is_refused(client: TestClient) -> None:
    response = client.post(
        "/api/cases",
        content=json.dumps({"name": "X", "purpose": "t"}),
        headers={
            "Content-Type": "application/json",
            "X-CSRF-Token": token(client),
            "Sec-Fetch-Site": "cross-site",
        },
    )
    assert response.status_code == 403
    referer = client.post(
        "/api/cases",
        content=json.dumps({"name": "X", "purpose": "t"}),
        headers={
            "Content-Type": "application/json",
            "X-CSRF-Token": token(client),
            "Referer": "http://evil.example/page",
        },
    )
    assert referer.status_code == 403


def test_security_headers(client: TestClient) -> None:
    for path in ("/api/session", "/api/nothing"):
        response = client.get(path)
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["cache-control"] == "no-store"
        assert "script-src 'self'" in response.headers["content-security-policy"]
        assert "server" not in response.headers


def test_no_api_docs_are_exposed(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        response = client.get(path)
        assert "swagger" not in response.text.lower()
        assert "openapi" not in response.text.lower()


# --- The page and its files ----------------------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/cases/1", "/search?q=x", "/no/such/page"])
def test_every_page_address_serves_the_app(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert '<html lang="en" class="dark">' in response.text
    assert web.CSRF_PLACEHOLDER not in response.text
    assert web.NONCE_PLACEHOLDER not in response.text
    assert f'content="{token(client)}"' in response.text


def test_each_page_gets_a_fresh_style_nonce(client: TestClient) -> None:
    nonces = []
    for _ in range(2):
        response = client.get("/")
        policy = response.headers["content-security-policy"]
        match = re.search(r"'nonce-([A-Za-z0-9_-]+)'", policy)
        assert match is not None
        assert f'name="nos-eye-nonce" content="{match.group(1)}"' in response.text
        assert "script-src 'self';" in policy
        assert "unsafe-inline" not in policy
        assert "unsafe-eval" not in policy
        nonces.append(match.group(1))
    assert nonces[0] != nonces[1]


def test_the_page_loads_only_its_own_files(client: TestClient) -> None:
    page = client.get("/").text
    sources = re.findall(r'(?:src|href)="([^"]+)"', page)
    assert sources
    assert all(source.startswith("/") and not source.startswith("//") for source in sources)
    assert "<script>" not in page
    scripts = re.findall(r'<script[^>]*src="(/assets/[^"]+\.js)"', page)
    assert scripts
    for path in scripts + re.findall(r'href="(/assets/[^"]+\.css)"', page):
        asset = client.get(path)
        assert asset.status_code == 200, path
        assert "immutable" in asset.headers["cache-control"]
    assert client.get("/favicon.svg").headers["content-type"] == "image/svg+xml"


@pytest.mark.parametrize(
    "name",
    ["..%2Fapp.py", "index.html", "missing-abc.js", "x.exe", ".hidden.js", "a%5Cb.js"],
)
def test_only_built_assets_are_served(client: TestClient, name: str) -> None:
    response = client.get(f"/assets/{name}")
    assert response.status_code == 404
    assert "<html" not in response.text


def test_the_built_app_is_packaged() -> None:
    assert web._app_file("index.html") is not None
    assert web._app_file("favicon.svg") is not None
    assert web._app_file("LICENSES.txt") is not None


def test_the_licenses_of_bundled_packages_are_served(client: TestClient) -> None:
    response = client.get("/LICENSES.txt")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "react" in response.text
    assert "SIL OPEN FONT LICENSE" in response.text


# --- Reports, scope, and deleting ----------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "media", "name"),
    [
        ("format=html", "text/html", "nos-eye-case-1.html"),
        ("format=json", "application/json", "nos-eye-case-1.json"),
        ("format=csv", "text/csv", "nos-eye-case-1-findings.csv"),
        ("format=csv&table=relations", "text/csv", "nos-eye-case-1-relations.csv"),
        ("format=csv&table=not-checked", "text/csv", "nos-eye-case-1-not-checked.csv"),
    ],
)
def test_report_downloads(client: TestClient, query: str, media: str, name: str) -> None:
    new_case(client)
    response = client.get(f"/api/cases/1/report?{query}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith(media)
    assert response.headers["content-disposition"] == f'attachment; filename="{name}"'


def test_bad_report_format_and_table(client: TestClient) -> None:
    new_case(client)
    assert client.get("/api/cases/1/report?format=pdf").status_code == 400
    assert client.get("/api/cases/1/report?format=csv&table=x").status_code == 400
    assert client.get("/api/cases/9/report?format=json").status_code == 404


def test_case_values_are_returned_as_data(client: TestClient) -> None:
    name = '<script>alert("x")</script>'
    case_id = new_case(client, name)
    assert client.get(f"/api/cases/{case_id}").json()["case"]["name"] == name
    page = client.get(f"/cases/{case_id}")
    assert name not in page.text


def test_scope_can_be_added(client: TestClient) -> None:
    case_id = new_case(client)
    added = send(
        client,
        f"/api/cases/{case_id}/scope",
        {"kind": "domain", "value": "Example.COM", "authorized": True},
    )
    assert added.status_code == 201
    assert added.json()["value"] == "example.com"
    scope = client.get(f"/api/cases/{case_id}").json()["scope"]
    assert [(entry["value"], entry["authorized"]) for entry in scope] == [("example.com", True)]
    bad = send(client, f"/api/cases/{case_id}/scope", {"kind": "phone", "value": "1"})
    assert bad.status_code == 400


def test_creating_a_case_checks_its_input(client: TestClient) -> None:
    assert send(client, "/api/cases", {"name": "", "purpose": "t"}).status_code == 400
    assert send(client, "/api/cases", {"name": "X", "purpose": "t", "days": 0}).status_code == 400
    created = send(
        client,
        "/api/cases",
        {"name": "X", "purpose": "t", "days": 30, "authorization_note": "ticket 4"},
    )
    assert created.status_code == 201
    assert created.json()["authorization_note"] == "ticket 4"


def test_deleting_needs_confirmation(client: TestClient) -> None:
    case_id = new_case(client)
    refused = send(client, f"/api/cases/{case_id}/delete", {})
    assert refused.status_code == 400
    assert client.get(f"/api/cases/{case_id}").status_code == 200
    deleted = send(client, f"/api/cases/{case_id}/delete", {"confirm": True})
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": case_id}
    assert client.get(f"/api/cases/{case_id}").status_code == 404


# --- Entities, graph, changes, search, pivots, sources -------------------------------------


def test_the_entity_list_and_entity_page(client: TestClient, mocked: Any) -> None:
    case_id = new_case(client)
    scan_email(client, case_id)
    entities = client.get(f"/api/cases/{case_id}/entities").json()["entities"]
    email = next(e for e in entities if e["type"] == "email")
    assert email["value"] == "someone@example.com"
    assert email["findings"] > 0

    detail = client.get(f"/api/cases/{case_id}/entities/{email['id']}").json()
    assert detail["entity"]["id"] == email["id"]
    assert any(f["kind"] == "breach" for f in detail["findings"])
    assert all(link["direction"] in ("out", "in") for link in detail["links"])
    assert detail["pivots"]
    assert all(p["url"].startswith("https://") for p in detail["pivots"])
    assert detail["sharing_note"]
    assert detail["case_name"] == "Web"


def test_the_entity_page_lists_the_checks_that_got_no_answer(
    client: TestClient, mocked: Any, db_path: Path
) -> None:
    case_id = new_case(client)
    first = scan_email(client, case_id)
    second = scan_email(client, case_id)
    at = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    with closing(db.open_database(db_path)) as conn:
        for run_id, source, outcome, message in [
            # Blocked in the first run and again, for another reason, in the second.
            (first, "invented", "blocked", "The invented source refused the request."),
            (second, "invented", "error", "The invented source did not answer."),
            # Failed once, but the second run got its findings.
            (first, "hibp", "error", "The breach service did not answer."),
            # About another entity of the same case.
            (second, "invented-dns", "error", "No answer for example.com."),
        ]:
            db.insert_source_message(
                conn,
                run_id=run_id,
                source=source,
                entity="example.com" if source == "invented-dns" else "someone@example.com",
                outcome=Outcome(outcome),
                message=message,
                at=at,
            )
    entities = client.get(f"/api/cases/{case_id}/entities").json()["entities"]
    email = next(e for e in entities if e["type"] == "email")
    detail = client.get(f"/api/cases/{case_id}/entities/{email['id']}").json()

    # The entity has findings, and the check that failed is still named: only its
    # newest answer, and not a source that has answered since.
    assert {f["source"] for f in detail["findings"]} >= {"hibp"}
    problems = {problem["source"]: problem for problem in detail["problems"]}
    assert problems["invented"] == {
        "source": "invented",
        "outcome": "error",
        "message": "The invented source did not answer.",
        "run": second,
    }
    assert "hibp" not in problems
    assert "invented-dns" not in problems
    assert [p["source"] for p in detail["problems"]].count("invented") == 1


def test_a_rescan_does_not_change_the_finding_counts_of_any_page(
    client: TestClient, mocked: Any
) -> None:
    case_id = new_case(client)
    first = scan_email(client, case_id)
    once = client.get(f"/api/cases/{case_id}").json()["summary"]["findings"]
    assert once > 0
    second = scan_email(client, case_id)

    assert client.get(f"/api/cases/{case_id}").json()["summary"]["findings"] == once
    board = client.get("/api/dashboard").json()
    assert board["cases"][0]["findings"] == once
    assert board["totals"]["findings"] == once
    listed = client.get(f"/api/cases/{case_id}/entities").json()["entities"]
    assert sum(entity["findings"] for entity in listed) == once

    email = next(entity for entity in listed if entity["normalized"] == "someone@example.com")
    page = client.get(f"/api/cases/{case_id}/entities/{email['id']}").json()
    assert len(page["findings"]) == email["findings"]
    assert {finding["times_seen"] for finding in page["findings"]} == {2}
    assert {finding["run_id"] for finding in page["findings"]} == {second}
    assert all(f["first_fetched_at"] <= f["fetched_at"] for f in page["findings"])
    assert first != second


def test_an_entity_of_another_case_is_not_shown(client: TestClient, mocked: Any) -> None:
    first = new_case(client, "One")
    second = new_case(client, "Two")
    scan_email(client, first)
    entity_id = client.get(f"/api/cases/{first}/entities").json()["entities"][0]["id"]
    response = client.get(f"/api/cases/{second}/entities/{entity_id}")
    assert response.status_code == 404
    assert response.json()["error"] == "No such entity"


def test_the_graph_has_placed_nodes_and_known_edges(client: TestClient, mocked: Any) -> None:
    case_id = new_case(client)
    empty = client.get(f"/api/cases/{case_id}/graph").json()
    assert empty["nodes"] == []
    scan_email(client, case_id)
    graph = client.get(f"/api/cases/{case_id}/graph").json()
    ids = {node["id"] for node in graph["nodes"]}
    assert "email:someone@example.com" in ids
    for node in graph["nodes"]:
        assert node["id"] == f"{node['type']}:{node['value']}"
        assert isinstance(node["x"], float | int)
        assert isinstance(node["entity"], int)
    for edge in graph["edges"]:
        assert edge["from"] in ids
        assert edge["to"] in ids
    assert graph["legend"]


def test_changes_between_runs(client: TestClient, mocked: Any) -> None:
    case_id = new_case(client)
    scan_email(client, case_id)
    scan_email(client, case_id)
    changes = client.get(f"/api/cases/{case_id}/changes?from_run=1&to_run=2").json()
    assert changes["from"]["id"] == 1
    assert changes["to"]["id"] == 2
    assert changes["summary"]["added"] == 0
    assert changes["summary"]["unchanged"] > 0
    assert {run["id"] for run in changes["runs"]} == {1, 2}
    assert changes["case_name"] == "Web"
    progress = client.get(f"/api/cases/{case_id}/runs/1").json()
    assert progress["case_name"] == "Web"
    latest = client.get(f"/api/cases/{case_id}/changes").json()
    assert (latest["from"]["id"], latest["to"]["id"]) == (1, 2)


def test_changes_need_two_runs(client: TestClient) -> None:
    case_id = new_case(client)
    response = client.get(f"/api/cases/{case_id}/changes")
    assert response.status_code == 400


def test_changes_with_one_run_says_so_without_cli_flags(client: TestClient, mocked: Any) -> None:
    case_id = new_case(client)
    scan_email(client, case_id)
    response = client.get(f"/api/cases/{case_id}/changes")
    assert response.status_code == 400
    message = response.json()["message"]
    assert "no earlier run" in message
    assert "--" not in message


def test_search_finds_entities_and_findings_across_cases(client: TestClient, mocked: Any) -> None:
    first = new_case(client, "One")
    second = new_case(client, "Two")
    scan_email(client, first)
    scan_email(client, second)
    hits = client.get("/api/search", params={"q": "SOMEONE@example"}).json()
    assert {e["case_id"] for e in hits["entities"]} == {first, second}
    assert hits["cases"] == {str(first): "One", str(second): "Two"}
    data_hits = client.get("/api/search", params={"q": "exampleshop"}).json()
    assert data_hits["findings"]
    assert all(f["entity"] for f in data_hits["findings"])
    only = client.get("/api/search", params={"q": "someone", "case": first}).json()
    assert {e["case_id"] for e in only["entities"]} == {first}
    assert client.get("/api/search", params={"q": "x", "case": 99}).status_code == 404
    assert client.get("/api/search").json()["entities"] == []


def test_search_treats_wildcards_as_text(client: TestClient, mocked: Any) -> None:
    case_id = new_case(client)
    scan_email(client, case_id)
    for query in ("%%", "__", "**", "%e%"):
        response = client.get("/api/search", params={"q": query})
        assert response.status_code == 200, query
        assert response.json()["entities"] == [], query
    short = client.get("/api/search", params={"q": "s"})
    assert short.status_code == 400
    assert short.json()["error"] == "Check the search"


def test_pivot_links_are_built_without_calling_them(client: TestClient) -> None:
    with respx.mock(assert_all_called=False) as mock:
        response = client.get("/api/pivots", params={"kind": "domain", "value": "example.com"})
        assert not mock.calls
    links = response.json()["links"]
    assert links
    assert all(link["url"].startswith("https://") for link in links)
    assert all("example.com" in link["url"] for link in links)
    assert client.get("/api/pivots", params={"kind": "domain"}).json()["links"] == []
    assert client.get("/api/pivots", params={"kind": "phone", "value": "1"}).status_code == 400


def test_sources_show_status_but_never_a_key(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "f" * 32
    monkeypatch.setenv("HIBP_API_KEY", secret)
    response = client.get("/api/sources", params={"days": 30})
    assert response.status_code == 200
    assert secret not in response.text
    body = response.json()
    assert body["days"] == 30
    hibp = next(row for row in body["rows"] if row["name"] == "hibp")
    assert hibp["key"]["set"] is True
    sites = body["sites"]
    assert sites["total"] == sites["verified"] + sites["unverified"] + sites["failed"]
    assert client.get("/api/sources", params={"days": 0}).json()["days"] == 1


def test_site_list_gives_every_id_for_the_scan_dialog(client: TestClient) -> None:
    from nos_eye.username.schema import load_sites

    response = client.get("/api/sites", params={"days": 30})
    assert response.status_code == 200
    body = response.json()
    assert body["days"] == 30
    ids = [site["id"] for site in body["sites"]]
    assert ids == sorted(site.id for site in load_sites().sites)
    assert {site["state"] for site in body["sites"]} <= {"verified", "unverified", "failed"}
    assert client.get("/api/sites", params={"days": 99999}).json()["days"] == 3650


def test_sources_mark_authorization_gated_sources(client: TestClient) -> None:
    rows = {row["name"]: row for row in client.get("/api/sources").json()["rows"]}
    assert rows["hibp-domain"]["needs_authorization"] is True
    assert rows["dns"]["needs_authorization"] is False


def test_the_session_describes_the_ui(client: TestClient) -> None:
    session = client.get("/api/session").json()
    assert session["busy"] is None
    assert set(session["scan_kinds"]) == {"domain", "ip", "username", "email", "organization"}
    assert "domain" in session["pivot_kinds"]
    assert session["defaults"]["depth"] <= session["defaults"]["max_depth"]
    assert token(client) not in json.dumps(session)


# --- Deep and IP scans ---------------------------------------------------------------------


def test_plan_a_deep_domain_scan() -> None:
    plan = web.plan_scan(
        environment(),
        kind="domain",
        value="example.com",
        depth=1,
        max_requests=50,
        all_sites=False,
        deep=True,
    )
    assert plan.sources.deep
    assert "dnsextra" in plan.sources.domain
    assert plan.limits.depth == 3
    assert plan.limits.max_requests >= 3000
    assert plan.options["deep"] is True


def test_plan_a_standard_scan_has_no_deep_sources() -> None:
    plan = web.plan_scan(
        environment(), kind="domain", value="example.com", depth=1, max_requests=50, all_sites=False
    )
    assert not plan.sources.deep
    assert "dnsextra" not in plan.sources.domain
    assert plan.limits.depth == 1
    assert "deep" not in plan.options


def test_plan_an_ip_scan() -> None:
    plan = web.plan_scan(
        environment(), kind="ip", value="93.184.216.34", depth=1, max_requests=50, all_sites=False
    )
    assert plan.kind is EntityType.IP


def test_plan_an_ip_scan_rejects_a_name() -> None:
    with pytest.raises(service.InputError):
        web.plan_scan(
            environment(), kind="ip", value="example.com", depth=1, max_requests=50, all_sites=False
        )


def test_deep_username_scan_checks_every_site() -> None:
    standard = web.plan_scan(
        environment(),
        kind="username",
        value="example_user",
        depth=1,
        max_requests=50,
        all_sites=False,
    )
    deep = web.plan_scan(
        environment(),
        kind="username",
        value="example_user",
        depth=1,
        max_requests=50,
        all_sites=False,
        deep=True,
    )
    assert len(deep.connectors) >= len(standard.connectors)


def test_an_expired_case_can_be_extended(client: TestClient, db_path: Path) -> None:
    case_id = new_case(client)
    with closing(db.open_database(db_path)) as connection:
        # A fixed past date: the scan checks expiry against the test clock, not real time.
        db.set_case_expiry(connection, case_id, datetime(2000, 1, 1, tzinfo=UTC))
    refused = send(
        client, f"/api/cases/{case_id}/scans", {"kind": "domain", "value": "example.com"}
    )
    assert refused.status_code == 400
    assert "expired" in refused.json()["message"]
    extended = send(client, f"/api/cases/{case_id}/extend", {"days": 30})
    assert extended.status_code == 200
    assert extended.json()["expires_at"] > web._now().isoformat()


def test_expired_cases_are_purged_only_when_confirmed(client: TestClient, db_path: Path) -> None:
    old = new_case(client, "Old")
    kept = new_case(client, "Kept")
    with closing(db.open_database(db_path)) as connection:
        db.set_case_expiry(connection, old, web._now() - timedelta(days=1))

    assert send(client, "/api/purge", {}).status_code == 400
    purged = send(client, "/api/purge", {"confirm": True})
    assert purged.status_code == 200
    assert purged.json() == {"deleted": [{"id": old, "name": "Old"}], "expired_findings": 0}
    ids = [item["id"] for item in client.get("/api/dashboard").json()["cases"]]
    assert ids == [kept]


# --- Requests that must fail cleanly --------------------------------------------------


def test_a_run_left_running_by_a_dead_process_is_closed_at_start(db_path: Path) -> None:
    with closing(db.open_database(db_path)) as connection, db.transaction(connection):
        case = service.create_case(connection, name="Killed", purpose="test", now=datetime.now(UTC))
        run = db.insert_run(
            connection,
            case.id,
            started_at=datetime.now(UTC),
            options={"kind": "domain", "target": "example.com"},
        )
    application = web.create_app(db_path, port=PORT, environment=environment)
    with TestClient(application, base_url=BASE) as test_client:
        progress = test_client.get(f"/api/cases/{case.id}/runs/{run.id}").json()
    assert progress["running"] is False
    assert progress["run"]["status"] == "interrupted"


@pytest.mark.parametrize(
    "path",
    [
        "/api/cases/99999999999999999999",
        "/api/cases/1/runs/99999999999999999999",
        "/api/cases/1/entities/99999999999999999999",
        "/api/cases/abc",
        "/api/cases/1/runs/NaN",
    ],
)
def test_an_id_that_cannot_exist_is_not_found(client: TestClient, path: str) -> None:
    new_case(client)
    response = client.get(path)
    assert response.status_code == 404, response.text
    assert set(response.json()) >= {"error", "message"}


def test_a_bad_query_number_is_an_input_error_the_app_can_show(client: TestClient) -> None:
    response = client.get("/api/sources?days=abc")
    assert response.status_code == 400, response.text
    assert set(response.json()) >= {"error", "message"}
    huge = client.get("/api/search?q=abc&case=99999999999999999999")
    assert huge.status_code in (400, 404), huge.text
    assert set(huge.json()) >= {"error", "message"}


def test_a_number_too_large_to_be_a_limit_is_an_input_error(client: TestClient) -> None:
    case_id = new_case(client)
    body = '{"kind": "domain", "value": "example.com", "depth": 1e999}'
    response = client.post(
        f"/api/cases/{case_id}/scans",
        content=body,
        headers={
            "Origin": BASE,
            "Content-Type": "application/json",
            "X-CSRF-Token": token(client),
        },
    )
    assert response.status_code == 400, response.text
    assert "whole number" in response.json()["message"]


def test_a_token_with_other_characters_is_refused_not_an_error(client: TestClient) -> None:
    response = client.post(
        "/api/cases",
        content="{}",
        headers={
            "Origin": BASE,
            "Content-Type": "application/json",
            "X-CSRF-Token": b"caf\xe9",
        },
    )
    assert response.status_code == 403, response.text


def test_an_unknown_scan_kind_names_every_kind(client: TestClient) -> None:
    case_id = new_case(client)
    response = send(client, f"/api/cases/{case_id}/scans", {"kind": "phone", "value": "x"})
    assert response.status_code == 400
    assert "organization" in response.json()["message"]
